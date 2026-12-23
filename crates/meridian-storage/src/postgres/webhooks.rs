use chrono::{DateTime, Utc};
use meridian_core::{
    DELIVERY_MAX_ATTEMPTS, DeliveryStatus, LedgerError, RegisterWebhookRequest, WebhookDelivery,
    WebhookEndpoint, validate_webhook_url,
};
use sqlx_core::query::query;
use sqlx_core::query_scalar::query_scalar;
use sqlx_core::row::Row;
use sqlx_postgres::{PgConnection, PgRow};
use uuid::Uuid;

use super::list::PgListQuery;
use super::{
    PgTx, PostgresLedgerStore, TxMode, append_audit_tx, fmt_ts, map_json_err, map_pg_err, parse_ts,
};
use crate::page::{Page, PageRequest};

const DELIVERY_SELECT: &str =
    "SELECT d.id, d.outbox_event_id, d.endpoint_id, d.status, d.attempts, d.max_attempts,
            d.next_attempt_at, d.last_http_status, d.last_error, d.locked_by, d.locked_until,
            d.delivered_at, d.created_at, d.updated_at,
            e.url AS endpoint_url, e.secret AS endpoint_secret,
            o.event_type, o.payload_json
     FROM webhook_deliveries d
     JOIN webhook_endpoints e ON e.id = d.endpoint_id
     JOIN outbox_events o ON o.id = d.outbox_event_id";

impl PostgresLedgerStore {
    pub async fn register_webhook(
        &self,
        req: &RegisterWebhookRequest,
    ) -> Result<WebhookEndpoint, LedgerError> {
        let url = req.url.trim().to_string();
        let secret = req.secret.trim().to_string();
        if url.is_empty() || secret.is_empty() {
            return Err(LedgerError::InvalidInput(
                "webhook url and secret must not be empty".to_string(),
            ));
        }
        validate_webhook_url(&url)?;
        let types_json = serde_json::to_string(&req.event_types).map_err(map_json_err)?;

        in_tx!(
            self,
            TxMode::Ledger {
                inject_faults: false
            },
            |tx| {
                let ep = WebhookEndpoint {
                    id: format!("wh_{}", Uuid::new_v4().simple()),
                    url: url.clone(),
                    secret: secret.clone(),
                    event_types: req.event_types.clone(),
                    active: true,
                    created_at: Utc::now(),
                };
                query(
                "INSERT INTO webhook_endpoints (id, url, secret, event_types_json, active, created_at) VALUES ($1,$2,$3,$4,TRUE,$5)",
            )
            .bind(&ep.id)
            .bind(&ep.url)
            .bind(&ep.secret)
            .bind(&types_json)
            .bind(fmt_ts(&ep.created_at))
            .execute(&mut **tx)
            .await
            .map_err(map_pg_err)?;
                let payload = serde_json::json!({
                    "id": ep.id,
                    "url": ep.url,
                    "event_types": ep.event_types,
                });
                append_audit_tx(
                    tx,
                    "webhook.registered",
                    "system",
                    "webhook",
                    &ep.id,
                    &payload,
                )
                .await?;
                Ok((ep, true))
            }
        )
    }

    pub async fn list_webhooks(&self) -> Result<Vec<WebhookEndpoint>, LedgerError> {
        Ok(self.webhooks_page(&PageRequest::default()).await?.items)
    }

    pub async fn webhooks_page(
        &self,
        page: &PageRequest,
    ) -> Result<Page<WebhookEndpoint>, LedgerError> {
        PgListQuery {
            select: "SELECT id, url, secret, event_types_json, active, created_at
                     FROM webhook_endpoints",
            filter: "",
            filter_arg: None,
            table: "webhook_endpoints",
            id: "id",
            order: "created_at, id",
        }
        .fetch(&mut *self.acquire().await?, page, row_to_webhook, |w| {
            w.id.clone()
        })
        .await
    }

    /// Disables or re-enables a webhook, with the same effect as on SQLite.
    pub async fn set_webhook_active(
        &self,
        endpoint_id: &str,
        active: bool,
        actor: &str,
    ) -> Result<WebhookEndpoint, LedgerError> {
        in_tx!(
            self,
            TxMode::Ledger {
                inject_faults: false
            },
            |tx| {
                let row = query(
                    "SELECT id, url, secret, event_types_json, active, created_at
                 FROM webhook_endpoints WHERE id = $1 FOR UPDATE",
                )
                .bind(endpoint_id)
                .fetch_optional(&mut **tx)
                .await
                .map_err(map_pg_err)?
                .ok_or_else(|| LedgerError::WebhookNotFound(endpoint_id.to_string()))?;
                let mut ep = row_to_webhook(&row)?;
                if ep.active == active {
                    return Ok((ep, false));
                }
                query("UPDATE webhook_endpoints SET active = $2 WHERE id = $1")
                    .bind(endpoint_id)
                    .bind(active)
                    .execute(&mut **tx)
                    .await
                    .map_err(map_pg_err)?;
                ep.active = active;
                let event_type = if active {
                    "webhook.enabled"
                } else {
                    "webhook.disabled"
                };
                append_audit_tx(tx, event_type, actor, "webhook", endpoint_id, &ep).await?;
                Ok((ep, true))
            }
        )
    }

    /// Endpoints that currently have at least one delivery ready to be leased.
    pub async fn endpoints_with_due_deliveries(&self) -> Result<Vec<String>, LedgerError> {
        query_scalar(
            r#"
            SELECT d.endpoint_id
            FROM webhook_deliveries d
            JOIN webhook_endpoints e ON e.id = d.endpoint_id
            WHERE e.active
              AND (
                   (d.status = 'pending' AND d.next_attempt_at <= $1)
                   OR (d.status = 'in_flight' AND d.locked_until <= $1)
              )
            GROUP BY d.endpoint_id
            ORDER BY MIN(d.next_attempt_at)
            "#,
        )
        .bind(fmt_ts(&Utc::now()))
        .fetch_all(&self.pool)
        .await
        .map_err(map_pg_err)
    }

    /// Leases due deliveries, including those whose earlier lease ran out. As on SQLite, the
    /// attempt is counted now, so that one cut short by a crash counts too.
    pub async fn lease_due_deliveries(
        &self,
        worker_id: &str,
        endpoint_id: &str,
        limit: usize,
        lease_secs: i64,
    ) -> Result<Vec<WebhookDelivery>, LedgerError> {
        in_tx!(self, TxMode::Queue, |tx| {
            let now = Utc::now();
            let lease_until = now + chrono::Duration::seconds(lease_secs.max(1));
            // SKIP LOCKED: whatever another worker is leasing right now is no longer due.
            let rows = query(&format!(
                "{DELIVERY_SELECT}
                 WHERE e.active
                   AND d.endpoint_id = $1
                   AND (
                        (d.status = 'pending' AND d.next_attempt_at <= $2)
                        OR (d.status = 'in_flight' AND d.locked_until <= $2)
                   )
                 ORDER BY d.next_attempt_at
                 LIMIT $3
                 FOR UPDATE OF d SKIP LOCKED"
            ))
            .bind(endpoint_id)
            .bind(fmt_ts(&now))
            .bind(i64::try_from(limit).unwrap_or(i64::MAX))
            .fetch_all(&mut **tx)
            .await
            .map_err(map_pg_err)?;

            let mut leased = Vec::with_capacity(rows.len());
            for row in &rows {
                let mut d = row_to_delivery(row)?;
                d.status = DeliveryStatus::InFlight;
                d.attempts += 1;
                d.locked_by = Some(worker_id.to_string());
                d.locked_until = Some(lease_until);
                d.updated_at = now;
                query(
                    "UPDATE webhook_deliveries
                     SET status = 'in_flight', attempts = attempts + 1, locked_by = $2,
                         locked_until = $3, updated_at = $4
                     WHERE id = $1",
                )
                .bind(&d.id)
                .bind(worker_id)
                .bind(fmt_ts(&lease_until))
                .bind(fmt_ts(&now))
                .execute(&mut **tx)
                .await
                .map_err(map_pg_err)?;
                leased.push(d);
            }
            let changed = !leased.is_empty();
            Ok((leased, changed))
        })
    }

    pub async fn reclaim_stale_leases(&self) -> Result<usize, LedgerError> {
        in_tx!(self, TxMode::Queue, |tx| {
            let res = query(
                r#"
                UPDATE webhook_deliveries
                SET status = 'pending', locked_by = NULL, locked_until = NULL,
                    next_attempt_at = $1, updated_at = $1
                WHERE status = 'in_flight' AND locked_until <= $1
                "#,
            )
            .bind(fmt_ts(&Utc::now()))
            .execute(&mut **tx)
            .await
            .map_err(map_pg_err)?;
            let count = usize::try_from(res.rows_affected()).unwrap_or(0);
            Ok((count, count > 0))
        })
    }

    pub async fn force_expire_in_flight_leases(&self) -> Result<usize, LedgerError> {
        in_tx!(self, TxMode::Queue, |tx| {
            let past = Utc::now() - chrono::Duration::seconds(60);
            let res =
                query("UPDATE webhook_deliveries SET locked_until = $1 WHERE status = 'in_flight'")
                    .bind(fmt_ts(&past))
                    .execute(&mut **tx)
                    .await
                    .map_err(map_pg_err)?;
            let count = usize::try_from(res.rows_affected()).unwrap_or(0);
            Ok((count, count > 0))
        })
    }

    /// Records a successful attempt. Fails unless `worker_id` still holds the lease it was given
    /// for this `attempt`; the attempt number tells apart two leases taken by the same worker.
    pub async fn mark_delivery_succeeded(
        &self,
        delivery_id: &str,
        worker_id: &str,
        attempt: u32,
        http_status: u16,
    ) -> Result<(), LedgerError> {
        in_tx!(self, TxMode::Queue, |tx| {
            let res = query(
                r#"
                UPDATE webhook_deliveries
                SET status = 'delivered', last_http_status = $4, last_error = NULL,
                    locked_by = NULL, locked_until = NULL, delivered_at = $5, updated_at = $5
                WHERE id = $1 AND status = 'in_flight' AND locked_by = $2 AND attempts = $3
                "#,
            )
            .bind(delivery_id)
            .bind(worker_id)
            .bind(i64::from(attempt))
            .bind(i32::from(http_status))
            .bind(fmt_ts(&Utc::now()))
            .execute(&mut **tx)
            .await
            .map_err(map_pg_err)?;
            if res.rows_affected() == 0 {
                return Err(lease_lost_error(tx, delivery_id, worker_id, attempt).await?);
            }
            Ok(((), true))
        })
    }

    /// Records a failed attempt, under the same lease rules as [`Self::mark_delivery_succeeded`].
    #[allow(clippy::too_many_arguments)]
    pub async fn mark_delivery_failed(
        &self,
        delivery_id: &str,
        worker_id: &str,
        attempt: u32,
        http_status: Option<u16>,
        error_msg: &str,
        next_attempt_at: DateTime<Utc>,
        dead_letter: bool,
    ) -> Result<(), LedgerError> {
        let status = if dead_letter {
            DeliveryStatus::DeadLetter
        } else {
            DeliveryStatus::Pending
        };
        in_tx!(self, TxMode::Queue, |tx| {
            let res = query(
                r#"
                UPDATE webhook_deliveries
                SET status = $4, last_http_status = $5, last_error = $6, next_attempt_at = $7,
                    locked_by = NULL, locked_until = NULL, updated_at = $8
                WHERE id = $1 AND status = 'in_flight' AND locked_by = $2 AND attempts = $3
                "#,
            )
            .bind(delivery_id)
            .bind(worker_id)
            .bind(i64::from(attempt))
            .bind(status.as_str())
            .bind(http_status.map(i32::from))
            .bind(error_msg)
            .bind(fmt_ts(&next_attempt_at))
            .bind(fmt_ts(&Utc::now()))
            .execute(&mut **tx)
            .await
            .map_err(map_pg_err)?;
            if res.rows_affected() == 0 {
                return Err(lease_lost_error(tx, delivery_id, worker_id, attempt).await?);
            }
            Ok(((), true))
        })
    }

    pub async fn replay_dead_letter(
        &self,
        delivery_id: &str,
    ) -> Result<WebhookDelivery, LedgerError> {
        in_tx!(self, TxMode::Queue, |tx| {
            let res = query(
                r#"
                UPDATE webhook_deliveries
                SET status = 'pending', attempts = 0, max_attempts = GREATEST(max_attempts, $3),
                    next_attempt_at = $2, last_error = NULL, locked_by = NULL, locked_until = NULL,
                    updated_at = $2
                WHERE id = $1 AND status = 'dead_letter'
                "#,
            )
            .bind(delivery_id)
            .bind(fmt_ts(&Utc::now()))
            .bind(DELIVERY_MAX_ATTEMPTS as i32)
            .execute(&mut **tx)
            .await
            .map_err(map_pg_err)?;
            if res.rows_affected() == 0 {
                return Err(LedgerError::InvalidDeliveryState {
                    delivery_id: delivery_id.to_string(),
                    status: delivery_status_tx(tx, delivery_id).await?,
                    expected: "dead_letter".to_string(),
                });
            }
            let row = query(&format!("{DELIVERY_SELECT} WHERE d.id = $1"))
                .bind(delivery_id)
                .fetch_one(&mut **tx)
                .await
                .map_err(map_pg_err)?;
            Ok((row_to_delivery(&row)?, true))
        })
    }

    pub async fn list_deliveries(
        &self,
        status: Option<DeliveryStatus>,
    ) -> Result<Vec<WebhookDelivery>, LedgerError> {
        Ok(self
            .deliveries_page(status, &PageRequest::default())
            .await?
            .items)
    }

    pub async fn deliveries_page(
        &self,
        status: Option<DeliveryStatus>,
        page: &PageRequest,
    ) -> Result<Page<WebhookDelivery>, LedgerError> {
        load_deliveries_page(&mut *self.acquire().await?, status, page).await
    }
}

async fn delivery_status_tx(tx: &mut PgTx, delivery_id: &str) -> Result<String, LedgerError> {
    query_scalar("SELECT status FROM webhook_deliveries WHERE id = $1")
        .bind(delivery_id)
        .fetch_optional(&mut **tx)
        .await
        .map_err(map_pg_err)?
        .ok_or_else(|| LedgerError::DeliveryNotFound(delivery_id.to_string()))
}

async fn lease_lost_error(
    tx: &mut PgTx,
    delivery_id: &str,
    worker_id: &str,
    attempt: u32,
) -> Result<LedgerError, LedgerError> {
    Ok(LedgerError::InvalidDeliveryState {
        delivery_id: delivery_id.to_string(),
        status: delivery_status_tx(tx, delivery_id).await?,
        expected: format!("in_flight with attempt {attempt} leased by {worker_id}"),
    })
}

pub(super) async fn load_deliveries_page(
    conn: &mut PgConnection,
    status: Option<DeliveryStatus>,
    page: &PageRequest,
) -> Result<Page<WebhookDelivery>, LedgerError> {
    PgListQuery {
        select: DELIVERY_SELECT,
        filter: if status.is_some() {
            "d.status = $1"
        } else {
            ""
        },
        filter_arg: status.map(DeliveryStatus::as_str),
        table: "webhook_deliveries d",
        id: "d.id",
        order: "d.created_at, d.id",
    }
    .fetch(conn, page, row_to_delivery, |d| d.id.clone())
    .await
}

pub(crate) async fn enqueue_deliveries_tx(
    tx: &mut PgTx,
    outbox_event_id: &str,
    event_type: &str,
    now: DateTime<Utc>,
) -> Result<(), LedgerError> {
    let endpoints = query("SELECT id, event_types_json FROM webhook_endpoints WHERE active = TRUE")
        .fetch_all(&mut **tx)
        .await
        .map_err(map_pg_err)?;
    let now_s = fmt_ts(&now);
    for ep in endpoints {
        let ep_id: String = ep.get("id");
        let types_json: String = ep.get("event_types_json");
        let types: Vec<String> = serde_json::from_str(&types_json).map_err(map_json_err)?;
        if !types.is_empty() && !types.iter().any(|t| t == "*" || t == event_type) {
            continue;
        }
        query(
            r#"
            INSERT INTO webhook_deliveries (
                id, outbox_event_id, endpoint_id, status, attempts, max_attempts,
                next_attempt_at, created_at, updated_at
            )
            VALUES ($1,$2,$3,'pending',0,$4,$5,$5,$5)
            ON CONFLICT (outbox_event_id, endpoint_id) DO NOTHING
            "#,
        )
        .bind(format!("dlv_{}", Uuid::new_v4().simple()))
        .bind(outbox_event_id)
        .bind(&ep_id)
        .bind(DELIVERY_MAX_ATTEMPTS as i32)
        .bind(&now_s)
        .execute(&mut **tx)
        .await
        .map_err(map_pg_err)?;
    }
    Ok(())
}

fn row_to_webhook(r: &PgRow) -> Result<WebhookEndpoint, LedgerError> {
    let types_json: String = r.get("event_types_json");
    let ts_s: String = r.get("created_at");
    Ok(WebhookEndpoint {
        id: r.get("id"),
        url: r.get("url"),
        secret: r.get("secret"),
        event_types: serde_json::from_str(&types_json).map_err(map_json_err)?,
        active: r.get("active"),
        created_at: parse_ts(&ts_s)?,
    })
}

fn row_to_delivery(r: &PgRow) -> Result<WebhookDelivery, LedgerError> {
    let status_s: String = r.get("status");
    let next_s: String = r.get("next_attempt_at");
    let locked_until_s: Option<String> = r.get("locked_until");
    let delivered_s: Option<String> = r.get("delivered_at");
    let created_s: String = r.get("created_at");
    let updated_s: String = r.get("updated_at");
    Ok(WebhookDelivery {
        id: r.get("id"),
        outbox_event_id: r.get("outbox_event_id"),
        endpoint_id: r.get("endpoint_id"),
        endpoint_url: r.get("endpoint_url"),
        endpoint_secret: r.get("endpoint_secret"),
        event_type: r.get("event_type"),
        payload_json: r.get("payload_json"),
        status: parse_delivery_status(&status_s)?,
        attempts: r.get::<i32, _>("attempts") as u32,
        max_attempts: r.get::<i32, _>("max_attempts") as u32,
        next_attempt_at: parse_ts(&next_s)?,
        last_http_status: r
            .get::<Option<i32>, _>("last_http_status")
            .map(|v| v as u16),
        last_error: r.get("last_error"),
        locked_by: r.get("locked_by"),
        locked_until: locked_until_s.as_deref().map(parse_ts).transpose()?,
        delivered_at: delivered_s.as_deref().map(parse_ts).transpose()?,
        created_at: parse_ts(&created_s)?,
        updated_at: parse_ts(&updated_s)?,
    })
}

fn parse_delivery_status(raw: &str) -> Result<DeliveryStatus, LedgerError> {
    match raw {
        "pending" => Ok(DeliveryStatus::Pending),
        "in_flight" => Ok(DeliveryStatus::InFlight),
        "delivered" => Ok(DeliveryStatus::Delivered),
        "dead_letter" => Ok(DeliveryStatus::DeadLetter),
        _ => Err(LedgerError::Storage(format!(
            "invalid delivery status '{raw}'"
        ))),
    }
}
