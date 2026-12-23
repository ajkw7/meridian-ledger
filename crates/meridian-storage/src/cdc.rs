//! PostgreSQL logical replication / CDC consumer for `outbox_events` and
//! `audit_log` using the built-in `pgoutput` plugin.

use std::time::Duration;

use meridian_core::LedgerError;
use sqlx_core::error::Error as SqlxError;
use sqlx_core::query::query;
use sqlx_core::query_scalar::query_scalar;
use sqlx_core::row::Row;
use sqlx_postgres::PgPool;

use crate::pgoutput::{CdcEvent, PgLsn, PgOutputDecoder};

#[derive(Debug, Clone)]
pub struct CdcConfig {
    pub publication: String,
    pub slot_name: String,
    pub batch_size: i32,
    pub poll_interval: Duration,
}

impl Default for CdcConfig {
    fn default() -> Self {
        Self {
            publication: "meridian_cdc_pub".to_string(),
            slot_name: "meridian_cdc_slot".to_string(),
            batch_size: 256,
            poll_interval: Duration::from_millis(250),
        }
    }
}

/// Whole transactions read from the slot, in commit order.
#[derive(Debug, Clone, Default)]
pub struct CdcBatch {
    pub events: Vec<CdcEvent>,
    /// Everything before this position is covered by `events`, or concerns no event at all.
    end_lsn: Option<PgLsn>,
}

/// At-least-once logical replication consumer backed by a PostgreSQL
/// `pgoutput` logical replication slot.
pub struct PgCdcConsumer {
    pool: PgPool,
    config: CdcConfig,
    decoder: PgOutputDecoder,
    acknowledged: Option<PgLsn>,
}

impl PgCdcConsumer {
    pub fn new(pool: PgPool, config: CdcConfig) -> Result<Self, LedgerError> {
        validate_pg_ident(&config.publication, "publication")?;
        validate_pg_ident(&config.slot_name, "slot_name")?;
        if config.batch_size <= 0 {
            return Err(LedgerError::InvalidInput(
                "CDC batch_size must be positive".to_string(),
            ));
        }
        Ok(Self {
            pool,
            config,
            decoder: PgOutputDecoder::new(),
            acknowledged: None,
        })
    }

    pub fn config(&self) -> &CdcConfig {
        &self.config
    }

    /// Idempotently creates the publication for `outbox_events` and `audit_log`
    /// and the logical replication slot using `pgoutput`.
    pub async fn ensure_publication_and_slot(&self) -> Result<(), LedgerError> {
        let pub_exists: bool =
            query_scalar("SELECT EXISTS(SELECT 1 FROM pg_publication WHERE pubname = $1)")
                .bind(&self.config.publication)
                .fetch_one(&self.pool)
                .await
                .map_err(map_cdc_err)?;

        if !pub_exists {
            let sql = format!(
                "CREATE PUBLICATION {} FOR TABLE outbox_events, audit_log",
                self.quoted_publication()
            );
            unless_exists(query(&sql).execute(&self.pool).await)?;
        }

        let slot_exists: bool =
            query_scalar("SELECT EXISTS(SELECT 1 FROM pg_replication_slots WHERE slot_name = $1)")
                .bind(&self.config.slot_name)
                .fetch_one(&self.pool)
                .await
                .map_err(map_cdc_err)?;

        if !slot_exists {
            let created = query("SELECT pg_create_logical_replication_slot($1, 'pgoutput')")
                .bind(&self.config.slot_name)
                .execute(&self.pool)
                .await;
            unless_exists(created)?;
        }
        Ok(())
    }

    /// The publication name as an SQL identifier. PostgreSQL would fold an unquoted one to lower
    /// case, both in SQL and in the `publication_names` option.
    fn quoted_publication(&self) -> String {
        format!("\"{}\"", self.config.publication)
    }

    /// Peeks the next batch of `pgoutput` binary frames without advancing the
    /// slot cursor. Call [`Self::acknowledge`] after durably handling the batch.
    ///
    /// PostgreSQL only stops at `batch_size` between transactions, so a batch holds at least one
    /// whole transaction, however large that is.
    pub async fn poll_batch(&mut self) -> Result<CdcBatch, LedgerError> {
        // Read before peeking: if the peek then finds nothing, nothing up to here is of interest.
        let flushed: String = query_scalar("SELECT pg_current_wal_flush_lsn()::text")
            .fetch_one(&self.pool)
            .await
            .map_err(map_cdc_err)?;
        let rows = query(
            r#"
            SELECT lsn::text AS lsn_text, data
            FROM pg_logical_slot_peek_binary_changes(
                $1,
                NULL,
                $2,
                'proto_version', '1',
                'publication_names', $3
            )
            "#,
        )
        .bind(&self.config.slot_name)
        .bind(self.config.batch_size)
        .bind(self.quoted_publication())
        .fetch_all(&self.pool)
        .await
        .map_err(map_cdc_err)?;

        if rows.is_empty() {
            // Skips what other tables wrote, or the slot would retain that WAL for ever.
            return Ok(CdcBatch {
                events: Vec::new(),
                end_lsn: Some(PgLsn::parse(&flushed)?),
            });
        }
        let mut batch = CdcBatch::default();
        let mut open_transaction = Vec::new();
        for row in rows {
            let lsn_text: String = row.get("lsn_text");
            let data: Vec<u8> = row.get("data");
            let lsn = PgLsn::parse(&lsn_text)?;
            open_transaction.extend(self.decoder.decode_frame(lsn, &data)?);
            if let Some(end_lsn) = self.decoder.take_commit_end() {
                batch.events.append(&mut open_transaction);
                batch.end_lsn = Some(end_lsn);
            }
        }
        Ok(batch)
    }

    /// Advances the replication slot past `batch`. Call it only once every event of the batch has
    /// been handled: after a crash before this point the whole batch is delivered again.
    pub async fn acknowledge(&mut self, batch: &CdcBatch) -> Result<(), LedgerError> {
        let Some(end_lsn) = batch.end_lsn.filter(|lsn| self.acknowledged < Some(*lsn)) else {
            return Ok(());
        };
        query("SELECT pg_replication_slot_advance($1, $2::pg_lsn)")
            .bind(&self.config.slot_name)
            .bind(end_lsn.to_string())
            .execute(&self.pool)
            .await
            .map_err(map_cdc_err)?;
        self.acknowledged = Some(end_lsn);
        Ok(())
    }

    /// Drops the logical replication slot if it exists.
    pub async fn drop_slot(&self) -> Result<(), LedgerError> {
        let exists: bool =
            query_scalar("SELECT EXISTS(SELECT 1 FROM pg_replication_slots WHERE slot_name = $1)")
                .bind(&self.config.slot_name)
                .fetch_one(&self.pool)
                .await
                .map_err(map_cdc_err)?;
        if exists {
            query("SELECT pg_drop_replication_slot($1)")
                .bind(&self.config.slot_name)
                .execute(&self.pool)
                .await
                .map_err(map_cdc_err)?;
        }
        Ok(())
    }
}

fn validate_pg_ident(ident: &str, field: &str) -> Result<(), LedgerError> {
    let valid = !ident.is_empty()
        && ident.len() <= 63
        && ident
            .bytes()
            .next()
            .is_some_and(|b| b.is_ascii_alphabetic() || b == b'_')
        && ident
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_');
    if !valid {
        return Err(LedgerError::InvalidInput(format!(
            "invalid PostgreSQL identifier for {field}: '{ident}'"
        )));
    }
    Ok(())
}

/// Accepts the error of creating what another consumer has just created.
fn unless_exists<T>(created: Result<T, SqlxError>) -> Result<(), LedgerError> {
    match created {
        // duplicate_object, or the unique index of the catalog when both create it at once.
        Err(SqlxError::Database(err))
            if matches!(err.code().as_deref(), Some("42710" | "23505")) =>
        {
            Ok(())
        }
        Err(err) => Err(map_cdc_err(err)),
        Ok(_) => Ok(()),
    }
}

fn map_cdc_err(err: SqlxError) -> LedgerError {
    LedgerError::Storage(format!("postgres cdc error: {err}"))
}
