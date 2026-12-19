use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use chrono::Utc;
use meridian_core::{FaultInjector, FaultPoint, LedgerError, sign_webhook_payload};
use meridian_storage::SqliteLedgerStore;

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

pub trait WebhookTransport: Send + Sync {
    fn send<'a>(
        &'a self,
        url: &'a str,
        headers: Vec<(String, String)>,
        body: Vec<u8>,
    ) -> BoxFuture<'a, Result<u16, String>>;
}

pub struct ReqwestTransport {
    client: reqwest::Client,
}

impl ReqwestTransport {
    pub fn new(timeout: Duration) -> Result<Self, LedgerError> {
        let client = reqwest::Client::builder()
            .timeout(timeout)
            .build()
            .map_err(|e| LedgerError::Storage(format!("failed to build HTTP client: {e}")))?;
        Ok(Self { client })
    }
}

impl WebhookTransport for ReqwestTransport {
    fn send<'a>(
        &'a self,
        url: &'a str,
        headers: Vec<(String, String)>,
        body: Vec<u8>,
    ) -> BoxFuture<'a, Result<u16, String>> {
        Box::pin(async move {
            let mut req = self.client.post(url).body(body);
            for (k, v) in headers {
                req = req.header(k, v);
            }
            let resp = req.send().await.map_err(|e| e.to_string())?;
            Ok(resp.status().as_u16())
        })
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DispatchStats {
    pub leased: usize,
    pub delivered: usize,
    pub retried: usize,
    pub dead_lettered: usize,
    pub crashed_mid_flight: usize,
}

pub struct WebhookDispatcher {
    store: Arc<SqliteLedgerStore>,
    transport: Arc<dyn WebhookTransport>,
    worker_id: String,
    base_backoff_ms: u64,
    lease_secs: i64,
    fault_injector: Option<Arc<FaultInjector>>,
}

impl WebhookDispatcher {
    pub fn new(
        store: Arc<SqliteLedgerStore>,
        transport: Arc<dyn WebhookTransport>,
        worker_id: impl Into<String>,
    ) -> Self {
        let fault_injector = store.fault_injector();
        Self {
            store,
            transport,
            worker_id: worker_id.into(),
            base_backoff_ms: 50,
            lease_secs: 30,
            fault_injector,
        }
    }

    pub fn with_backoff_ms(mut self, base_backoff_ms: u64) -> Self {
        self.base_backoff_ms = base_backoff_ms;
        self
    }

    pub fn with_lease_secs(mut self, lease_secs: i64) -> Self {
        self.lease_secs = lease_secs;
        self
    }

    pub fn with_fault_injector(mut self, injector: Arc<FaultInjector>) -> Self {
        self.fault_injector = Some(injector);
        self
    }

    fn should_inject(&self, point: FaultPoint) -> bool {
        self.fault_injector
            .as_ref()
            .is_some_and(|inj| inj.should_trigger(point))
    }

    pub async fn tick(&self, batch_size: usize) -> Result<DispatchStats, LedgerError> {
        let deliveries =
            self.store
                .lease_due_deliveries(&self.worker_id, batch_size, self.lease_secs)?;
        let mut stats = DispatchStats {
            leased: deliveries.len(),
            ..DispatchStats::default()
        };

        for delivery in deliveries {
            if self.should_inject(FaultPoint::WebhookCrashMidFlight) {
                // Intentionally leave the delivery in_flight until lease expires / reconciler reclaims it.
                stats.crashed_mid_flight += 1;
                continue;
            }

            let now = Utc::now();
            let body_bytes = delivery.payload_json.as_bytes().to_vec();
            let sig = sign_webhook_payload(&delivery.endpoint_secret, now.timestamp(), &body_bytes)?;
            let headers = vec![
                ("Content-Type".to_string(), "application/json".to_string()),
                ("X-Meridian-Signature".to_string(), sig),
                (
                    "X-Meridian-Event-Id".to_string(),
                    delivery.outbox_event_id.clone(),
                ),
                ("X-Meridian-Delivery-Id".to_string(), delivery.id.clone()),
                (
                    "X-Meridian-Event-Type".to_string(),
                    delivery.event_type.clone(),
                ),
            ];

            let outcome = if self.should_inject(FaultPoint::WebhookTransportFailure) {
                Ok(503)
            } else {
                self.transport
                    .send(&delivery.endpoint_url, headers, body_bytes)
                    .await
            };

            match outcome {
                Ok(status) if (200..300).contains(&status) => {
                    self.store.mark_delivery_succeeded(&delivery.id, status)?;
                    stats.delivered += 1;
                }
                Ok(status) => {
                    let dead_letter = delivery.attempts >= delivery.max_attempts;
                    let backoff = compute_backoff_ms(self.base_backoff_ms, delivery.attempts);
                    let next_at = now + chrono::Duration::milliseconds(backoff as i64);
                    self.store.mark_delivery_failed(
                        &delivery.id,
                        Some(status),
                        &format!("non-2xx response status {status}"),
                        next_at,
                        dead_letter,
                    )?;
                    if dead_letter {
                        stats.dead_lettered += 1;
                    } else {
                        stats.retried += 1;
                    }
                }
                Err(err_msg) => {
                    let dead_letter = delivery.attempts >= delivery.max_attempts;
                    let backoff = compute_backoff_ms(self.base_backoff_ms, delivery.attempts);
                    let next_at = now + chrono::Duration::milliseconds(backoff as i64);
                    self.store.mark_delivery_failed(
                        &delivery.id,
                        None,
                        &err_msg,
                        next_at,
                        dead_letter,
                    )?;
                    if dead_letter {
                        stats.dead_lettered += 1;
                    } else {
                        stats.retried += 1;
                    }
                }
            }
        }

        Ok(stats)
    }

    pub async fn run_loop(
        self: Arc<Self>,
        interval: Duration,
        mut shutdown: tokio::sync::watch::Receiver<bool>,
    ) {
        let mut ticker = tokio::time::interval(interval);
        loop {
            tokio::select! {
                _ = ticker.tick() => {
                    if let Err(err) = self.tick(50).await {
                        tracing::warn!(error = %err, "webhook dispatcher tick failed");
                    }
                }
                changed = shutdown.changed() => {
                    if changed.is_err() || *shutdown.borrow() {
                        break;
                    }
                }
            }
        }
    }
}

fn compute_backoff_ms(base_ms: u64, attempts: u32) -> u64 {
    let exp = attempts.saturating_sub(1).min(12);
    base_ms.saturating_mul(1_u64 << exp).min(60_000)
}
