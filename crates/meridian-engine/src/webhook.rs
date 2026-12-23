use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use chrono::Utc;
use meridian_core::{
    FaultInjector, FaultPoint, LedgerError, WebhookDelivery, check_webhook_target, is_internal_ip,
    sign_webhook_payload, validate_webhook_url,
};
use meridian_storage::SqliteLedgerStore;
use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use tokio::sync::Semaphore;
use tokio::task::JoinSet;

/// Deliveries sent at once, in total and to any one endpoint. A delivery is leased only when it can
/// be sent immediately, so its lease has to outlast a single request and not a whole batch.
const MAX_PARALLEL: usize = 32;
const MAX_PARALLEL_PER_ENDPOINT: usize = 8;

const BASE_BACKOFF_MS: u64 = 5_000;
const MAX_BACKOFF_MS: u64 = 3_600_000;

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
    allow_internal_targets: bool,
}

impl ReqwestTransport {
    /// Builds a transport that refuses to connect to loopback, private and link-local addresses.
    pub fn new(timeout: Duration) -> Result<Self, LedgerError> {
        // A proxy would resolve names itself and so bypass the address check.
        let builder = reqwest::Client::builder()
            .no_proxy()
            .dns_resolver(Arc::new(PublicOnlyResolver));
        Self::build(builder, timeout, false)
    }

    /// Like [`Self::new`], but may also deliver to internal addresses.
    pub fn allowing_internal_targets(timeout: Duration) -> Result<Self, LedgerError> {
        Self::build(reqwest::Client::builder(), timeout, true)
    }

    fn build(
        builder: reqwest::ClientBuilder,
        timeout: Duration,
        allow_internal_targets: bool,
    ) -> Result<Self, LedgerError> {
        let client = builder
            .timeout(timeout)
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|e| LedgerError::Storage(format!("failed to build HTTP client: {e}")))?;
        Ok(Self {
            client,
            allow_internal_targets,
        })
    }
}

/// Resolves names at connection time and drops internal addresses, so a public name cannot be
/// pointed at an internal host after it was registered.
struct PublicOnlyResolver;

impl Resolve for PublicOnlyResolver {
    fn resolve(&self, name: Name) -> Resolving {
        Box::pin(async move {
            let addrs: Vec<_> = tokio::net::lookup_host((name.as_str(), 0))
                .await?
                .filter(|addr| !is_internal_ip(addr.ip()))
                .collect();
            if addrs.is_empty() {
                return Err("webhook host resolves only to internal addresses".into());
            }
            Ok(Box::new(addrs.into_iter()) as Addrs)
        })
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
            if !self.allow_internal_targets {
                // IP literals never reach the resolver.
                validate_webhook_url(url)
                    .and_then(|u| check_webhook_target(&u))
                    .map_err(|e| e.to_string())?;
            }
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
    /// Deliveries whose outcome could not be recorded; they are retried once the lease expires.
    pub errors: usize,
}

impl DispatchStats {
    fn add(&mut self, other: &Self) {
        self.leased += other.leased;
        self.delivered += other.delivered;
        self.retried += other.retried;
        self.dead_lettered += other.dead_lettered;
        self.crashed_mid_flight += other.crashed_mid_flight;
        self.errors += other.errors;
    }
}

#[derive(Clone)]
pub struct WebhookDispatcher {
    store: Arc<SqliteLedgerStore>,
    transport: Arc<dyn WebhookTransport>,
    worker_id: String,
    base_backoff_ms: u64,
    lease_secs: i64,
    fault_injector: Option<Arc<FaultInjector>>,
    permits: Arc<Semaphore>,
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
            base_backoff_ms: BASE_BACKOFF_MS,
            lease_secs: 30,
            fault_injector,
            permits: Arc::new(Semaphore::new(MAX_PARALLEL)),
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

    /// Sends up to `batch_size` due deliveries to each endpoint, endpoints in parallel, and waits
    /// for all of them.
    pub async fn tick(&self, batch_size: usize) -> Result<DispatchStats, LedgerError> {
        let mut tasks = JoinSet::new();
        for endpoint_id in self.store.endpoints_with_due_deliveries()? {
            tasks.spawn(self.clone().drain_endpoint(endpoint_id, batch_size));
        }
        Ok(collect_stats(tasks).await)
    }

    async fn drain_endpoint(self, endpoint_id: String, mut budget: usize) -> DispatchStats {
        let mut stats = DispatchStats::default();
        while budget > 0 {
            let want = budget.min(MAX_PARALLEL_PER_ENDPOINT);
            let Ok(mut permits) = self.permits.acquire_many(want as u32).await else {
                break;
            };
            let leased = self.store.lease_due_deliveries(
                &self.worker_id,
                &endpoint_id,
                want,
                self.lease_secs,
            );
            let deliveries = match leased {
                Ok(deliveries) => deliveries,
                Err(err) => {
                    tracing::warn!(error = %err, endpoint_id, "leasing webhook deliveries failed");
                    stats.errors += 1;
                    break;
                }
            };
            let count = deliveries.len();
            stats.leased += count;
            budget -= count;
            drop(permits.split(want - count));

            let mut sends = JoinSet::new();
            for delivery in deliveries {
                let dispatcher = self.clone();
                sends.spawn(async move { dispatcher.deliver(&delivery).await });
            }
            stats.add(&collect_stats(sends).await);
            if count < want {
                break;
            }
        }
        stats
    }

    async fn deliver(&self, delivery: &WebhookDelivery) -> DispatchStats {
        let mut stats = DispatchStats::default();
        if self.should_inject(FaultPoint::WebhookCrashMidFlight) {
            // Intentionally leave the delivery in_flight until lease expires / reconciler reclaims it.
            stats.crashed_mid_flight = 1;
            return stats;
        }
        match self.send_and_record(delivery).await {
            Ok(outcome) => outcome,
            Err(err) => {
                tracing::warn!(error = %err, delivery_id = %delivery.id, "webhook delivery error");
                stats.errors = 1;
                stats
            }
        }
    }

    async fn send_and_record(
        &self,
        delivery: &WebhookDelivery,
    ) -> Result<DispatchStats, LedgerError> {
        let mut stats = DispatchStats::default();
        let body_bytes = delivery.payload_json.as_bytes().to_vec();
        let sig = sign_webhook_payload(
            &delivery.endpoint_secret,
            Utc::now().timestamp(),
            &body_bytes,
        )?;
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

        let (http_status, error_msg) = match outcome {
            Ok(status) if (200..300).contains(&status) => {
                self.store.mark_delivery_succeeded(
                    &delivery.id,
                    &self.worker_id,
                    delivery.attempts,
                    status,
                )?;
                stats.delivered = 1;
                return Ok(stats);
            }
            Ok(status) => (Some(status), format!("non-2xx response status {status}")),
            Err(err_msg) => (None, err_msg),
        };
        let dead_letter = delivery.attempts >= delivery.max_attempts;
        let backoff = compute_backoff_ms(self.base_backoff_ms, delivery.attempts);
        self.store.mark_delivery_failed(
            &delivery.id,
            &self.worker_id,
            delivery.attempts,
            http_status,
            &error_msg,
            Utc::now() + chrono::Duration::milliseconds(backoff as i64),
            dead_letter,
        )?;
        if dead_letter {
            stats.dead_lettered = 1;
        } else {
            stats.retried = 1;
        }
        Ok(stats)
    }

    /// Dispatches until shutdown. Each endpoint is drained by its own task, so a slow endpoint only
    /// holds up its own deliveries.
    pub async fn run_loop(
        self: Arc<Self>,
        interval: Duration,
        mut shutdown: tokio::sync::watch::Receiver<bool>,
    ) {
        let mut ticker = tokio::time::interval(interval);
        let mut tasks = JoinSet::new();
        let mut draining: HashMap<tokio::task::Id, String> = HashMap::new();
        loop {
            tokio::select! {
                _ = ticker.tick() => {
                    let due = match self.store.endpoints_with_due_deliveries() {
                        Ok(due) => due,
                        Err(err) => {
                            tracing::warn!(error = %err, "webhook dispatcher tick failed");
                            continue;
                        }
                    };
                    for endpoint_id in due {
                        if draining.values().any(|busy| *busy == endpoint_id) {
                            continue;
                        }
                        let dispatcher = (*self).clone();
                        let task = tasks.spawn(dispatcher.drain_endpoint(endpoint_id.clone(), 50));
                        draining.insert(task.id(), endpoint_id);
                    }
                }
                Some(done) = tasks.join_next_with_id(), if !tasks.is_empty() => {
                    let id = match &done {
                        Ok((id, _)) => *id,
                        Err(err) => err.id(),
                    };
                    draining.remove(&id);
                }
                changed = shutdown.changed() => {
                    if changed.is_err() || *shutdown.borrow() {
                        break;
                    }
                }
            }
        }
        // Let requests already on the wire finish, so their outcome is recorded.
        while tasks.join_next().await.is_some() {}
    }
}

async fn collect_stats(mut tasks: JoinSet<DispatchStats>) -> DispatchStats {
    let mut total = DispatchStats::default();
    while let Some(done) = tasks.join_next().await {
        match done {
            Ok(stats) => total.add(&stats),
            Err(err) => {
                tracing::warn!(error = %err, "webhook delivery task failed");
                total.errors += 1;
            }
        }
    }
    total
}

fn compute_backoff_ms(base_ms: u64, attempts: u32) -> u64 {
    let exp = attempts.saturating_sub(1).min(20);
    base_ms.saturating_mul(1_u64 << exp).min(MAX_BACKOFF_MS)
}

#[cfg(test)]
mod tests {
    use super::*;
    use meridian_core::DELIVERY_MAX_ATTEMPTS;

    #[test]
    fn default_retries_span_hours() {
        let total_ms: u64 = (1..DELIVERY_MAX_ATTEMPTS)
            .map(|attempt| compute_backoff_ms(BASE_BACKOFF_MS, attempt))
            .sum();
        let hours = total_ms / 3_600_000;
        assert!((6..=24).contains(&hours), "retry horizon is {hours} h");
    }
}
