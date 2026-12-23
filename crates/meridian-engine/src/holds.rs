use std::sync::Arc;
use std::time::Duration;

use meridian_core::LedgerError;
use meridian_storage::SqliteLedgerStore;

/// Releases the funds of holds whose expiry has passed.
pub struct HoldExpirer {
    store: Arc<SqliteLedgerStore>,
}

impl HoldExpirer {
    pub fn new(store: Arc<SqliteLedgerStore>) -> Self {
        Self { store }
    }

    /// Expires every hold that is due and returns how many this call released. A hold that fails is
    /// logged and left for the next call, without holding up the others.
    pub fn expire_due(&self) -> Result<usize, LedgerError> {
        let mut expired = 0;
        for id in self.store.due_hold_ids()? {
            match self.store.expire_hold(&id) {
                Ok(Some(_)) => expired += 1,
                // Captured, voided or expired by someone else in the meantime.
                Ok(None) => {}
                Err(err) => tracing::warn!(error = %err, hold_id = %id, "expiring hold failed"),
            }
        }
        Ok(expired)
    }

    /// Calls [`Self::expire_due`] at once and then every `interval`, until shutdown.
    pub async fn run_loop(
        self: Arc<Self>,
        interval: Duration,
        mut shutdown: tokio::sync::watch::Receiver<bool>,
    ) {
        let mut ticker = tokio::time::interval(interval);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                _ = ticker.tick() => {
                    let expirer = self.clone();
                    // A backlog can take a while, so keep it off the async workers.
                    match tokio::task::spawn_blocking(move || expirer.expire_due()).await {
                        Ok(Ok(_)) => {}
                        Ok(Err(err)) => tracing::warn!(error = %err, "looking for expired holds failed"),
                        Err(err) => tracing::warn!(error = %err, "hold expiry task failed"),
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
