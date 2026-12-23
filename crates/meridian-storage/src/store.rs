//! Backend-agnostic async ledger handle keeping SQLite WAL as the zero-setup
//! default while allowing optional PostgreSQL (`sqlx`) storage.

use chrono::{DateTime, Utc};
use meridian_core::{
    Account, AccountPosting, AuditRecord, CaptureHoldRequest, CreateAccountRequest,
    CreateCurrencyRequest, Currency, DeliveryStatus, JournalEntry, LedgerError, OutboxEvent,
    PostEntryRequest, PostEntryResult, RegisterWebhookRequest, ReverseEntryRequest,
    VoidHoldRequest, WebhookDelivery, WebhookEndpoint, check_webhook_target, validate_webhook_url,
};

use crate::page::{Page, PageRequest};
use crate::sqlite::{LedgerSnapshot, SqliteLedgerStore};

#[cfg(feature = "postgres")]
use crate::postgres::PostgresLedgerStore;

#[derive(Clone)]
pub enum LedgerStore {
    Sqlite(SqliteLedgerStore),
    #[cfg(feature = "postgres")]
    Postgres(PostgresLedgerStore),
}

impl LedgerStore {
    pub fn backend_name(&self) -> &'static str {
        match self {
            Self::Sqlite(_) => "sqlite",
            #[cfg(feature = "postgres")]
            Self::Postgres(_) => "postgres",
        }
    }

    pub async fn create_currency(
        &self,
        req: &CreateCurrencyRequest,
    ) -> Result<Currency, LedgerError> {
        match self {
            Self::Sqlite(s) => s.create_currency(req),
            #[cfg(feature = "postgres")]
            Self::Postgres(p) => p.create_currency(req).await,
        }
    }

    pub async fn list_currencies(&self) -> Result<Vec<Currency>, LedgerError> {
        match self {
            Self::Sqlite(s) => s.list_currencies(),
            #[cfg(feature = "postgres")]
            Self::Postgres(p) => p.list_currencies().await,
        }
    }

    pub async fn currencies_page(&self, page: &PageRequest) -> Result<Page<Currency>, LedgerError> {
        match self {
            Self::Sqlite(s) => s.currencies_page(page),
            #[cfg(feature = "postgres")]
            Self::Postgres(p) => p.currencies_page(page).await,
        }
    }

    pub async fn create_account(&self, req: &CreateAccountRequest) -> Result<Account, LedgerError> {
        match self {
            Self::Sqlite(s) => s.create_account(req),
            #[cfg(feature = "postgres")]
            Self::Postgres(p) => p.create_account(req).await,
        }
    }

    pub async fn get_account(&self, account_id: &str) -> Result<Account, LedgerError> {
        match self {
            Self::Sqlite(s) => s.get_account(account_id),
            #[cfg(feature = "postgres")]
            Self::Postgres(p) => p.get_account(account_id).await,
        }
    }

    pub async fn get_account_by_code(&self, code: &str) -> Result<Account, LedgerError> {
        match self {
            Self::Sqlite(s) => s.get_account_by_code(code),
            #[cfg(feature = "postgres")]
            Self::Postgres(p) => p.get_account_by_code(code).await,
        }
    }

    pub async fn list_accounts(&self) -> Result<Vec<Account>, LedgerError> {
        match self {
            Self::Sqlite(s) => s.list_accounts(),
            #[cfg(feature = "postgres")]
            Self::Postgres(p) => p.list_accounts().await,
        }
    }

    pub async fn accounts_page(&self, page: &PageRequest) -> Result<Page<Account>, LedgerError> {
        match self {
            Self::Sqlite(s) => s.accounts_page(page),
            #[cfg(feature = "postgres")]
            Self::Postgres(p) => p.accounts_page(page).await,
        }
    }

    pub async fn set_account_frozen(
        &self,
        account_id: &str,
        frozen: bool,
        actor: &str,
    ) -> Result<Account, LedgerError> {
        match self {
            Self::Sqlite(s) => s.set_account_frozen(account_id, frozen, actor),
            #[cfg(feature = "postgres")]
            Self::Postgres(p) => p.set_account_frozen(account_id, frozen, actor).await,
        }
    }

    pub async fn post_entry(&self, req: &PostEntryRequest) -> Result<PostEntryResult, LedgerError> {
        match self {
            Self::Sqlite(s) => s.post_entry(req),
            #[cfg(feature = "postgres")]
            Self::Postgres(p) => p.post_entry(req).await,
        }
    }

    pub async fn reverse_entry(
        &self,
        req: &ReverseEntryRequest,
    ) -> Result<PostEntryResult, LedgerError> {
        match self {
            Self::Sqlite(s) => s.reverse_entry(req),
            #[cfg(feature = "postgres")]
            Self::Postgres(p) => p.reverse_entry(req).await,
        }
    }

    pub async fn capture_hold(
        &self,
        req: &CaptureHoldRequest,
    ) -> Result<PostEntryResult, LedgerError> {
        match self {
            Self::Sqlite(s) => s.capture_hold(req),
            #[cfg(feature = "postgres")]
            Self::Postgres(p) => p.capture_hold(req).await,
        }
    }

    pub async fn void_hold(&self, req: &VoidHoldRequest) -> Result<PostEntryResult, LedgerError> {
        match self {
            Self::Sqlite(s) => s.void_hold(req),
            #[cfg(feature = "postgres")]
            Self::Postgres(p) => p.void_hold(req).await,
        }
    }

    pub async fn get_entry(&self, entry_id: &str) -> Result<JournalEntry, LedgerError> {
        match self {
            Self::Sqlite(s) => s.get_entry(entry_id),
            #[cfg(feature = "postgres")]
            Self::Postgres(p) => p.get_entry(entry_id).await,
        }
    }

    pub async fn open_holds_page(
        &self,
        page: &PageRequest,
    ) -> Result<Page<JournalEntry>, LedgerError> {
        match self {
            Self::Sqlite(s) => s.open_holds_page(page),
            #[cfg(feature = "postgres")]
            Self::Postgres(p) => p.open_holds_page(page).await,
        }
    }

    pub async fn account_postings_page(
        &self,
        account_id: &str,
        page: &PageRequest,
    ) -> Result<Page<AccountPosting>, LedgerError> {
        match self {
            Self::Sqlite(s) => s.account_postings_page(account_id, page),
            #[cfg(feature = "postgres")]
            Self::Postgres(p) => p.account_postings_page(account_id, page).await,
        }
    }

    pub async fn list_audit_records(&self) -> Result<Vec<AuditRecord>, LedgerError> {
        match self {
            Self::Sqlite(s) => s.list_audit_records(),
            #[cfg(feature = "postgres")]
            Self::Postgres(p) => p.list_audit_records().await,
        }
    }

    pub async fn list_outbox_events(&self) -> Result<Vec<OutboxEvent>, LedgerError> {
        match self {
            Self::Sqlite(s) => s.list_outbox_events(),
            #[cfg(feature = "postgres")]
            Self::Postgres(p) => p.list_outbox_events().await,
        }
    }

    pub async fn register_webhook(
        &self,
        req: &RegisterWebhookRequest,
        allow_internal: bool,
    ) -> Result<WebhookEndpoint, LedgerError> {
        if !allow_internal {
            check_webhook_target(&validate_webhook_url(req.url.trim())?)?;
        }
        match self {
            Self::Sqlite(s) => s.register_webhook(req),
            #[cfg(feature = "postgres")]
            Self::Postgres(p) => p.register_webhook(req).await,
        }
    }

    pub async fn list_webhooks(&self) -> Result<Vec<WebhookEndpoint>, LedgerError> {
        match self {
            Self::Sqlite(s) => s.list_webhooks(),
            #[cfg(feature = "postgres")]
            Self::Postgres(p) => p.list_webhooks().await,
        }
    }

    pub async fn set_webhook_active(
        &self,
        endpoint_id: &str,
        active: bool,
        actor: &str,
    ) -> Result<WebhookEndpoint, LedgerError> {
        match self {
            Self::Sqlite(s) => s.set_webhook_active(endpoint_id, active, actor),
            #[cfg(feature = "postgres")]
            Self::Postgres(p) => p.set_webhook_active(endpoint_id, active, actor).await,
        }
    }

    pub async fn list_deliveries(
        &self,
        status: Option<DeliveryStatus>,
    ) -> Result<Vec<WebhookDelivery>, LedgerError> {
        match self {
            Self::Sqlite(s) => s.list_deliveries(status),
            #[cfg(feature = "postgres")]
            Self::Postgres(p) => p.list_deliveries(status).await,
        }
    }

    pub async fn due_hold_ids(&self) -> Result<Vec<String>, LedgerError> {
        match self {
            Self::Sqlite(s) => s.due_hold_ids(),
            #[cfg(feature = "postgres")]
            Self::Postgres(p) => p.due_hold_ids().await,
        }
    }

    pub async fn expire_hold(&self, entry_id: &str) -> Result<Option<JournalEntry>, LedgerError> {
        match self {
            Self::Sqlite(s) => s.expire_hold(entry_id),
            #[cfg(feature = "postgres")]
            Self::Postgres(p) => p.expire_hold(entry_id).await,
        }
    }

    pub async fn all_journal_entries_with_postings(
        &self,
    ) -> Result<Vec<JournalEntry>, LedgerError> {
        match self {
            Self::Sqlite(s) => s.all_journal_entries_with_postings(),
            #[cfg(feature = "postgres")]
            Self::Postgres(p) => p.all_journal_entries_with_postings().await,
        }
    }

    pub async fn audit_records_page(
        &self,
        page: &PageRequest,
    ) -> Result<Page<AuditRecord>, LedgerError> {
        match self {
            Self::Sqlite(s) => s.audit_records_page(page),
            #[cfg(feature = "postgres")]
            Self::Postgres(p) => p.audit_records_page(page).await,
        }
    }

    pub async fn webhooks_page(
        &self,
        page: &PageRequest,
    ) -> Result<Page<WebhookEndpoint>, LedgerError> {
        match self {
            Self::Sqlite(s) => s.webhooks_page(page),
            #[cfg(feature = "postgres")]
            Self::Postgres(p) => p.webhooks_page(page).await,
        }
    }

    pub async fn deliveries_page(
        &self,
        status: Option<DeliveryStatus>,
        page: &PageRequest,
    ) -> Result<Page<WebhookDelivery>, LedgerError> {
        match self {
            Self::Sqlite(s) => s.deliveries_page(status, page),
            #[cfg(feature = "postgres")]
            Self::Postgres(p) => p.deliveries_page(status, page).await,
        }
    }

    pub async fn endpoints_with_due_deliveries(&self) -> Result<Vec<String>, LedgerError> {
        match self {
            Self::Sqlite(s) => s.endpoints_with_due_deliveries(),
            #[cfg(feature = "postgres")]
            Self::Postgres(p) => p.endpoints_with_due_deliveries().await,
        }
    }

    pub async fn lease_due_deliveries(
        &self,
        worker_id: &str,
        endpoint_id: &str,
        limit: usize,
        lease_secs: i64,
    ) -> Result<Vec<WebhookDelivery>, LedgerError> {
        match self {
            Self::Sqlite(s) => s.lease_due_deliveries(worker_id, endpoint_id, limit, lease_secs),
            #[cfg(feature = "postgres")]
            Self::Postgres(p) => {
                p.lease_due_deliveries(worker_id, endpoint_id, limit, lease_secs)
                    .await
            }
        }
    }

    pub async fn force_expire_in_flight_leases(&self) -> Result<usize, LedgerError> {
        match self {
            Self::Sqlite(s) => s.force_expire_in_flight_leases(),
            #[cfg(feature = "postgres")]
            Self::Postgres(p) => p.force_expire_in_flight_leases().await,
        }
    }

    pub async fn mark_delivery_succeeded(
        &self,
        delivery_id: &str,
        worker_id: &str,
        attempt: u32,
        http_status: u16,
    ) -> Result<(), LedgerError> {
        match self {
            Self::Sqlite(s) => {
                s.mark_delivery_succeeded(delivery_id, worker_id, attempt, http_status)
            }
            #[cfg(feature = "postgres")]
            Self::Postgres(p) => {
                p.mark_delivery_succeeded(delivery_id, worker_id, attempt, http_status)
                    .await
            }
        }
    }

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
        match self {
            Self::Sqlite(s) => s.mark_delivery_failed(
                delivery_id,
                worker_id,
                attempt,
                http_status,
                error_msg,
                next_attempt_at,
                dead_letter,
            ),
            #[cfg(feature = "postgres")]
            Self::Postgres(p) => {
                p.mark_delivery_failed(
                    delivery_id,
                    worker_id,
                    attempt,
                    http_status,
                    error_msg,
                    next_attempt_at,
                    dead_letter,
                )
                .await
            }
        }
    }

    pub async fn replay_dead_letter(
        &self,
        delivery_id: &str,
    ) -> Result<WebhookDelivery, LedgerError> {
        match self {
            Self::Sqlite(s) => s.replay_dead_letter(delivery_id),
            #[cfg(feature = "postgres")]
            Self::Postgres(p) => p.replay_dead_letter(delivery_id).await,
        }
    }

    pub async fn reclaim_stale_leases(&self) -> Result<usize, LedgerError> {
        match self {
            Self::Sqlite(s) => s.reclaim_stale_leases(),
            #[cfg(feature = "postgres")]
            Self::Postgres(p) => p.reclaim_stale_leases().await,
        }
    }

    pub async fn read_snapshot(&self) -> Result<LedgerSnapshot, LedgerError> {
        match self {
            Self::Sqlite(s) => s.read_snapshot(),
            #[cfg(feature = "postgres")]
            Self::Postgres(p) => p.read_snapshot().await,
        }
    }
}
