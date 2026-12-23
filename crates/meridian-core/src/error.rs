use chrono::{DateTime, Utc};
use thiserror::Error;

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum LedgerError {
    #[error("invalid input: {0}")]
    InvalidInput(String),

    #[error("currency not found: {0}")]
    CurrencyNotFound(String),

    #[error("account not found: {0}")]
    AccountNotFound(String),

    #[error("account code already exists: {0}")]
    DuplicateAccountCode(String),

    #[error("account is frozen: {0}")]
    AccountFrozen(String),

    #[error(
        "currency mismatch on account {account_id}: account is {account_currency}, posting is {posting_currency}"
    )]
    CurrencyMismatch {
        account_id: String,
        account_currency: String,
        posting_currency: String,
    },

    #[error("unbalanced entry for {currency}: debits={debits}, credits={credits}")]
    UnbalancedEntry {
        currency: String,
        debits: i128,
        credits: i128,
    },

    #[error(
        "insufficient funds on account {account_id} ({currency}): available={available}, required={required}"
    )]
    InsufficientFunds {
        account_id: String,
        currency: String,
        available: i64,
        required: i64,
    },

    #[error(
        "balance limit exceeded on account {account_id} ({currency}): projected={projected}, limit={limit}"
    )]
    BalanceLimitExceeded {
        account_id: String,
        currency: String,
        projected: i64,
        limit: i64,
    },

    #[error(
        "optimistic concurrency conflict on account {account_id}: expected version {expected}, actual version {actual}"
    )]
    VersionConflict {
        account_id: String,
        expected: u64,
        actual: u64,
    },

    #[error("idempotency key conflict for scope '{scope}' and key '{key}': payload mismatch")]
    IdempotencyConflict { key: String, scope: String },

    #[error("journal entry not found: {0}")]
    EntryNotFound(String),

    #[error("journal entry already reversed: {0}")]
    AlreadyReversed(String),

    #[error("invalid hold state for entry {entry_id}: status is {status}")]
    InvalidHoldState { entry_id: String, status: String },

    #[error("hold {entry_id} expired at {expires_at}")]
    HoldExpired {
        entry_id: String,
        expires_at: DateTime<Utc>,
    },

    #[error(
        "invalid capture amount for hold {entry_id}: requested={requested}, original={original}"
    )]
    InvalidCaptureAmount {
        entry_id: String,
        requested: i64,
        original: i64,
    },

    #[error("serialization failure: {0}")]
    SerializationFailure(String),

    #[error("fault injected at {0}")]
    FaultInjected(String),

    #[error("webhook endpoint not found: {0}")]
    WebhookNotFound(String),

    #[error("webhook delivery not found: {0}")]
    DeliveryNotFound(String),

    #[error("webhook delivery {delivery_id} is {status}, expected {expected}")]
    InvalidDeliveryState {
        delivery_id: String,
        status: String,
        expected: String,
    },

    #[error("storage error: {0}")]
    Storage(String),

    #[error("arithmetic overflow")]
    ArithmeticOverflow,
}

impl LedgerError {
    pub fn is_retryable(&self) -> bool {
        matches!(self, Self::SerializationFailure(_))
    }

    pub fn code(&self) -> &'static str {
        match self {
            Self::InvalidInput(_) => "invalid_input",
            Self::CurrencyNotFound(_) => "currency_not_found",
            Self::AccountNotFound(_) => "account_not_found",
            Self::DuplicateAccountCode(_) => "duplicate_account_code",
            Self::AccountFrozen(_) => "account_frozen",
            Self::CurrencyMismatch { .. } => "currency_mismatch",
            Self::UnbalancedEntry { .. } => "unbalanced_entry",
            Self::InsufficientFunds { .. } => "insufficient_funds",
            Self::BalanceLimitExceeded { .. } => "balance_limit_exceeded",
            Self::VersionConflict { .. } => "version_conflict",
            Self::IdempotencyConflict { .. } => "idempotency_conflict",
            Self::EntryNotFound(_) => "entry_not_found",
            Self::AlreadyReversed(_) => "already_reversed",
            Self::InvalidHoldState { .. } => "invalid_hold_state",
            Self::HoldExpired { .. } => "hold_expired",
            Self::InvalidCaptureAmount { .. } => "invalid_capture_amount",
            Self::SerializationFailure(_) => "serialization_failure",
            Self::FaultInjected(_) => "fault_injected",
            Self::WebhookNotFound(_) => "webhook_not_found",
            Self::DeliveryNotFound(_) => "delivery_not_found",
            Self::InvalidDeliveryState { .. } => "invalid_delivery_state",
            Self::Storage(_) => "storage_error",
            Self::ArithmeticOverflow => "arithmetic_overflow",
        }
    }
}
