use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::types::Direction;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TrialBalanceCurrency {
    pub currency: String,
    pub total_debits: i128,
    pub total_credits: i128,
    pub assets: i128,
    pub liabilities: i128,
    pub equity: i128,
    pub revenue: i128,
    pub expenses: i128,
    pub balanced: bool,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum DiscrepancyKind {
    UnbalancedJournalEntry,
    AccountBalanceDrift,
    PendingBalanceDrift,
    TrialBalanceMismatch,
    AuditChainBroken,
    MissingOutboxEvent,
    OrphanedIdempotencyKey,
    DeadLetteredDelivery,
    StaleInFlightDelivery,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Critical,
    Warning,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Discrepancy {
    pub kind: DiscrepancyKind,
    pub severity: Severity,
    pub entity_id: String,
    pub details: String,
    pub expected: Option<String>,
    pub actual: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ReconciliationReport {
    pub generated_at: DateTime<Utc>,
    pub healthy: bool,
    pub entries_checked: usize,
    pub accounts_checked: usize,
    pub audit_records_checked: usize,
    pub outbox_events_checked: usize,
    pub trial_balance: Vec<TrialBalanceCurrency>,
    pub discrepancies: Vec<Discrepancy>,
    pub reclaimed_leases: usize,
}

/// One line of an external statement for a ledger account.
///
/// `amount` is a strictly positive magnitude, like a posting amount. `direction` is the side the
/// line falls on in *this ledger's* books, not the counterparty's: money arriving in an asset
/// account is a debit, even though the bank's own statement calls it a credit.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ExternalStatementLine {
    pub external_ref: String,
    pub currency: String,
    pub direction: Direction,
    pub amount: i64,
    pub timestamp: DateTime<Utc>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ExternalReconStatus {
    Matched,
    MissingInLedger,
    MissingInExternal,
    AmountMismatch,
}

/// Net result for one (reference, currency). Amounts are signed by the account's normal balance:
/// positive increases the account, negative decreases it.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ExternalReconciliationItem {
    pub status: ExternalReconStatus,
    pub external_ref: String,
    pub currency: String,
    pub ledger_amount: Option<i64>,
    pub external_amount: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ExternalReconciliationReport {
    pub account_id: String,
    pub generated_at: DateTime<Utc>,
    pub matched_count: usize,
    pub mismatch_count: usize,
    pub missing_in_ledger_count: usize,
    pub missing_in_external_count: usize,
    pub items: Vec<ExternalReconciliationItem>,
}
