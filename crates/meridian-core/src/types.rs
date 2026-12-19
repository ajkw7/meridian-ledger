use std::collections::BTreeMap;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::error::LedgerError;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Currency {
    pub code: String,
    pub exponent: u8,
    pub name: String,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CreateCurrencyRequest {
    pub code: String,
    pub exponent: u8,
    pub name: String,
}

pub fn validate_currency_code(code: &str) -> Result<String, LedgerError> {
    let trimmed = code.trim();
    if trimmed.len() < 3 || trimmed.len() > 8 {
        return Err(LedgerError::InvalidInput(format!(
            "currency code '{trimmed}' must be 3-8 ASCII alphanumeric characters"
        )));
    }
    if !trimmed.chars().all(|c| c.is_ascii_alphanumeric()) {
        return Err(LedgerError::InvalidInput(format!(
            "currency code '{trimmed}' must be ASCII alphanumeric"
        )));
    }
    Ok(trimmed.to_ascii_uppercase())
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case")]
pub enum AccountType {
    Asset,
    Liability,
    Equity,
    Revenue,
    Expense,
}

impl AccountType {
    pub fn is_debit_normal(self) -> bool {
        matches!(self, Self::Asset | Self::Expense)
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Asset => "asset",
            Self::Liability => "liability",
            Self::Equity => "equity",
            Self::Revenue => "revenue",
            Self::Expense => "expense",
        }
    }

    pub fn parse(s: &str) -> Result<Self, LedgerError> {
        match s {
            "asset" => Ok(Self::Asset),
            "liability" => Ok(Self::Liability),
            "equity" => Ok(Self::Equity),
            "revenue" => Ok(Self::Revenue),
            "expense" => Ok(Self::Expense),
            other => Err(LedgerError::InvalidInput(format!(
                "unknown account type: {other}"
            ))),
        }
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case")]
pub enum Direction {
    Debit,
    Credit,
}

impl Direction {
    pub fn opposite(self) -> Self {
        match self {
            Self::Debit => Self::Credit,
            Self::Credit => Self::Debit,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Debit => "debit",
            Self::Credit => "credit",
        }
    }

    pub fn parse(s: &str) -> Result<Self, LedgerError> {
        match s {
            "debit" => Ok(Self::Debit),
            "credit" => Ok(Self::Credit),
            other => Err(LedgerError::InvalidInput(format!(
                "unknown direction: {other}"
            ))),
        }
    }
}

/// Computes the signed balance delta in an account's normal balance convention.
/// - Asset / Expense: Debit increases (+), Credit decreases (-).
/// - Liability / Equity / Revenue: Credit increases (+), Debit decreases (-).
pub fn normal_delta(
    account_type: AccountType,
    direction: Direction,
    amount: i64,
) -> Result<i64, LedgerError> {
    if amount <= 0 {
        return Err(LedgerError::InvalidInput(
            "posting amount must be strictly positive".to_string(),
        ));
    }
    let increases = match (account_type.is_debit_normal(), direction) {
        (true, Direction::Debit) | (false, Direction::Credit) => true,
        (true, Direction::Credit) | (false, Direction::Debit) => false,
    };
    if increases {
        Ok(amount)
    } else {
        amount.checked_neg().ok_or(LedgerError::ArithmeticOverflow)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Account {
    pub id: String,
    pub code: String,
    pub name: String,
    pub account_type: AccountType,
    pub currency: String,
    pub allow_negative: bool,
    pub min_balance: Option<i64>,
    pub max_balance: Option<i64>,
    pub frozen: bool,
    pub posted_balance: i64,
    pub pending_increase: i64,
    pub pending_decrease: i64,
    pub version: u64,
    pub metadata: BTreeMap<String, String>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

impl Account {
    pub fn available_balance(&self) -> Result<i64, LedgerError> {
        self.posted_balance
            .checked_sub(self.pending_decrease)
            .ok_or(LedgerError::ArithmeticOverflow)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CreateAccountRequest {
    pub code: String,
    pub name: String,
    pub account_type: AccountType,
    pub currency: String,
    #[serde(default)]
    pub allow_negative: bool,
    #[serde(default)]
    pub min_balance: Option<i64>,
    #[serde(default)]
    pub max_balance: Option<i64>,
    #[serde(default)]
    pub metadata: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum EntryStatus {
    Pending,
    Posted,
    Captured,
    Voided,
}

impl EntryStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Posted => "posted",
            Self::Captured => "captured",
            Self::Voided => "voided",
        }
    }

    pub fn parse(s: &str) -> Result<Self, LedgerError> {
        match s {
            "pending" => Ok(Self::Pending),
            "posted" => Ok(Self::Posted),
            "captured" => Ok(Self::Captured),
            "voided" => Ok(Self::Voided),
            other => Err(LedgerError::InvalidInput(format!(
                "unknown entry status: {other}"
            ))),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FxQuote {
    pub base_currency: String,
    pub quote_currency: String,
    pub rate_numerator: u64,
    pub rate_denominator: u64,
    #[serde(default)]
    pub clearing_account_codes: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PostingInput {
    pub account_id: String,
    pub direction: Direction,
    pub amount: i64,
    pub currency: String,
    #[serde(default)]
    pub memo: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Posting {
    pub id: String,
    pub entry_id: String,
    pub ordinal: u32,
    pub account_id: String,
    pub direction: Direction,
    pub amount: i64,
    pub currency: String,
    pub memo: Option<String>,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PostEntryRequest {
    #[serde(default)]
    pub idempotency_key: String,
    pub description: String,
    #[serde(default)]
    pub external_ref: Option<String>,
    pub postings: Vec<PostingInput>,
    #[serde(default)]
    pub pending: bool,
    #[serde(default)]
    pub expected_versions: BTreeMap<String, u64>,
    #[serde(default)]
    pub fx_quote: Option<FxQuote>,
    #[serde(default)]
    pub metadata: BTreeMap<String, String>,
    #[serde(default = "default_actor")]
    pub actor: String,
}

fn default_actor() -> String {
    "system".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct JournalEntry {
    pub id: String,
    pub status: EntryStatus,
    pub description: String,
    pub external_ref: Option<String>,
    pub reverses_entry_id: Option<String>,
    pub settled_entry_id: Option<String>,
    pub fx_quote: Option<FxQuote>,
    pub metadata: BTreeMap<String, String>,
    pub postings: Vec<Posting>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PostEntryResult {
    pub entry: JournalEntry,
    pub idempotent_replay: bool,
    pub account_versions: BTreeMap<String, u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ReverseEntryRequest {
    #[serde(default)]
    pub idempotency_key: String,
    pub entry_id: String,
    pub reason: String,
    #[serde(default = "default_actor")]
    pub actor: String,
    #[serde(default)]
    pub expected_versions: BTreeMap<String, u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CaptureHoldRequest {
    #[serde(default)]
    pub idempotency_key: String,
    pub hold_entry_id: String,
    #[serde(default)]
    pub capture_amount: Option<i64>,
    #[serde(default = "default_actor")]
    pub actor: String,
    #[serde(default)]
    pub expected_versions: BTreeMap<String, u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct VoidHoldRequest {
    #[serde(default)]
    pub idempotency_key: String,
    pub hold_entry_id: String,
    pub reason: String,
    #[serde(default = "default_actor")]
    pub actor: String,
    #[serde(default)]
    pub expected_versions: BTreeMap<String, u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct IdempotencyRecord {
    pub scope: String,
    pub idempotency_key: String,
    pub request_hash: String,
    pub response_json: String,
    pub journal_entry_id: Option<String>,
    pub created_at: DateTime<Utc>,
}

/// Validates that there are at least 2 postings, all amounts are strictly positive,
/// and for every currency present, total debits equal total credits.
/// Returns a map of currency -> total balanced volume (debits == credits).
pub fn validate_postings_balanced(
    postings: &[PostingInput],
) -> Result<BTreeMap<String, i128>, LedgerError> {
    if postings.len() < 2 {
        return Err(LedgerError::InvalidInput(
            "journal entry must contain at least 2 postings".to_string(),
        ));
    }

    let mut totals: BTreeMap<String, (i128, i128)> = BTreeMap::new();
    for p in postings {
        if p.amount <= 0 {
            return Err(LedgerError::InvalidInput(format!(
                "posting amount must be positive, got {}",
                p.amount
            )));
        }
        let currency = validate_currency_code(&p.currency)?;
        let entry = totals.entry(currency).or_insert((0, 0));
        let amt = i128::from(p.amount);
        match p.direction {
            Direction::Debit => {
                entry.0 = entry
                    .0
                    .checked_add(amt)
                    .ok_or(LedgerError::ArithmeticOverflow)?;
            }
            Direction::Credit => {
                entry.1 = entry
                    .1
                    .checked_add(amt)
                    .ok_or(LedgerError::ArithmeticOverflow)?;
            }
        }
    }

    let mut balanced = BTreeMap::new();
    for (currency, (debits, credits)) in totals {
        if debits != credits {
            return Err(LedgerError::UnbalancedEntry {
                currency,
                debits,
                credits,
            });
        }
        balanced.insert(currency, debits);
    }

    Ok(balanced)
}
