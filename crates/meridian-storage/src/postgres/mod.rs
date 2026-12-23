//! Optional PostgreSQL (`sqlx`) storage backend for `meridian-ledger` with
//! `SERIALIZABLE` transactions, automatic retry on serialization/deadlock
//! conflicts (`40001`/`40P01`), and schema-enforced immutability triggers.

/// Runs the block in a transaction and commits it. Everything is rolled back and run again when
/// PostgreSQL reports a serialization failure or a deadlock, in any statement or in the commit, so
/// the block must not have effects outside `$tx`. It returns its value and whether it changed
/// anything. A macro, because the future of an async closure cannot be shown to be `Send` here.
macro_rules! in_tx {
    ($store:expr, $mode:expr, |$tx:ident| $body:block) => {{
        let mut attempt = 0_u32;
        loop {
            attempt += 1;
            let result = match $store.begin($mode).await {
                Ok(mut owned) => {
                    let $tx = &mut owned;
                    let outcome: Result<(_, bool), LedgerError> = async { $body }.await;
                    $store.finish($mode, owned, outcome).await
                }
                Err(err) => Err(err),
            };
            match result {
                Err(err) if err.is_retryable() && attempt <= $crate::postgres::MAX_TX_RETRIES => {
                    $crate::postgres::backoff(attempt).await;
                }
                result => break result,
            }
        }
    }};
}

mod list;
mod webhooks;

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::Duration;

use chrono::{DateTime, Datelike, Utc};
use meridian_core::{
    Account, AccountPosting, AccountType, AuditRecord, CaptureHoldRequest, CreateAccountRequest,
    CreateCurrencyRequest, Currency, Direction, EntryStatus, FaultInjector, FaultPoint, FxQuote,
    GENESIS_HASH, IdempotencyRecord, JournalEntry, LedgerError, OutboxEvent, PostEntryRequest,
    PostEntryResult, Posting, PostingInput, ReverseEntryRequest, VoidHoldRequest,
    canonical_request_hash, compute_audit_hash, normal_delta, validate_currency_code,
    validate_postings_balanced,
};
use serde::Serialize;
use sqlx_core::error::Error as SqlxError;
use sqlx_core::executor::Executor;
use sqlx_core::pool::PoolConnection;
use sqlx_core::query::query;
use sqlx_core::query_scalar::query_scalar;
use sqlx_core::row::Row;
use sqlx_core::transaction::Transaction;
use sqlx_postgres::{PgConnection, PgPool, PgPoolOptions, PgRow, Postgres};
use uuid::Uuid;

use self::list::PgListQuery;
use crate::page::{Page, PageRequest};
use crate::sqlite::{
    AccountDelta, Clock, EXPIRED_REASON, LedgerSnapshot, PostEntryHashPayload,
    apply_delta_and_check_constraints, fmt_ts, map_json_err, parse_ts, verify_expected_versions,
};

const MAX_TX_RETRIES: u32 = 12;

/// Schema changes in the order they were released. Append new entries; never edit or reorder
/// released ones.
const MIGRATIONS: &[&str] = &[
    include_str!("../../migrations/postgres/0001_initial_schema.sql"),
    include_str!("../../migrations/postgres/0002_logical_replication.sql"),
    include_str!("../../migrations/postgres/0003_write_lock_and_binary_order.sql"),
];

/// Key of the advisory lock that lets one process migrate at a time ("meridian" in ASCII).
const MIGRATION_LOCK_KEY: i64 = 0x6d65_7269_6469_616e;

const ACCOUNT_COLUMNS: &str = "id, code, name, account_type, currency, allow_negative, min_balance, \
    max_balance, frozen, posted_balance, pending_increase, pending_decrease, version, \
    metadata_json, created_at, updated_at";
const ENTRY_COLUMNS: &str = "id, status, description, external_ref, reverses_entry_id, \
    settled_entry_id, void_reason, expires_at, fx_quote_json, metadata_json, created_at, updated_at";

type PgTx = Transaction<'static, Postgres>;

#[derive(Clone, Copy)]
enum TxMode {
    /// Changes the ledger. Such transactions run one after another, as they do on SQLite, because
    /// each extends the single audit chain. `LOCK TABLE` comes before the first query: a
    /// `SERIALIZABLE` snapshot taken while still waiting for the lock would already be outdated.
    Ledger { inject_faults: bool },
    /// Changes rows that need no order across the ledger, such as the webhook queue.
    Queue,
}

impl TxMode {
    fn injects_faults(self) -> bool {
        matches!(
            self,
            Self::Ledger {
                inject_faults: true
            }
        )
    }

    fn setup_sql(self) -> &'static str {
        match self {
            Self::Ledger { .. } => {
                "SET TRANSACTION ISOLATION LEVEL SERIALIZABLE;
                 LOCK TABLE meridian_write_lock IN EXCLUSIVE MODE;"
            }
            Self::Queue => "SET TRANSACTION ISOLATION LEVEL READ COMMITTED;",
        }
    }
}

/// PostgreSQL-backed double-entry ledger store.
#[derive(Clone)]
pub struct PostgresLedgerStore {
    pool: PgPool,
    clock: Clock,
    fault_injector: Option<Arc<FaultInjector>>,
}

impl PostgresLedgerStore {
    /// Connects to PostgreSQL and applies embedded migrations.
    pub async fn connect(database_url: &str) -> Result<Self, LedgerError> {
        let store = Self::connect_pool(database_url).await?;
        store.migrate().await?;
        Ok(store)
    }

    /// Connects to a database that must already hold a ledger, and changes nothing in it. A schema
    /// from an older build is left as it is: it can be read, but [`Self::connect`] has to upgrade
    /// it before new entries are posted.
    pub async fn connect_existing(database_url: &str) -> Result<Self, LedgerError> {
        let store = Self::connect_pool(database_url).await?;
        let is_ledger: bool = query_scalar(
            "SELECT to_regclass('meridian_pg_migrations') IS NOT NULL
                AND to_regclass('journal_entries') IS NOT NULL",
        )
        .fetch_one(&store.pool)
        .await
        .map_err(map_pg_err)?;
        if !is_ledger {
            return Err(LedgerError::InvalidInput(
                "the PostgreSQL database is not a ledger database; `meridian migrate` creates the tables"
                    .to_string(),
            ));
        }
        applied_migrations(&mut *store.acquire().await?).await?;
        Ok(store)
    }

    async fn connect_pool(database_url: &str) -> Result<Self, LedgerError> {
        let pool = PgPoolOptions::new()
            .max_connections(16)
            .acquire_timeout(Duration::from_secs(10))
            .connect(database_url)
            .await
            .map_err(map_pg_err)?;
        Ok(Self {
            pool,
            clock: Arc::new(Utc::now),
            fault_injector: None,
        })
    }

    /// Applies the migrations this database has not seen yet, all in one transaction. Processes
    /// starting at the same time wait for each other.
    pub async fn migrate(&self) -> Result<(), LedgerError> {
        in_tx!(self, TxMode::Queue, |tx| {
            query("SELECT pg_advisory_xact_lock($1)")
                .bind(MIGRATION_LOCK_KEY)
                .execute(&mut **tx)
                .await
                .map_err(map_pg_err)?;
            query(
                "CREATE TABLE IF NOT EXISTS meridian_pg_migrations (
                    version INTEGER PRIMARY KEY,
                    applied_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
                )",
            )
            .execute(&mut **tx)
            .await
            .map_err(map_pg_err)?;

            let applied = applied_migrations(tx).await?;
            for (version, sql) in (1_i32..).zip(MIGRATIONS) {
                if applied.contains(&version) {
                    continue;
                }
                run_script(tx, sql).await?;
                query("INSERT INTO meridian_pg_migrations (version) VALUES ($1)")
                    .bind(version)
                    .execute(&mut **tx)
                    .await
                    .map_err(map_pg_err)?;
            }
            Ok(((), true))
        })
    }

    pub fn pool(&self) -> &PgPool {
        &self.pool
    }

    pub fn with_clock(mut self, clock: Clock) -> Self {
        self.clock = clock;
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

    async fn begin(&self, mode: TxMode) -> Result<PgTx, LedgerError> {
        if mode.injects_faults() && self.should_inject(FaultPoint::SqlBusyContention) {
            return Err(LedgerError::SerializationFailure(
                "injected contention exhausted retries".to_string(),
            ));
        }
        let mut tx = self.pool.begin().await.map_err(map_pg_err)?;
        run_script(&mut tx, mode.setup_sql()).await?;
        Ok(tx)
    }

    /// Commits `tx`, or rolls it back if `outcome` is an error.
    async fn finish<T>(
        &self,
        mode: TxMode,
        tx: PgTx,
        outcome: Result<(T, bool), LedgerError>,
    ) -> Result<T, LedgerError> {
        let (value, mutated) = match outcome {
            Ok(done) => done,
            Err(err) => {
                // Release the locks now rather than when the pool next uses the connection.
                let _ = tx.rollback().await;
                return Err(err);
            }
        };
        let inject_faults = mode.injects_faults() && mutated;
        if inject_faults && self.should_inject(FaultPoint::BeforeCommit) {
            let _ = tx.rollback().await;
            return Err(LedgerError::FaultInjected("BeforeCommit".to_string()));
        }
        tx.commit().await.map_err(map_pg_err)?;
        if inject_faults && self.should_inject(FaultPoint::AfterCommitBeforeResponse) {
            return Err(LedgerError::FaultInjected(
                "AfterCommitBeforeResponse".to_string(),
            ));
        }
        Ok(value)
    }

    /// A read-only transaction whose queries all see the same state.
    async fn begin_snapshot(&self) -> Result<PgTx, LedgerError> {
        let mut tx = self.pool.begin().await.map_err(map_pg_err)?;
        run_script(
            &mut tx,
            "SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY",
        )
        .await?;
        Ok(tx)
    }

    pub async fn create_currency(
        &self,
        req: &CreateCurrencyRequest,
    ) -> Result<Currency, LedgerError> {
        let code = validate_currency_code(&req.code)?;
        if req.exponent > 8 {
            return Err(LedgerError::InvalidInput(format!(
                "currency exponent must be 0..=8, got {}",
                req.exponent
            )));
        }
        let name = req.name.trim().to_string();
        if name.is_empty() {
            return Err(LedgerError::InvalidInput(
                "currency name must not be empty".to_string(),
            ));
        }

        in_tx!(
            self,
            TxMode::Ledger {
                inject_faults: false
            },
            |tx| {
                let existing = query(
                    "SELECT code, exponent, name, created_at FROM currencies WHERE code = $1",
                )
                .bind(&code)
                .fetch_optional(&mut **tx)
                .await
                .map_err(map_pg_err)?;
                if let Some(row) = existing {
                    let currency = row_to_currency(&row)?;
                    if currency.exponent == req.exponent {
                        return Ok((currency, false));
                    }
                    return Err(LedgerError::InvalidInput(format!(
                        "currency {code} already exists with exponent {}",
                        currency.exponent
                    )));
                }

                let currency = Currency {
                    code: code.clone(),
                    exponent: req.exponent,
                    name: name.clone(),
                    created_at: Utc::now(),
                };
                query(
                "INSERT INTO currencies (code, exponent, name, created_at) VALUES ($1, $2, $3, $4)",
            )
            .bind(&code)
            .bind(i32::from(req.exponent))
            .bind(&name)
            .bind(fmt_ts(&currency.created_at))
            .execute(&mut **tx)
            .await
            .map_err(map_pg_err)?;
                append_audit_tx(
                    tx,
                    "currency.created",
                    "system",
                    "currency",
                    &code,
                    &currency,
                )
                .await?;
                Ok((currency, true))
            }
        )
    }

    pub async fn list_currencies(&self) -> Result<Vec<Currency>, LedgerError> {
        Ok(self.currencies_page(&PageRequest::default()).await?.items)
    }

    pub async fn currencies_page(&self, page: &PageRequest) -> Result<Page<Currency>, LedgerError> {
        PgListQuery {
            select: "SELECT code, exponent, name, created_at FROM currencies",
            filter: "",
            filter_arg: None,
            table: "currencies",
            id: "code",
            order: "code",
        }
        .fetch(&mut *self.acquire().await?, page, row_to_currency, |c| {
            c.code.clone()
        })
        .await
    }

    async fn acquire(&self) -> Result<PoolConnection<Postgres>, LedgerError> {
        self.pool.acquire().await.map_err(map_pg_err)
    }

    pub async fn create_account(&self, req: &CreateAccountRequest) -> Result<Account, LedgerError> {
        let code = req.code.trim().to_string();
        let name = req.name.trim().to_string();
        if code.is_empty() || name.is_empty() {
            return Err(LedgerError::InvalidInput(
                "account code and name must not be empty".to_string(),
            ));
        }
        let currency = validate_currency_code(&req.currency)?;
        if let (Some(min), Some(max)) = (req.min_balance, req.max_balance)
            && min > max
        {
            return Err(LedgerError::InvalidInput(
                "min_balance cannot exceed max_balance".to_string(),
            ));
        }
        let metadata_json = serde_json::to_string(&req.metadata).map_err(map_json_err)?;

        in_tx!(
            self,
            TxMode::Ledger {
                inject_faults: false
            },
            |tx| {
                let exists_curr: bool =
                    query_scalar("SELECT EXISTS(SELECT 1 FROM currencies WHERE code = $1)")
                        .bind(&currency)
                        .fetch_one(&mut **tx)
                        .await
                        .map_err(map_pg_err)?;
                if !exists_curr {
                    return Err(LedgerError::CurrencyNotFound(currency.clone()));
                }
                let dup: bool =
                    query_scalar("SELECT EXISTS(SELECT 1 FROM accounts WHERE code = $1)")
                        .bind(&code)
                        .fetch_one(&mut **tx)
                        .await
                        .map_err(map_pg_err)?;
                if dup {
                    return Err(LedgerError::DuplicateAccountCode(code.clone()));
                }

                let now = Utc::now();
                let account = Account {
                    id: format!("acct_{}", Uuid::new_v4().simple()),
                    code: code.clone(),
                    name: name.clone(),
                    account_type: req.account_type,
                    currency: currency.clone(),
                    allow_negative: req.allow_negative,
                    min_balance: req.min_balance,
                    max_balance: req.max_balance,
                    frozen: false,
                    posted_balance: 0,
                    pending_increase: 0,
                    pending_decrease: 0,
                    version: 1,
                    metadata: req.metadata.clone(),
                    created_at: now,
                    updated_at: now,
                };
                query(
                r#"
                INSERT INTO accounts (
                    id, code, name, account_type, currency, allow_negative, min_balance, max_balance,
                    frozen, posted_balance, pending_increase, pending_decrease, version, metadata_json,
                    created_at, updated_at
                )
                VALUES ($1,$2,$3,$4,$5,$6,$7,$8,FALSE,0,0,0,1,$9,$10,$10)
                "#,
            )
            .bind(&account.id)
            .bind(&code)
            .bind(&name)
            .bind(req.account_type.as_str())
            .bind(&currency)
            .bind(req.allow_negative)
            .bind(req.min_balance)
            .bind(req.max_balance)
            .bind(&metadata_json)
            .bind(fmt_ts(&now))
            .execute(&mut **tx)
            .await
            .map_err(map_pg_err)?;
                append_audit_tx(
                    tx,
                    "account.created",
                    "system",
                    "account",
                    &account.id,
                    &account,
                )
                .await?;
                Ok((account, true))
            }
        )
    }

    pub async fn get_account(&self, account_id: &str) -> Result<Account, LedgerError> {
        let row = query(
            r#"
            SELECT id, code, name, account_type, currency, allow_negative, min_balance, max_balance,
                   frozen, posted_balance, pending_increase, pending_decrease, version,
                   metadata_json, created_at, updated_at
            FROM accounts WHERE id = $1
            "#,
        )
        .bind(account_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(map_pg_err)?
        .ok_or_else(|| LedgerError::AccountNotFound(account_id.to_string()))?;
        row_to_account(&row)
    }

    pub async fn get_account_by_code(&self, code: &str) -> Result<Account, LedgerError> {
        let row = query(
            r#"
            SELECT id, code, name, account_type, currency, allow_negative, min_balance, max_balance,
                   frozen, posted_balance, pending_increase, pending_decrease, version,
                   metadata_json, created_at, updated_at
            FROM accounts WHERE code = $1
            "#,
        )
        .bind(code)
        .fetch_optional(&self.pool)
        .await
        .map_err(map_pg_err)?
        .ok_or_else(|| LedgerError::AccountNotFound(code.to_string()))?;
        row_to_account(&row)
    }

    pub async fn list_accounts(&self) -> Result<Vec<Account>, LedgerError> {
        Ok(self.accounts_page(&PageRequest::default()).await?.items)
    }

    pub async fn accounts_page(&self, page: &PageRequest) -> Result<Page<Account>, LedgerError> {
        PgListQuery {
            select: &format!("SELECT {ACCOUNT_COLUMNS} FROM accounts"),
            filter: "",
            filter_arg: None,
            table: "accounts",
            id: "id",
            order: "code",
        }
        .fetch(&mut *self.acquire().await?, page, row_to_account, |a| {
            a.id.clone()
        })
        .await
    }

    pub async fn set_account_frozen(
        &self,
        account_id: &str,
        frozen: bool,
        actor: &str,
    ) -> Result<Account, LedgerError> {
        in_tx!(
            self,
            TxMode::Ledger {
                inject_faults: false
            },
            |tx| {
                let row = query(&format!(
                    "UPDATE accounts SET frozen = $2, version = version + 1, updated_at = $3
                 WHERE id = $1 RETURNING {ACCOUNT_COLUMNS}"
                ))
                .bind(account_id)
                .bind(frozen)
                .bind(fmt_ts(&Utc::now()))
                .fetch_optional(&mut **tx)
                .await
                .map_err(map_pg_err)?
                .ok_or_else(|| LedgerError::AccountNotFound(account_id.to_string()))?;
                let account = row_to_account(&row)?;
                let event_type = if frozen {
                    "account.frozen"
                } else {
                    "account.unfrozen"
                };
                append_audit_tx(tx, event_type, actor, "account", account_id, &account).await?;
                Ok((account, true))
            }
        )
    }

    pub async fn post_entry(&self, req: &PostEntryRequest) -> Result<PostEntryResult, LedgerError> {
        let key = require_idempotency_key(&req.idempotency_key)?;
        if req.description.trim().is_empty() {
            return Err(LedgerError::InvalidInput(
                "description must not be empty".to_string(),
            ));
        }
        validate_postings_balanced(&req.postings)?;
        if let Some(expires_at) = req.expires_at {
            if !req.pending {
                return Err(LedgerError::InvalidInput(
                    "expires_at is only allowed on a pending entry".to_string(),
                ));
            }
            // Stored timestamps are compared as text, which needs four-digit years.
            if expires_at.year() > 9999 {
                return Err(LedgerError::InvalidInput(
                    "expires_at must be before the year 10000".to_string(),
                ));
            }
        }

        let req_hash = canonical_request_hash(&PostEntryHashPayload::from_request(req))?;
        // Early builds of this backend hashed the whole request; an exact retry must still match.
        let legacy_hash = canonical_request_hash(req)?;
        let scope = "post_entry";

        in_tx!(
            self,
            TxMode::Ledger {
                inject_faults: true
            },
            |tx| {
                if let Some(replayed) =
                    check_idempotency_tx(tx, scope, key, &[&req_hash, &legacy_hash]).await?
                {
                    return Ok((replayed, false));
                }

                // Checked after the replay above, so a late retry still gets its original result.
                let now = (self.clock)();
                if let Some(expires_at) = req.expires_at
                    && expires_at <= now
                {
                    return Err(LedgerError::InvalidInput(format!(
                        "expires_at {expires_at} is not in the future"
                    )));
                }

                if !req.expected_versions.is_empty()
                    && self.should_inject(FaultPoint::OccVersionBump)
                    && let Some(target_id) = req.expected_versions.keys().next()
                {
                    query("UPDATE accounts SET version = version + 1 WHERE id = $1")
                        .bind(target_id)
                        .execute(&mut **tx)
                        .await
                        .map_err(map_pg_err)?;
                }

                let mut accounts = lock_accounts_tx(
                    tx,
                    ids_to_lock(
                        req.postings.iter().map(|p| &p.account_id),
                        &req.expected_versions,
                    ),
                )
                .await?;
                verify_expected_versions(&accounts, &req.expected_versions)?;

                let effect = if req.pending {
                    PostingEffect::Reserve
                } else {
                    PostingEffect::Post
                };
                let mut deltas = BTreeMap::new();
                for p in &req.postings {
                    let currency = validate_currency_code(&p.currency)?;
                    let acct = unfrozen_account(&accounts, &p.account_id)?;
                    if acct.currency != currency {
                        return Err(LedgerError::CurrencyMismatch {
                            account_id: acct.id.clone(),
                            account_currency: acct.currency.clone(),
                            posting_currency: currency,
                        });
                    }
                    add_delta(&mut deltas, acct, p.direction, p.amount, effect)?;
                }
                let now_s = fmt_ts(&now);
                let account_versions = apply_deltas_tx(tx, &mut accounts, &deltas, &now_s).await?;

                let entry = insert_entry_tx(
                    tx,
                    NewEntry {
                        status: if req.pending {
                            EntryStatus::Pending
                        } else {
                            EntryStatus::Posted
                        },
                        description: req.description.clone(),
                        external_ref: req.external_ref.clone(),
                        reverses_entry_id: None,
                        fx_quote: req.fx_quote.clone(),
                        metadata: req.metadata.clone(),
                        expires_at: req.expires_at,
                    },
                    &req.postings,
                    now,
                )
                .await?;

                let event_type = if req.pending {
                    "hold.created"
                } else {
                    "entry.posted"
                };
                record_event_tx(tx, event_type, &req.actor, &entry).await?;
                let result = PostEntryResult {
                    entry,
                    idempotent_replay: false,
                    account_versions,
                };
                save_idempotency_tx(tx, scope, key, &req_hash, &result, &now_s).await?;
                Ok((result, true))
            }
        )
    }

    pub async fn reverse_entry(
        &self,
        req: &ReverseEntryRequest,
    ) -> Result<PostEntryResult, LedgerError> {
        let key = require_idempotency_key(&req.idempotency_key)?;
        // Versions are a precondition, not part of what is asked for: a retry may carry new ones.
        let req_hash = canonical_request_hash(&ReverseEntryRequest {
            expected_versions: BTreeMap::new(),
            ..req.clone()
        })?;
        // Keys stored by older builds hashed the versions too; an exact retry must still match.
        let legacy_hash = canonical_request_hash(req)?;
        let scope = "reverse_entry";

        in_tx!(
            self,
            TxMode::Ledger {
                inject_faults: true
            },
            |tx| {
                if let Some(replayed) =
                    check_idempotency_tx(tx, scope, key, &[&req_hash, &legacy_hash]).await?
                {
                    return Ok((replayed, false));
                }

                let original = load_entry_tx(tx, &req.entry_id).await?;
                if original.status != EntryStatus::Posted {
                    return Err(LedgerError::InvalidHoldState {
                        entry_id: original.id,
                        status: original.status.as_str().to_string(),
                    });
                }
                let already: bool = query_scalar(
                    "SELECT EXISTS(SELECT 1 FROM journal_entries WHERE reverses_entry_id = $1)",
                )
                .bind(&original.id)
                .fetch_one(&mut **tx)
                .await
                .map_err(map_pg_err)?;
                if already {
                    return Err(LedgerError::AlreadyReversed(original.id));
                }

                let reversed: Vec<PostingInput> = original
                    .postings
                    .iter()
                    .map(|p| PostingInput {
                        account_id: p.account_id.clone(),
                        direction: p.direction.opposite(),
                        amount: p.amount,
                        currency: p.currency.clone(),
                        memo: Some(format!("reversal of {}", p.id)),
                    })
                    .collect();

                let mut accounts = lock_accounts_tx(
                    tx,
                    ids_to_lock(
                        reversed.iter().map(|p| &p.account_id),
                        &req.expected_versions,
                    ),
                )
                .await?;
                verify_expected_versions(&accounts, &req.expected_versions)?;

                let mut deltas = BTreeMap::new();
                for p in &reversed {
                    let acct = unfrozen_account(&accounts, &p.account_id)?;
                    add_delta(
                        &mut deltas,
                        acct,
                        p.direction,
                        p.amount,
                        PostingEffect::Post,
                    )?;
                }
                let now = (self.clock)();
                let now_s = fmt_ts(&now);
                let account_versions = apply_deltas_tx(tx, &mut accounts, &deltas, &now_s).await?;

                let entry = insert_entry_tx(
                    tx,
                    NewEntry {
                        status: EntryStatus::Posted,
                        description: format!("Reversal of {}: {}", original.id, req.reason),
                        external_ref: original.external_ref,
                        reverses_entry_id: Some(original.id),
                        fx_quote: original.fx_quote,
                        metadata: BTreeMap::from([(
                            "reversal_reason".to_string(),
                            req.reason.clone(),
                        )]),
                        expires_at: None,
                    },
                    &reversed,
                    now,
                )
                .await?;

                record_event_tx(tx, "entry.reversed", &req.actor, &entry).await?;
                let result = PostEntryResult {
                    entry,
                    idempotent_replay: false,
                    account_versions,
                };
                save_idempotency_tx(tx, scope, key, &req_hash, &result, &now_s).await?;
                Ok((result, true))
            }
        )
    }

    pub async fn capture_hold(
        &self,
        req: &CaptureHoldRequest,
    ) -> Result<PostEntryResult, LedgerError> {
        let key = require_idempotency_key(&req.idempotency_key)?;
        // Versions are a precondition, not part of what is asked for: a retry may carry new ones.
        let req_hash = canonical_request_hash(&CaptureHoldRequest {
            expected_versions: BTreeMap::new(),
            ..req.clone()
        })?;
        let legacy_hash = canonical_request_hash(req)?;
        let scope = "capture_hold";

        in_tx!(
            self,
            TxMode::Ledger {
                inject_faults: true
            },
            |tx| {
                if let Some(replayed) =
                    check_idempotency_tx(tx, scope, key, &[&req_hash, &legacy_hash]).await?
                {
                    return Ok((replayed, false));
                }

                let hold = load_entry_tx(tx, &req.hold_entry_id).await?;
                // Read under the write lock: what decides is when the capture takes effect.
                let now = (self.clock)();
                if let Some(expires_at) = hold.expires_at
                    && expires_at
                        <= if hold.status == EntryStatus::Pending {
                            now
                        } else {
                            hold.updated_at
                        }
                {
                    return Err(LedgerError::HoldExpired {
                        entry_id: hold.id,
                        expires_at,
                    });
                }
                require_pending(&hold)?;
                let captured = capture_postings(&hold, req.capture_amount)?;

                let mut accounts = lock_accounts_tx(
                    tx,
                    ids_to_lock(
                        hold.postings.iter().map(|p| &p.account_id),
                        &req.expected_versions,
                    ),
                )
                .await?;
                verify_expected_versions(&accounts, &req.expected_versions)?;

                let mut deltas = BTreeMap::new();
                for p in &hold.postings {
                    let acct = unfrozen_account(&accounts, &p.account_id)?;
                    add_delta(
                        &mut deltas,
                        acct,
                        p.direction,
                        p.amount,
                        PostingEffect::Release,
                    )?;
                }
                for p in &captured {
                    let acct = unfrozen_account(&accounts, &p.account_id)?;
                    add_delta(
                        &mut deltas,
                        acct,
                        p.direction,
                        p.amount,
                        PostingEffect::Post,
                    )?;
                }
                let now_s = fmt_ts(&now);
                let account_versions = apply_deltas_tx(tx, &mut accounts, &deltas, &now_s).await?;

                let mut metadata = hold.metadata;
                metadata.insert("settled_hold_id".to_string(), hold.id.clone());
                let settled = insert_entry_tx(
                    tx,
                    NewEntry {
                        status: EntryStatus::Posted,
                        description: format!("Capture of hold {}", hold.id),
                        external_ref: hold.external_ref,
                        reverses_entry_id: None,
                        fx_quote: hold.fx_quote,
                        metadata,
                        expires_at: None,
                    },
                    &captured,
                    now,
                )
                .await?;
                query(
                "UPDATE journal_entries SET status = 'captured', settled_entry_id = $2, updated_at = $3
                 WHERE id = $1 AND status = 'pending'",
            )
            .bind(&hold.id)
            .bind(&settled.id)
            .bind(&now_s)
            .execute(&mut **tx)
            .await
            .map_err(map_pg_err)?;

                record_event_tx(tx, "hold.captured", &req.actor, &settled).await?;
                let result = PostEntryResult {
                    entry: settled,
                    idempotent_replay: false,
                    account_versions,
                };
                save_idempotency_tx(tx, scope, key, &req_hash, &result, &now_s).await?;
                Ok((result, true))
            }
        )
    }

    pub async fn void_hold(&self, req: &VoidHoldRequest) -> Result<PostEntryResult, LedgerError> {
        let key = require_idempotency_key(&req.idempotency_key)?;
        // Versions are a precondition, not part of what is asked for: a retry may carry new ones.
        let req_hash = canonical_request_hash(&VoidHoldRequest {
            expected_versions: BTreeMap::new(),
            ..req.clone()
        })?;
        let legacy_hash = canonical_request_hash(req)?;
        let scope = "void_hold";

        in_tx!(
            self,
            TxMode::Ledger {
                inject_faults: true
            },
            |tx| {
                if let Some(replayed) =
                    check_idempotency_tx(tx, scope, key, &[&req_hash, &legacy_hash]).await?
                {
                    return Ok((replayed, false));
                }

                let hold = load_entry_tx(tx, &req.hold_entry_id).await?;
                require_pending(&hold)?;
                let accounts = lock_accounts_tx(
                    tx,
                    ids_to_lock(
                        hold.postings.iter().map(|p| &p.account_id),
                        &req.expected_versions,
                    ),
                )
                .await?;
                verify_expected_versions(&accounts, &req.expected_versions)?;

                let now = (self.clock)();
                let (entry, account_versions) = release_hold_tx(
                    tx,
                    hold,
                    accounts,
                    &req.reason,
                    "hold.voided",
                    &req.actor,
                    now,
                )
                .await?;
                let result = PostEntryResult {
                    entry,
                    idempotent_replay: false,
                    account_versions,
                };
                save_idempotency_tx(tx, scope, key, &req_hash, &result, &fmt_ts(&now)).await?;
                Ok((result, true))
            }
        )
    }

    /// Open holds whose expiry has passed, longest overdue first.
    pub async fn due_hold_ids(&self) -> Result<Vec<String>, LedgerError> {
        query_scalar(
            "SELECT id FROM journal_entries WHERE status = 'pending' AND expires_at <= $1 ORDER BY expires_at, id",
        )
        .bind(fmt_ts(&(self.clock)()))
        .fetch_all(&self.pool)
        .await
        .map_err(map_pg_err)
    }

    /// Voids a hold whose expiry has passed and releases its funds. Returns `None`, changing
    /// nothing, if the hold is already settled or not due, so repeating the call is safe.
    pub async fn expire_hold(&self, entry_id: &str) -> Result<Option<JournalEntry>, LedgerError> {
        in_tx!(
            self,
            TxMode::Ledger {
                inject_faults: true
            },
            |tx| {
                let hold = load_entry_tx(tx, entry_id).await?;
                let now = (self.clock)();
                if hold.status != EntryStatus::Pending || hold.expires_at.is_none_or(|t| t > now) {
                    return Ok((None, false));
                }
                let ids = ids_to_lock(
                    hold.postings.iter().map(|p| &p.account_id),
                    &BTreeMap::new(),
                );
                let accounts = lock_accounts_tx(tx, ids).await?;
                let (hold, _) = release_hold_tx(
                    tx,
                    hold,
                    accounts,
                    EXPIRED_REASON,
                    "hold.expired",
                    "system",
                    now,
                )
                .await?;
                Ok((Some(hold), true))
            }
        )
    }

    pub async fn get_entry(&self, entry_id: &str) -> Result<JournalEntry, LedgerError> {
        let mut tx = self.begin_snapshot().await?;
        let entry = load_entry_tx(&mut tx, entry_id).await?;
        tx.commit().await.map_err(map_pg_err)?;
        Ok(entry)
    }

    pub async fn open_holds_page(
        &self,
        page: &PageRequest,
    ) -> Result<Page<JournalEntry>, LedgerError> {
        // Entries and postings are separate queries, so read both from one snapshot.
        let mut tx = self.begin_snapshot().await?;
        let mut holds = PgListQuery {
            select: &format!("SELECT {ENTRY_COLUMNS} FROM journal_entries"),
            // Spelled out rather than bound, so that PostgreSQL can use the partial index.
            filter: "status = 'pending'",
            filter_arg: None,
            table: "journal_entries",
            id: "id",
            order: "created_at, id",
        }
        .fetch(
            &mut tx,
            page,
            |r| row_to_entry(r, Vec::new()),
            |e| e.id.clone(),
        )
        .await?;
        for hold in &mut holds.items {
            hold.postings = load_postings_for_entry_tx(&mut tx, &hold.id).await?;
        }
        tx.commit().await.map_err(map_pg_err)?;
        Ok(holds)
    }

    pub async fn list_postings_for_account(
        &self,
        account_id: &str,
    ) -> Result<Vec<AccountPosting>, LedgerError> {
        Ok(self
            .account_postings_page(account_id, &PageRequest::default())
            .await?
            .items)
    }

    pub async fn account_postings_page(
        &self,
        account_id: &str,
        page: &PageRequest,
    ) -> Result<Page<AccountPosting>, LedgerError> {
        PgListQuery {
            select: "SELECT p.id, p.entry_id, p.ordinal, p.account_id, p.direction, p.amount,
                            p.currency, p.memo, p.created_at, j.status
                     FROM postings p
                     JOIN journal_entries j ON j.id = p.entry_id",
            filter: "p.account_id = $1",
            filter_arg: Some(account_id),
            table: "postings p",
            id: "p.id",
            order: "p.created_at, p.ordinal, p.id",
        }
        .fetch(
            &mut *self.acquire().await?,
            page,
            row_to_account_posting,
            |p| p.posting.id.clone(),
        )
        .await
    }

    pub async fn all_journal_entries_with_postings(
        &self,
    ) -> Result<Vec<JournalEntry>, LedgerError> {
        let mut tx = self.begin_snapshot().await?;
        let entries = load_all_entries_tx(&mut tx).await?;
        tx.commit().await.map_err(map_pg_err)?;
        Ok(entries)
    }

    pub async fn list_audit_records(&self) -> Result<Vec<AuditRecord>, LedgerError> {
        Ok(self
            .audit_records_page(&PageRequest::default())
            .await?
            .items)
    }

    pub async fn audit_records_page(
        &self,
        page: &PageRequest,
    ) -> Result<Page<AuditRecord>, LedgerError> {
        PgListQuery {
            select: "SELECT seq, timestamp, event_type, actor, entity_type, entity_id,
                            payload_json, prev_hash, entry_hash
                     FROM audit_log",
            filter: "",
            filter_arg: None,
            table: "audit_log",
            id: "seq::text",
            order: "seq",
        }
        .fetch(&mut *self.acquire().await?, page, row_to_audit, |r| {
            r.seq.to_string()
        })
        .await
    }

    pub async fn list_outbox_events(&self) -> Result<Vec<OutboxEvent>, LedgerError> {
        let rows = query(
            "SELECT id, event_type, aggregate_id, payload_json, created_at FROM outbox_events ORDER BY created_at ASC, id ASC",
        )
        .fetch_all(&self.pool)
        .await
        .map_err(map_pg_err)?;
        rows.iter().map(row_to_outbox).collect()
    }

    pub async fn list_idempotency_records(&self) -> Result<Vec<IdempotencyRecord>, LedgerError> {
        let rows = query(
            "SELECT scope, idempotency_key, request_hash, response_json, journal_entry_id, created_at FROM idempotency_keys ORDER BY created_at ASC",
        )
        .fetch_all(&self.pool)
        .await
        .map_err(map_pg_err)?;
        rows.iter()
            .map(|r| {
                let ts_s: String = r.get("created_at");
                Ok(IdempotencyRecord {
                    scope: r.get("scope"),
                    idempotency_key: r.get("idempotency_key"),
                    request_hash: r.get("request_hash"),
                    response_json: r.get("response_json"),
                    journal_entry_id: r.get("journal_entry_id"),
                    created_at: parse_ts(&ts_s)?,
                })
            })
            .collect()
    }

    /// Reads a consistent point-in-time snapshot inside a `REPEATABLE READ READ ONLY` transaction.
    pub async fn read_snapshot(&self) -> Result<LedgerSnapshot, LedgerError> {
        let mut tx = self.begin_snapshot().await?;

        let accounts: Vec<Account> = query(
            r#"
            SELECT id, code, name, account_type, currency, allow_negative, min_balance, max_balance,
                   frozen, posted_balance, pending_increase, pending_decrease, version,
                   metadata_json, created_at, updated_at
            FROM accounts ORDER BY code ASC
            "#,
        )
        .fetch_all(&mut *tx)
        .await
        .map_err(map_pg_err)?
        .iter()
        .map(row_to_account)
        .collect::<Result<_, _>>()?;

        let entries = load_all_entries_tx(&mut tx).await?;
        let audit_records = query(
            "SELECT seq, timestamp, event_type, actor, entity_type, entity_id, payload_json, prev_hash, entry_hash FROM audit_log ORDER BY seq ASC",
        )
        .fetch_all(&mut *tx)
        .await
        .map_err(map_pg_err)?
        .iter()
        .map(row_to_audit)
        .collect::<Result<_, _>>()?;

        let outbox_events = query(
            "SELECT id, event_type, aggregate_id, payload_json, created_at FROM outbox_events ORDER BY created_at ASC, id ASC",
        )
        .fetch_all(&mut *tx)
        .await
        .map_err(map_pg_err)?
        .iter()
        .map(row_to_outbox)
        .collect::<Result<_, _>>()?;

        let idempotency_records = query(
            "SELECT scope, idempotency_key, request_hash, response_json, journal_entry_id, created_at FROM idempotency_keys ORDER BY created_at ASC",
        )
        .fetch_all(&mut *tx)
        .await
        .map_err(map_pg_err)?
        .iter()
        .map(|r| {
            let ts_s: String = r.get("created_at");
            Ok(IdempotencyRecord {
                scope: r.get("scope"),
                idempotency_key: r.get("idempotency_key"),
                request_hash: r.get("request_hash"),
                response_json: r.get("response_json"),
                journal_entry_id: r.get("journal_entry_id"),
                created_at: parse_ts(&ts_s)?,
            })
        })
        .collect::<Result<Vec<_>, LedgerError>>()?;

        let deliveries = webhooks::load_deliveries_page(&mut tx, None, &PageRequest::default())
            .await?
            .items;
        tx.commit().await.map_err(map_pg_err)?;
        Ok(LedgerSnapshot {
            accounts,
            entries,
            audit_records,
            outbox_events,
            idempotency_records,
            deliveries,
        })
    }

    /// Executes raw SQL on a pooled connection (used by immutability and CLI tests).
    pub async fn execute_raw_sql(&self, sql: &str) -> Result<(), LedgerError> {
        run_script(&mut *self.acquire().await?, sql).await
    }
}

fn require_idempotency_key(raw: &str) -> Result<&str, LedgerError> {
    let key = raw.trim();
    if key.is_empty() {
        return Err(LedgerError::InvalidInput(
            "idempotency_key must not be empty".to_string(),
        ));
    }
    Ok(key)
}

fn require_pending(hold: &JournalEntry) -> Result<(), LedgerError> {
    if hold.status != EntryStatus::Pending {
        return Err(LedgerError::InvalidHoldState {
            entry_id: hold.id.clone(),
            status: hold.status.as_str().to_string(),
        });
    }
    Ok(())
}

/// What capturing `amount` of `hold`, or all of it, posts.
fn capture_postings(
    hold: &JournalEntry,
    amount: Option<i64>,
) -> Result<Vec<PostingInput>, LedgerError> {
    if let Some(requested) = amount {
        let [first, second] = hold.postings.as_slice() else {
            return Err(partial_capture_unsupported());
        };
        if first.currency != second.currency {
            return Err(partial_capture_unsupported());
        }
        if requested <= 0 || requested > first.amount {
            return Err(LedgerError::InvalidCaptureAmount {
                entry_id: hold.id.clone(),
                requested,
                original: first.amount,
            });
        }
    }
    Ok(hold
        .postings
        .iter()
        .map(|p| PostingInput {
            account_id: p.account_id.clone(),
            direction: p.direction,
            amount: amount.unwrap_or(p.amount),
            currency: p.currency.clone(),
            memo: match amount {
                Some(_) => Some(format!("partial capture of {}", hold.id)),
                None => p.memo.clone(),
            },
        })
        .collect())
}

fn partial_capture_unsupported() -> LedgerError {
    LedgerError::InvalidInput(
        "partial capture is only supported for 2-leg single-currency holds".to_string(),
    )
}

fn unfrozen_account<'a>(
    accounts: &'a BTreeMap<String, Account>,
    account_id: &str,
) -> Result<&'a Account, LedgerError> {
    let acct = accounts
        .get(account_id)
        .ok_or_else(|| LedgerError::AccountNotFound(account_id.to_string()))?;
    if acct.frozen {
        return Err(LedgerError::AccountFrozen(acct.id.clone()));
    }
    Ok(acct)
}

#[derive(Clone, Copy)]
enum PostingEffect {
    Post,
    Reserve,
    Release,
}

/// Adds a posting to the net change of its account. Balances are checked against the net change of
/// a whole entry, never leg by leg.
fn add_delta(
    deltas: &mut BTreeMap<String, AccountDelta>,
    acct: &Account,
    direction: Direction,
    amount: i64,
    effect: PostingEffect,
) -> Result<(), LedgerError> {
    let nd = normal_delta(acct.account_type, direction, amount)?;
    let delta = deltas.entry(acct.id.clone()).or_default();
    let pending = if nd >= 0 {
        &mut delta.pending_inc_delta
    } else {
        &mut delta.pending_dec_delta
    };
    let (slot, change) = match effect {
        PostingEffect::Post => (&mut delta.posted_delta, nd),
        PostingEffect::Reserve => (pending, amount),
        PostingEffect::Release => (pending, -amount),
    };
    *slot = slot
        .checked_add(change)
        .ok_or(LedgerError::ArithmeticOverflow)?;
    Ok(())
}

fn ids_to_lock<'a>(
    touched: impl Iterator<Item = &'a String>,
    expected_versions: &'a BTreeMap<String, u64>,
) -> BTreeSet<String> {
    touched.chain(expected_versions.keys()).cloned().collect()
}

/// Locks and reads accounts, always in the order of their ids so that two transactions cannot wait
/// for each other.
async fn lock_accounts_tx(
    tx: &mut PgTx,
    account_ids: BTreeSet<String>,
) -> Result<BTreeMap<String, Account>, LedgerError> {
    let mut accounts = BTreeMap::new();
    for id in account_ids {
        let row = query(&format!(
            "SELECT {ACCOUNT_COLUMNS} FROM accounts WHERE id = $1 FOR UPDATE"
        ))
        .bind(&id)
        .fetch_optional(&mut **tx)
        .await
        .map_err(map_pg_err)?
        .ok_or_else(|| LedgerError::AccountNotFound(id.clone()))?;
        accounts.insert(id, row_to_account(&row)?);
    }
    Ok(accounts)
}

/// Checks and stores the changed balances of accounts locked by `tx`; returns their new versions.
async fn apply_deltas_tx(
    tx: &mut PgTx,
    accounts: &mut BTreeMap<String, Account>,
    deltas: &BTreeMap<String, AccountDelta>,
    now_s: &str,
) -> Result<BTreeMap<String, u64>, LedgerError> {
    let mut new_versions = BTreeMap::new();
    for (aid, delta) in deltas {
        let acct = accounts
            .get_mut(aid)
            .ok_or_else(|| LedgerError::AccountNotFound(aid.clone()))?;
        apply_delta_and_check_constraints(acct, delta)?;
        update_account_tx(tx, acct, now_s).await?;
        new_versions.insert(aid.clone(), acct.version);
    }
    Ok(new_versions)
}

async fn update_account_tx(
    tx: &mut PgTx,
    acct: &mut Account,
    now_s: &str,
) -> Result<(), LedgerError> {
    query(
        "UPDATE accounts
         SET posted_balance = $2, pending_increase = $3, pending_decrease = $4,
             version = version + 1, updated_at = $5
         WHERE id = $1",
    )
    .bind(&acct.id)
    .bind(acct.posted_balance)
    .bind(acct.pending_increase)
    .bind(acct.pending_decrease)
    .bind(now_s)
    .execute(&mut **tx)
    .await
    .map_err(map_pg_err)?;
    acct.version += 1;
    Ok(())
}

struct NewEntry {
    status: EntryStatus,
    description: String,
    external_ref: Option<String>,
    reverses_entry_id: Option<String>,
    fx_quote: Option<FxQuote>,
    metadata: BTreeMap<String, String>,
    expires_at: Option<DateTime<Utc>>,
}

async fn insert_entry_tx(
    tx: &mut PgTx,
    new: NewEntry,
    inputs: &[PostingInput],
    now: DateTime<Utc>,
) -> Result<JournalEntry, LedgerError> {
    let now_s = fmt_ts(&now);
    let fx_json = new
        .fx_quote
        .as_ref()
        .map(serde_json::to_string)
        .transpose()
        .map_err(map_json_err)?;
    let mut entry = JournalEntry {
        id: format!("je_{}", Uuid::new_v4().simple()),
        status: new.status,
        description: new.description,
        external_ref: new.external_ref,
        reverses_entry_id: new.reverses_entry_id,
        settled_entry_id: None,
        void_reason: None,
        expires_at: new.expires_at,
        fx_quote: new.fx_quote,
        metadata: new.metadata,
        postings: Vec::with_capacity(inputs.len()),
        created_at: now,
        updated_at: now,
    };
    query(
        r#"
        INSERT INTO journal_entries (
            id, status, description, external_ref, reverses_entry_id, fx_quote_json,
            metadata_json, expires_at, created_at, updated_at
        )
        VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$9)
        "#,
    )
    .bind(&entry.id)
    .bind(entry.status.as_str())
    .bind(&entry.description)
    .bind(entry.external_ref.as_deref())
    .bind(entry.reverses_entry_id.as_deref())
    .bind(fx_json.as_deref())
    .bind(serde_json::to_string(&entry.metadata).map_err(map_json_err)?)
    .bind(entry.expires_at.as_ref().map(fmt_ts))
    .bind(&now_s)
    .execute(&mut **tx)
    .await
    .map_err(map_pg_err)?;

    for (idx, input) in inputs.iter().enumerate() {
        let posting = Posting {
            id: format!("pst_{}", Uuid::new_v4().simple()),
            entry_id: entry.id.clone(),
            ordinal: idx as u32,
            account_id: input.account_id.clone(),
            direction: input.direction,
            amount: input.amount,
            currency: validate_currency_code(&input.currency)?,
            memo: input.memo.clone(),
            created_at: now,
        };
        query(
            r#"
            INSERT INTO postings (id, entry_id, ordinal, account_id, direction, amount, currency, memo, created_at)
            VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)
            "#,
        )
        .bind(&posting.id)
        .bind(&posting.entry_id)
        .bind(idx as i32)
        .bind(&posting.account_id)
        .bind(posting.direction.as_str())
        .bind(posting.amount)
        .bind(&posting.currency)
        .bind(posting.memo.as_deref())
        .bind(&now_s)
        .execute(&mut **tx)
        .await
        .map_err(map_pg_err)?;
        entry.postings.push(posting);
    }
    Ok(entry)
}

/// Voids the open `hold` and gives back everything it reserved, even on frozen accounts. The caller
/// must have read `hold` in `tx`, seen that it is pending, and locked its `accounts`.
async fn release_hold_tx(
    tx: &mut PgTx,
    mut hold: JournalEntry,
    mut accounts: BTreeMap<String, Account>,
    reason: &str,
    event_type: &str,
    actor: &str,
    now: DateTime<Utc>,
) -> Result<(JournalEntry, BTreeMap<String, u64>), LedgerError> {
    let now_s = fmt_ts(&now);
    let held: BTreeSet<&str> = hold
        .postings
        .iter()
        .map(|p| p.account_id.as_str())
        .collect();
    accounts.retain(|id, _| held.contains(id.as_str()));
    for p in &hold.postings {
        let acct = accounts
            .get_mut(&p.account_id)
            .ok_or_else(|| LedgerError::AccountNotFound(p.account_id.clone()))?;
        let pending = if normal_delta(acct.account_type, p.direction, p.amount)? >= 0 {
            &mut acct.pending_increase
        } else {
            &mut acct.pending_decrease
        };
        *pending = pending
            .checked_sub(p.amount)
            .ok_or(LedgerError::ArithmeticOverflow)?;
    }
    let mut new_versions = BTreeMap::new();
    for (aid, acct) in &mut accounts {
        update_account_tx(tx, acct, &now_s).await?;
        new_versions.insert(aid.clone(), acct.version);
    }

    query(
        "UPDATE journal_entries SET status = 'voided', void_reason = $2, updated_at = $3
         WHERE id = $1 AND status = 'pending'",
    )
    .bind(&hold.id)
    .bind(reason)
    .bind(&now_s)
    .execute(&mut **tx)
    .await
    .map_err(map_pg_err)?;
    hold.status = EntryStatus::Voided;
    hold.void_reason = Some(reason.to_string());
    hold.updated_at = now;
    record_event_tx(tx, event_type, actor, &hold).await?;
    Ok((hold, new_versions))
}

/// Writes the audit record and the outbox event of a journal entry change.
async fn record_event_tx(
    tx: &mut PgTx,
    event_type: &str,
    actor: &str,
    entry: &JournalEntry,
) -> Result<(), LedgerError> {
    append_audit_tx(tx, event_type, actor, "journal_entry", &entry.id, entry).await?;
    emit_outbox_tx(tx, event_type, &entry.id, entry).await
}

async fn load_entry_tx(tx: &mut PgTx, entry_id: &str) -> Result<JournalEntry, LedgerError> {
    let row = query(
        r#"
        SELECT id, status, description, external_ref, reverses_entry_id, settled_entry_id,
               void_reason, expires_at, fx_quote_json, metadata_json, created_at, updated_at
        FROM journal_entries WHERE id = $1
        "#,
    )
    .bind(entry_id)
    .fetch_optional(&mut **tx)
    .await
    .map_err(map_pg_err)?
    .ok_or_else(|| LedgerError::EntryNotFound(entry_id.to_string()))?;
    let postings = load_postings_for_entry_tx(tx, entry_id).await?;
    row_to_entry(&row, postings)
}

async fn load_all_entries_tx(tx: &mut PgTx) -> Result<Vec<JournalEntry>, LedgerError> {
    let rows = query(
        r#"
        SELECT id, status, description, external_ref, reverses_entry_id, settled_entry_id,
               void_reason, expires_at, fx_quote_json, metadata_json, created_at, updated_at
        FROM journal_entries ORDER BY created_at ASC, id ASC
        "#,
    )
    .fetch_all(&mut **tx)
    .await
    .map_err(map_pg_err)?;
    let mut out = Vec::with_capacity(rows.len());
    for row in &rows {
        let id: String = row.get("id");
        let postings = load_postings_for_entry_tx(tx, &id).await?;
        out.push(row_to_entry(row, postings)?);
    }
    Ok(out)
}

async fn load_postings_for_entry_tx(
    tx: &mut PgTx,
    entry_id: &str,
) -> Result<Vec<Posting>, LedgerError> {
    let rows = query(
        r#"
        SELECT id, entry_id, ordinal, account_id, direction, amount, currency, memo, created_at
        FROM postings WHERE entry_id = $1 ORDER BY ordinal ASC
        "#,
    )
    .bind(entry_id)
    .fetch_all(&mut **tx)
    .await
    .map_err(map_pg_err)?;
    rows.iter().map(row_to_posting).collect()
}

pub(crate) async fn append_audit_tx<T: Serialize>(
    tx: &mut PgTx,
    event_type: &str,
    actor: &str,
    entity_type: &str,
    entity_id: &str,
    payload: &T,
) -> Result<(), LedgerError> {
    let last = query("SELECT seq, entry_hash FROM audit_log ORDER BY seq DESC LIMIT 1")
        .fetch_optional(&mut **tx)
        .await
        .map_err(map_pg_err)?;
    let (seq, prev_hash) = match last {
        Some(row) => (
            row.get::<i64, _>("seq") + 1,
            row.get::<String, _>("entry_hash"),
        ),
        None => (1, GENESIS_HASH.to_string()),
    };
    let timestamp = Utc::now();
    let ts_s = fmt_ts(&timestamp);
    let payload_json = serde_json::to_string(payload)
        .map_err(|e| LedgerError::Storage(format!("serialize audit payload: {e}")))?;
    let entry_hash = compute_audit_hash(
        seq,
        &prev_hash,
        &ts_s,
        event_type,
        actor,
        entity_type,
        entity_id,
        &payload_json,
    );
    query(
        r#"
        INSERT INTO audit_log (seq, timestamp, event_type, actor, entity_type, entity_id, payload_json, prev_hash, entry_hash)
        VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)
        "#,
    )
    .bind(seq)
    .bind(&ts_s)
    .bind(event_type)
    .bind(actor)
    .bind(entity_type)
    .bind(entity_id)
    .bind(&payload_json)
    .bind(&prev_hash)
    .bind(&entry_hash)
    .execute(&mut **tx)
    .await
    .map_err(map_pg_err)?;
    Ok(())
}

async fn emit_outbox_tx(
    tx: &mut PgTx,
    event_type: &str,
    aggregate_id: &str,
    payload: &JournalEntry,
) -> Result<(), LedgerError> {
    let id = format!("evt_{}", Uuid::new_v4().simple());
    let now = Utc::now();
    let payload_json = serde_json::to_string(payload)
        .map_err(|e| LedgerError::Storage(format!("serialize outbox payload: {e}")))?;
    let now_s = fmt_ts(&now);
    query(
        "INSERT INTO outbox_events (id, event_type, aggregate_id, payload_json, created_at) VALUES ($1,$2,$3,$4,$5)",
    )
    .bind(&id)
    .bind(event_type)
    .bind(aggregate_id)
    .bind(&payload_json)
    .bind(&now_s)
    .execute(&mut **tx)
    .await
    .map_err(map_pg_err)?;
    webhooks::enqueue_deliveries_tx(tx, &id, event_type, now).await
}

async fn check_idempotency_tx(
    tx: &mut PgTx,
    scope: &str,
    key: &str,
    accepted_hashes: &[&str],
) -> Result<Option<PostEntryResult>, LedgerError> {
    let row = query(
        "SELECT request_hash, response_json FROM idempotency_keys WHERE scope = $1 AND idempotency_key = $2",
    )
    .bind(scope)
    .bind(key)
    .fetch_optional(&mut **tx)
    .await
    .map_err(map_pg_err)?;
    let Some(row) = row else {
        return Ok(None);
    };
    let stored_hash: String = row.get("request_hash");
    if !accepted_hashes.contains(&stored_hash.as_str()) {
        return Err(LedgerError::IdempotencyConflict {
            scope: scope.to_string(),
            key: key.to_string(),
        });
    }
    let response_json: String = row.get("response_json");
    if let Ok(mut result) = serde_json::from_str::<PostEntryResult>(&response_json) {
        result.idempotent_replay = true;
        return Ok(Some(result));
    }
    // Early builds of this backend stored only the entry.
    let entry: JournalEntry = serde_json::from_str(&response_json).map_err(map_json_err)?;
    Ok(Some(PostEntryResult {
        entry,
        idempotent_replay: true,
        account_versions: BTreeMap::new(),
    }))
}

async fn save_idempotency_tx(
    tx: &mut PgTx,
    scope: &str,
    key: &str,
    request_hash: &str,
    result: &PostEntryResult,
    now_s: &str,
) -> Result<(), LedgerError> {
    let response_json = serde_json::to_string(result).map_err(map_json_err)?;
    query(
        "INSERT INTO idempotency_keys (scope, idempotency_key, request_hash, response_json, journal_entry_id, created_at) VALUES ($1,$2,$3,$4,$5,$6)",
    )
    .bind(scope)
    .bind(key)
    .bind(request_hash)
    .bind(&response_json)
    .bind(&result.entry.id)
    .bind(now_s)
    .execute(&mut **tx)
    .await
    .map_err(map_pg_err)?;
    Ok(())
}

pub(crate) fn map_pg_err(err: SqlxError) -> LedgerError {
    if let SqlxError::Database(ref db_err) = err
        && matches!(db_err.code().as_deref(), Some("40001") | Some("40P01"))
    {
        return LedgerError::SerializationFailure(db_err.message().to_string());
    }
    LedgerError::Storage(err.to_string())
}

/// Runs any number of statements without parameters. Unlike `raw_sql`, whose future the compiler
/// cannot show to be `Send`, this lets callers spawn the operations built on it.
async fn run_script(conn: &mut PgConnection, sql: &str) -> Result<(), LedgerError> {
    conn.execute(sql).await.map_err(map_pg_err)?;
    Ok(())
}

/// Sleeps for a random part of an exponentially growing interval, so that transactions that
/// collided do not collide again in step.
async fn backoff(attempt: u32) {
    let ceiling_us = (4_000_u64 << attempt.min(6)).min(200_000);
    let wait_us = Uuid::new_v4().as_u64_pair().1 % ceiling_us;
    tokio::time::sleep(Duration::from_micros(wait_us)).await;
}

/// The versions of the migrations already applied, after checking that this build knows them all.
async fn applied_migrations(conn: &mut PgConnection) -> Result<Vec<i32>, LedgerError> {
    let applied: Vec<i32> =
        query_scalar("SELECT version FROM meridian_pg_migrations ORDER BY version")
            .fetch_all(conn)
            .await
            .map_err(map_pg_err)?;
    if let Some(version) = applied.last()
        && *version > MIGRATIONS.len() as i32
    {
        return Err(LedgerError::InvalidInput(format!(
            "database schema version {version} is not supported: this build knows versions up to {}",
            MIGRATIONS.len()
        )));
    }
    Ok(applied)
}

fn row_to_currency(r: &PgRow) -> Result<Currency, LedgerError> {
    let ts_s: String = r.get("created_at");
    Ok(Currency {
        code: r.get("code"),
        exponent: r.get::<i32, _>("exponent") as u8,
        name: r.get("name"),
        created_at: parse_ts(&ts_s)?,
    })
}

fn row_to_account(r: &PgRow) -> Result<Account, LedgerError> {
    let at_s: String = r.get("account_type");
    let meta_s: String = r.get("metadata_json");
    let created_s: String = r.get("created_at");
    let updated_s: String = r.get("updated_at");
    let posted: i64 = r.get("posted_balance");
    let pending_dec: i64 = r.get("pending_decrease");
    Ok(Account {
        id: r.get("id"),
        code: r.get("code"),
        name: r.get("name"),
        account_type: parse_account_type(&at_s)?,
        currency: r.get("currency"),
        allow_negative: r.get("allow_negative"),
        min_balance: r.get("min_balance"),
        max_balance: r.get("max_balance"),
        frozen: r.get("frozen"),
        posted_balance: posted,
        pending_increase: r.get("pending_increase"),
        pending_decrease: pending_dec,
        version: r.get::<i64, _>("version") as u64,
        metadata: serde_json::from_str(&meta_s).map_err(map_json_err)?,
        created_at: parse_ts(&created_s)?,
        updated_at: parse_ts(&updated_s)?,
    })
}

fn row_to_entry(r: &PgRow, postings: Vec<Posting>) -> Result<JournalEntry, LedgerError> {
    let status_s: String = r.get("status");
    let fx_s: Option<String> = r.get("fx_quote_json");
    let meta_s: String = r.get("metadata_json");
    let exp_s: Option<String> = r.get("expires_at");
    let created_s: String = r.get("created_at");
    let updated_s: String = r.get("updated_at");
    let fx_quote: Option<FxQuote> = fx_s
        .as_deref()
        .map(serde_json::from_str)
        .transpose()
        .map_err(|e| LedgerError::Storage(format!("invalid fx_quote_json: {e}")))?;
    Ok(JournalEntry {
        id: r.get("id"),
        status: parse_entry_status(&status_s)?,
        description: r.get("description"),
        external_ref: r.get("external_ref"),
        reverses_entry_id: r.get("reverses_entry_id"),
        settled_entry_id: r.get("settled_entry_id"),
        void_reason: r.get("void_reason"),
        expires_at: exp_s.as_deref().map(parse_ts).transpose()?,
        fx_quote,
        metadata: serde_json::from_str(&meta_s).map_err(map_json_err)?,
        postings,
        created_at: parse_ts(&created_s)?,
        updated_at: parse_ts(&updated_s)?,
    })
}

fn row_to_posting(r: &PgRow) -> Result<Posting, LedgerError> {
    let dir_s: String = r.get("direction");
    let ts_s: String = r.get("created_at");
    Ok(Posting {
        id: r.get("id"),
        entry_id: r.get("entry_id"),
        ordinal: r.get::<i32, _>("ordinal") as u32,
        account_id: r.get("account_id"),
        direction: parse_direction(&dir_s)?,
        amount: r.get("amount"),
        currency: r.get("currency"),
        memo: r.get("memo"),
        created_at: parse_ts(&ts_s)?,
    })
}

fn row_to_account_posting(r: &PgRow) -> Result<AccountPosting, LedgerError> {
    let status_s: String = r.get("status");
    Ok(AccountPosting {
        posting: row_to_posting(r)?,
        entry_status: parse_entry_status(&status_s)?,
    })
}

fn row_to_audit(r: &PgRow) -> Result<AuditRecord, LedgerError> {
    Ok(AuditRecord {
        seq: r.get("seq"),
        timestamp: r.get("timestamp"),
        event_type: r.get("event_type"),
        actor: r.get("actor"),
        entity_type: r.get("entity_type"),
        entity_id: r.get("entity_id"),
        payload_json: r.get("payload_json"),
        prev_hash: r.get("prev_hash"),
        entry_hash: r.get("entry_hash"),
    })
}

fn row_to_outbox(r: &PgRow) -> Result<OutboxEvent, LedgerError> {
    let ts_s: String = r.get("created_at");
    Ok(OutboxEvent {
        id: r.get("id"),
        event_type: r.get("event_type"),
        aggregate_id: r.get("aggregate_id"),
        payload_json: r.get("payload_json"),
        created_at: parse_ts(&ts_s)?,
    })
}

fn parse_account_type(raw: &str) -> Result<AccountType, LedgerError> {
    match raw {
        "asset" => Ok(AccountType::Asset),
        "liability" => Ok(AccountType::Liability),
        "equity" => Ok(AccountType::Equity),
        "revenue" => Ok(AccountType::Revenue),
        "expense" => Ok(AccountType::Expense),
        _ => Err(LedgerError::Storage(format!(
            "invalid account_type '{raw}'"
        ))),
    }
}

fn parse_entry_status(raw: &str) -> Result<EntryStatus, LedgerError> {
    match raw {
        "pending" => Ok(EntryStatus::Pending),
        "posted" => Ok(EntryStatus::Posted),
        "captured" => Ok(EntryStatus::Captured),
        "voided" => Ok(EntryStatus::Voided),
        _ => Err(LedgerError::Storage(format!(
            "invalid entry status '{raw}'"
        ))),
    }
}

fn parse_direction(raw: &str) -> Result<Direction, LedgerError> {
    match raw {
        "debit" => Ok(Direction::Debit),
        "credit" => Ok(Direction::Credit),
        _ => Err(LedgerError::Storage(format!(
            "invalid posting direction '{raw}'"
        ))),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use crate::cdc::{CdcConfig, PgCdcConsumer};
    use crate::pgoutput::CdcPayload;
    use meridian_core::verify_audit_chain;

    #[tokio::test]
    #[ignore = "requires MERIDIAN_TEST_POSTGRES_URL with wal_level=logical"]
    async fn postgres_backend_and_logical_replication_cdc_end_to_end() {
        let url = std::env::var("MERIDIAN_TEST_POSTGRES_URL")
            .expect("MERIDIAN_TEST_POSTGRES_URL must be set");
        let store = PostgresLedgerStore::connect(&url).await.unwrap();
        let code = format!("U{}", &Uuid::new_v4().simple().to_string()[..2]).to_uppercase();
        store
            .create_currency(&CreateCurrencyRequest {
                code: code.clone(),
                exponent: 2,
                name: "Test Currency".to_string(),
            })
            .await
            .unwrap();
        let eq = store
            .create_account(&CreateAccountRequest {
                code: format!("EQ-{code}"),
                name: "Equity".to_string(),
                account_type: AccountType::Equity,
                currency: code.clone(),
                allow_negative: true,
                min_balance: None,
                max_balance: None,
                metadata: BTreeMap::new(),
            })
            .await
            .unwrap();
        let asset = store
            .create_account(&CreateAccountRequest {
                code: format!("AS-{code}"),
                name: "Asset".to_string(),
                account_type: AccountType::Asset,
                currency: code.clone(),
                allow_negative: false,
                min_balance: None,
                max_balance: None,
                metadata: BTreeMap::new(),
            })
            .await
            .unwrap();

        let slot = format!(
            "meridian_test_{}",
            &Uuid::new_v4().simple().to_string()[..8]
        );
        let mut consumer = PgCdcConsumer::new(
            store.pool().clone(),
            CdcConfig {
                publication: "meridian_cdc_pub".to_string(),
                slot_name: slot,
                batch_size: 256,
                poll_interval: Duration::from_millis(50),
            },
        )
        .unwrap();
        consumer.ensure_publication_and_slot().await.unwrap();

        let res = store
            .post_entry(&PostEntryRequest {
                description: "CDC test transfer".to_string(),
                external_ref: None,
                actor: "test".to_string(),
                idempotency_key: format!("cdc-{code}"),
                pending: false,
                expires_at: None,
                expected_versions: BTreeMap::new(),
                fx_quote: None,
                metadata: BTreeMap::new(),
                postings: vec![
                    PostingInput {
                        account_id: asset.id.clone(),
                        direction: Direction::Debit,
                        amount: 1000,
                        currency: code.clone(),
                        memo: None,
                    },
                    PostingInput {
                        account_id: eq.id.clone(),
                        direction: Direction::Credit,
                        amount: 1000,
                        currency: code.clone(),
                        memo: None,
                    },
                ],
            })
            .await
            .unwrap();

        let audit = store.list_audit_records().await.unwrap();
        assert!(verify_audit_chain(&audit).valid);

        let batch = consumer.poll_batch().await.unwrap();
        let events = &batch.events;
        assert!(events.iter().any(
            |e| matches!(&e.payload, CdcPayload::Outbox(o) if o.aggregate_id == res.entry.id)
        ));
        assert!(
            events
                .iter()
                .any(|e| matches!(&e.payload, CdcPayload::Audit(a) if a.entity_id == res.entry.id))
        );
        consumer.acknowledge(&batch).await.unwrap();
        consumer.drop_slot().await.unwrap();
    }
}
