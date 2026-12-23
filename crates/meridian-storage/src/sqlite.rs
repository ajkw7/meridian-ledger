use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use chrono::{DateTime, Datelike, SecondsFormat, Utc};
use meridian_core::{
    Account, AccountPosting, AccountType, AuditRecord, CaptureHoldRequest, CreateAccountRequest,
    CreateCurrencyRequest, Currency, DELIVERY_MAX_ATTEMPTS, DeliveryStatus, Direction, EntryStatus,
    FaultInjector, FaultPoint, FxQuote, GENESIS_HASH, IdempotencyRecord, JournalEntry, LedgerError,
    OutboxEvent, PostEntryRequest, PostEntryResult, Posting, PostingInput, RegisterWebhookRequest,
    ReverseEntryRequest, VoidHoldRequest, WebhookDelivery, WebhookEndpoint, canonical_request_hash,
    compute_audit_hash, normal_delta, validate_currency_code, validate_postings_balanced,
    validate_webhook_url,
};
use rusqlite::{
    Connection, ErrorCode, OpenFlags, OptionalExtension, Row, Transaction, TransactionBehavior,
    params,
};
use serde::Serialize;
use uuid::Uuid;

use crate::page::{ListQuery, Page, PageRequest};
use crate::schema::{MIGRATIONS, TRIGGERS_SQL, migrate_in_tx, schema_version};

/// All ledger tables as of one point in time; see [`SqliteLedgerStore::read_snapshot`].
pub struct LedgerSnapshot {
    pub accounts: Vec<Account>,
    pub entries: Vec<JournalEntry>,
    pub audit_records: Vec<AuditRecord>,
    pub outbox_events: Vec<OutboxEvent>,
    pub idempotency_records: Vec<IdempotencyRecord>,
    pub deliveries: Vec<WebhookDelivery>,
}

/// Source of the current time; see [`SqliteLedgerStore::with_clock`].
pub type Clock = Arc<dyn Fn() -> DateTime<Utc> + Send + Sync>;

/// The `void_reason` of a hold released because it expired.
pub(crate) const EXPIRED_REASON: &str = "expired";
/// How long a connection waits for others before it reports that the database is locked.
const BUSY_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Clone)]
pub struct SqliteLedgerStore {
    db_path: PathBuf,
    clock: Clock,
    fault_injector: Option<Arc<FaultInjector>>,
    max_busy_retries: u32,
}

impl SqliteLedgerStore {
    /// Opens a ledger, creating the file if needed and upgrading an older schema in place.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, LedgerError> {
        let db_path = path.as_ref().to_path_buf();
        let store = Self {
            db_path,
            clock: Arc::new(Utc::now),
            fault_injector: None,
            max_busy_retries: 12,
        };
        let conn = store.open_conn()?;
        if schema_version(&conn)? != MIGRATIONS.len() as i64 {
            store.with_serializable_tx(false, |tx| Ok((migrate_in_tx(tx, MIGRATIONS)?, true)))?;
        }
        conn.execute_batch(TRIGGERS_SQL).map_err(map_sqlite_err)?;
        Ok(store)
    }

    /// Opens a ledger that must already exist: never creates a file, and leaves a file that is not
    /// a ledger untouched.
    pub fn open_existing(path: impl AsRef<Path>) -> Result<Self, LedgerError> {
        let path = path.as_ref();
        if !path.is_file() {
            return Err(LedgerError::InvalidInput(format!(
                "no ledger database at {}",
                path.display()
            )));
        }
        let conn = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_WRITE)
            .map_err(map_sqlite_err)?;
        let is_ledger: bool = conn
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'journal_entries')",
                [],
                |r| r.get(0),
            )
            .map_err(map_sqlite_err)?;
        drop(conn);
        if !is_ledger {
            return Err(LedgerError::InvalidInput(format!(
                "{} is not a ledger database",
                path.display()
            )));
        }
        Self::open(path)
    }

    pub fn with_fault_injector(mut self, injector: Arc<FaultInjector>) -> Self {
        self.fault_injector = Some(injector);
        self
    }

    /// Replaces the clock that dates journal entries and decides when holds expire. Webhook
    /// scheduling and audit timestamps keep using the system clock.
    pub fn with_clock(mut self, clock: Clock) -> Self {
        self.clock = clock;
        self
    }

    pub fn db_path(&self) -> &Path {
        &self.db_path
    }

    pub fn fault_injector(&self) -> Option<Arc<FaultInjector>> {
        self.fault_injector.clone()
    }

    fn open_conn(&self) -> Result<Connection, LedgerError> {
        let conn = Connection::open(&self.db_path).map_err(map_sqlite_err)?;
        conn.busy_timeout(BUSY_TIMEOUT).map_err(map_sqlite_err)?;
        // SQLite does not apply the busy timeout when it switches a file to WAL, so processes
        // that open an old or new file at the same time have to wait for each other here.
        let deadline = Instant::now() + BUSY_TIMEOUT;
        while let Err(err) = conn.execute_batch("PRAGMA journal_mode = WAL;") {
            if !is_busy_error(&err) || Instant::now() >= deadline {
                return Err(map_sqlite_err(err));
            }
            thread::sleep(Duration::from_millis(5));
        }
        conn.execute_batch("PRAGMA synchronous = FULL; PRAGMA foreign_keys = ON;")
            .map_err(map_sqlite_err)?;
        Ok(conn)
    }

    fn should_inject(&self, point: FaultPoint) -> bool {
        self.fault_injector
            .as_ref()
            .is_some_and(|inj| inj.should_trigger(point))
    }

    fn with_serializable_tx<T, F>(
        &self,
        allow_fault_injection: bool,
        mut op: F,
    ) -> Result<T, LedgerError>
    where
        F: FnMut(&Transaction<'_>) -> Result<(T, bool), LedgerError>,
    {
        let mut attempt = 0_u32;
        loop {
            attempt += 1;
            if allow_fault_injection && self.should_inject(FaultPoint::SqlBusyContention) {
                if attempt > self.max_busy_retries {
                    return Err(LedgerError::SerializationFailure(
                        "injected SQLITE_BUSY exhausted retries".to_string(),
                    ));
                }
                backoff_sleep(attempt);
                continue;
            }

            let mut conn = match self.open_conn() {
                Ok(c) => c,
                Err(err) if err.is_retryable() && attempt <= self.max_busy_retries => {
                    backoff_sleep(attempt);
                    continue;
                }
                Err(err) => return Err(err),
            };

            let tx = match conn.transaction_with_behavior(TransactionBehavior::Immediate) {
                Ok(t) => t,
                Err(e) if is_busy_error(&e) && attempt <= self.max_busy_retries => {
                    backoff_sleep(attempt);
                    continue;
                }
                Err(e) => return Err(map_sqlite_err(e)),
            };

            let (value, mutated) = match op(&tx) {
                Ok(res) => res,
                Err(err) if err.is_retryable() && attempt <= self.max_busy_retries => {
                    backoff_sleep(attempt);
                    continue;
                }
                Err(err) => return Err(err),
            };

            if allow_fault_injection && mutated && self.should_inject(FaultPoint::BeforeCommit) {
                // Dropping tx without calling commit() rolls back everything atomically.
                return Err(LedgerError::FaultInjected("BeforeCommit".to_string()));
            }

            if let Err(e) = tx.commit() {
                if is_busy_error(&e) && attempt <= self.max_busy_retries {
                    backoff_sleep(attempt);
                    continue;
                }
                return Err(map_sqlite_err(e));
            }

            if allow_fault_injection
                && mutated
                && self.should_inject(FaultPoint::AfterCommitBeforeResponse)
            {
                // Commit succeeded durably; simulate a dropped response to client.
                return Err(LedgerError::FaultInjected(
                    "AfterCommitBeforeResponse".to_string(),
                ));
            }

            return Ok(value);
        }
    }

    pub fn create_currency(&self, req: &CreateCurrencyRequest) -> Result<Currency, LedgerError> {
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

        self.with_serializable_tx(false, |tx| {
            let now = Utc::now();
            let now_s = fmt_ts(&now);
            let existing: Option<(u8, String, String)> = tx
                .query_row(
                    "SELECT exponent, name, created_at FROM currencies WHERE code = ?1",
                    params![code],
                    |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
                )
                .optional()
                .map_err(map_sqlite_err)?;

            if let Some((exp, existing_name, created_at_s)) = existing {
                if exp == req.exponent {
                    return Ok((
                        Currency {
                            code: code.clone(),
                            exponent: exp,
                            name: existing_name,
                            created_at: parse_ts(&created_at_s)?,
                        },
                        false,
                    ));
                }
                return Err(LedgerError::InvalidInput(format!(
                    "currency {code} already exists with exponent {exp}"
                )));
            }

            tx.execute(
                "INSERT INTO currencies (code, exponent, name, created_at) VALUES (?1, ?2, ?3, ?4)",
                params![code, req.exponent, name, now_s],
            )
            .map_err(map_sqlite_err)?;

            let currency = Currency {
                code: code.clone(),
                exponent: req.exponent,
                name: name.clone(),
                created_at: now,
            };
            append_audit_in_tx(
                tx,
                "currency.created",
                "system",
                "currency",
                &code,
                &currency,
            )?;
            Ok((currency, true))
        })
    }

    pub fn list_currencies(&self) -> Result<Vec<Currency>, LedgerError> {
        Ok(self.currencies_page(&PageRequest::default())?.items)
    }

    pub fn currencies_page(&self, page: &PageRequest) -> Result<Page<Currency>, LedgerError> {
        ListQuery {
            select: "SELECT code, exponent, name, created_at FROM currencies",
            filter: "",
            filter_arg: None,
            table: "currencies",
            id: "code",
            order: "code",
        }
        .fetch(&self.open_conn()?, page, row_to_currency, |c| {
            c.code.clone()
        })
    }

    pub fn create_account(&self, req: &CreateAccountRequest) -> Result<Account, LedgerError> {
        let code = req.code.trim().to_string();
        let name = req.name.trim().to_string();
        if code.is_empty() || name.is_empty() {
            return Err(LedgerError::InvalidInput(
                "account code and name must not be empty".to_string(),
            ));
        }
        let currency = validate_currency_code(&req.currency)?;
        if let (Some(min_b), Some(max_b)) = (req.min_balance, req.max_balance)
            && min_b > max_b
        {
            return Err(LedgerError::InvalidInput(
                "min_balance cannot exceed max_balance".to_string(),
            ));
        }

        self.with_serializable_tx(false, |tx| {
            let exists_curr: Option<String> = tx
                .query_row(
                    "SELECT code FROM currencies WHERE code = ?1",
                    params![currency],
                    |r| r.get(0),
                )
                .optional()
                .map_err(map_sqlite_err)?;
            if exists_curr.is_none() {
                return Err(LedgerError::CurrencyNotFound(currency.clone()));
            }
            let code_taken: bool = tx
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM accounts WHERE code = ?1)",
                    params![code],
                    |r| r.get(0),
                )
                .map_err(map_sqlite_err)?;
            if code_taken {
                return Err(LedgerError::DuplicateAccountCode(code.clone()));
            }

            let now = Utc::now();
            let now_s = fmt_ts(&now);
            let id = format!("acct_{}", Uuid::new_v4().simple());
            let metadata_json = serde_json::to_string(&req.metadata).map_err(map_json_err)?;

            tx.execute(
                "INSERT INTO accounts (
                    id, code, name, account_type, currency, allow_negative,
                    min_balance, max_balance, frozen, posted_balance,
                    pending_increase, pending_decrease, version, metadata_json,
                    created_at, updated_at
                ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 0, 0, 0, 0, 1, ?9, ?10, ?11)",
                params![
                    id,
                    code,
                    name,
                    req.account_type.as_str(),
                    currency,
                    i32::from(req.allow_negative),
                    req.min_balance,
                    req.max_balance,
                    metadata_json,
                    now_s,
                    now_s,
                ],
            )
            .map_err(map_sqlite_err)?;

            let account = Account {
                id: id.clone(),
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
            append_audit_in_tx(tx, "account.created", "system", "account", &id, &account)?;
            Ok((account, true))
        })
    }

    pub fn get_account(&self, account_id: &str) -> Result<Account, LedgerError> {
        let conn = self.open_conn()?;
        let row = conn
            .query_row(
                "SELECT id, code, name, account_type, currency, allow_negative,
                        min_balance, max_balance, frozen, posted_balance,
                        pending_increase, pending_decrease, version, metadata_json,
                        created_at, updated_at
                 FROM accounts WHERE id = ?1",
                params![account_id],
                row_to_account,
            )
            .optional()
            .map_err(map_sqlite_err)?;
        row.ok_or_else(|| LedgerError::AccountNotFound(account_id.to_string()))
    }

    pub fn get_account_by_code(&self, code: &str) -> Result<Account, LedgerError> {
        let conn = self.open_conn()?;
        let row = conn
            .query_row(
                "SELECT id, code, name, account_type, currency, allow_negative,
                        min_balance, max_balance, frozen, posted_balance,
                        pending_increase, pending_decrease, version, metadata_json,
                        created_at, updated_at
                 FROM accounts WHERE code = ?1",
                params![code],
                row_to_account,
            )
            .optional()
            .map_err(map_sqlite_err)?;
        row.ok_or_else(|| LedgerError::AccountNotFound(code.to_string()))
    }

    pub fn list_accounts(&self) -> Result<Vec<Account>, LedgerError> {
        load_accounts(&self.open_conn()?)
    }

    pub fn accounts_page(&self, page: &PageRequest) -> Result<Page<Account>, LedgerError> {
        load_accounts_page(&self.open_conn()?, page)
    }

    pub fn set_account_frozen(
        &self,
        account_id: &str,
        frozen: bool,
        actor: &str,
    ) -> Result<Account, LedgerError> {
        self.with_serializable_tx(false, |tx| {
            let mut acct = load_account_in_tx(tx, account_id)?;
            let now = Utc::now();
            let now_s = fmt_ts(&now);
            let old_ver = acct.version;
            let updated = tx
                .execute(
                    "UPDATE accounts SET frozen = ?1, version = version + 1, updated_at = ?2
                     WHERE id = ?3 AND version = ?4",
                    params![i32::from(frozen), now_s, account_id, old_ver],
                )
                .map_err(map_sqlite_err)?;
            if updated != 1 {
                return Err(LedgerError::VersionConflict {
                    account_id: account_id.to_string(),
                    expected: old_ver,
                    actual: old_ver + 1,
                });
            }
            acct.frozen = frozen;
            acct.version = old_ver + 1;
            acct.updated_at = now;
            let ev_type = if frozen {
                "account.frozen"
            } else {
                "account.unfrozen"
            };
            append_audit_in_tx(tx, ev_type, actor, "account", account_id, &acct)?;
            Ok((acct, true))
        })
    }

    pub fn post_entry(&self, req: &PostEntryRequest) -> Result<PostEntryResult, LedgerError> {
        let key = req.idempotency_key.trim();
        if key.is_empty() {
            return Err(LedgerError::InvalidInput(
                "idempotency_key must not be empty".to_string(),
            ));
        }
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
        let scope = "post_entry";

        self.with_serializable_tx(true, |tx| {
            if let Some(replayed) = check_idempotency_in_tx(tx, scope, key, &[&req_hash])? {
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

            let mut account_ids: Vec<String> =
                req.postings.iter().map(|p| p.account_id.clone()).collect();
            for aid in req.expected_versions.keys() {
                account_ids.push(aid.clone());
            }
            account_ids.sort();
            account_ids.dedup();

            if !req.expected_versions.is_empty()
                && self.should_inject(FaultPoint::OccVersionBump)
                && let Some(target_id) = req.expected_versions.keys().next()
            {
                tx.execute(
                    "UPDATE accounts SET version = version + 1 WHERE id = ?1",
                    params![target_id],
                )
                .map_err(map_sqlite_err)?;
            }

            let mut accounts = load_accounts_map_in_tx(tx, &account_ids)?;
            verify_expected_versions(&accounts, &req.expected_versions)?;

            let mut deltas: BTreeMap<String, AccountDelta> = BTreeMap::new();
            for p in &req.postings {
                let currency = validate_currency_code(&p.currency)?;
                let acct = accounts
                    .get(&p.account_id)
                    .ok_or_else(|| LedgerError::AccountNotFound(p.account_id.clone()))?;
                if acct.frozen {
                    return Err(LedgerError::AccountFrozen(acct.id.clone()));
                }
                if acct.currency != currency {
                    return Err(LedgerError::CurrencyMismatch {
                        account_id: acct.id.clone(),
                        account_currency: acct.currency.clone(),
                        posting_currency: currency,
                    });
                }
                let nd = normal_delta(acct.account_type, p.direction, p.amount)?;
                let d = deltas.entry(acct.id.clone()).or_default();
                if req.pending {
                    if nd >= 0 {
                        d.pending_inc_delta = d
                            .pending_inc_delta
                            .checked_add(nd)
                            .ok_or(LedgerError::ArithmeticOverflow)?;
                    } else {
                        let abs = nd.checked_neg().ok_or(LedgerError::ArithmeticOverflow)?;
                        d.pending_dec_delta = d
                            .pending_dec_delta
                            .checked_add(abs)
                            .ok_or(LedgerError::ArithmeticOverflow)?;
                    }
                } else {
                    d.posted_delta = d
                        .posted_delta
                        .checked_add(nd)
                        .ok_or(LedgerError::ArithmeticOverflow)?;
                }
            }

            let mut new_versions = BTreeMap::new();
            let now_s = fmt_ts(&now);

            for (aid, delta) in &deltas {
                let acct = accounts
                    .get_mut(aid)
                    .ok_or_else(|| LedgerError::AccountNotFound(aid.clone()))?;
                apply_delta_and_check_constraints(acct, delta)?;
                update_account_in_tx(tx, acct, &now_s)?;
                new_versions.insert(aid.clone(), acct.version);
            }

            let status = if req.pending {
                EntryStatus::Pending
            } else {
                EntryStatus::Posted
            };
            let entry = insert_entry_and_postings_in_tx(
                tx,
                status,
                &req.description,
                req.external_ref.as_deref(),
                None,
                req.fx_quote.as_ref(),
                &req.metadata,
                &req.postings,
                req.expires_at,
                &now,
            )?;

            let event_type = if req.pending {
                "hold.created"
            } else {
                "entry.posted"
            };
            append_audit_in_tx(
                tx,
                event_type,
                &req.actor,
                "journal_entry",
                &entry.id,
                &entry,
            )?;
            emit_outbox_in_tx(tx, event_type, &entry.id, &entry)?;

            let result = PostEntryResult {
                entry,
                idempotent_replay: false,
                account_versions: new_versions,
            };
            save_idempotency_in_tx(
                tx,
                scope,
                key,
                &req_hash,
                &result,
                Some(&result.entry.id),
                &now_s,
            )?;
            Ok((result, true))
        })
    }

    pub fn reverse_entry(&self, req: &ReverseEntryRequest) -> Result<PostEntryResult, LedgerError> {
        let key = req.idempotency_key.trim();
        if key.is_empty() {
            return Err(LedgerError::InvalidInput(
                "idempotency_key must not be empty".to_string(),
            ));
        }
        // Versions are a precondition, not part of what is asked for: a retry may carry new ones.
        let req_hash = canonical_request_hash(&ReverseEntryRequest {
            expected_versions: BTreeMap::new(),
            ..req.clone()
        })?;
        // Keys stored by older builds hashed the versions too; an exact retry must still match.
        let legacy_hash = canonical_request_hash(req)?;
        let scope = "reverse_entry";

        self.with_serializable_tx(true, |tx| {
            if let Some(replayed) =
                check_idempotency_in_tx(tx, scope, key, &[&req_hash, &legacy_hash])?
            {
                return Ok((replayed, false));
            }

            let original = load_entry_in_tx(tx, &req.entry_id)?;
            if original.status != EntryStatus::Posted {
                return Err(LedgerError::InvalidHoldState {
                    entry_id: original.id.clone(),
                    status: original.status.as_str().to_string(),
                });
            }

            let already_rev: Option<String> = tx
                .query_row(
                    "SELECT id FROM journal_entries WHERE reverses_entry_id = ?1",
                    params![original.id],
                    |r| r.get(0),
                )
                .optional()
                .map_err(map_sqlite_err)?;
            if already_rev.is_some() {
                return Err(LedgerError::AlreadyReversed(original.id.clone()));
            }

            let reversed_postings: Vec<PostingInput> = original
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

            let mut account_ids: Vec<String> = reversed_postings
                .iter()
                .map(|p| p.account_id.clone())
                .collect();
            for aid in req.expected_versions.keys() {
                account_ids.push(aid.clone());
            }
            account_ids.sort();
            account_ids.dedup();

            let mut accounts = load_accounts_map_in_tx(tx, &account_ids)?;
            verify_expected_versions(&accounts, &req.expected_versions)?;

            let mut deltas: BTreeMap<String, AccountDelta> = BTreeMap::new();
            for p in &reversed_postings {
                let acct = accounts
                    .get(&p.account_id)
                    .ok_or_else(|| LedgerError::AccountNotFound(p.account_id.clone()))?;
                if acct.frozen {
                    return Err(LedgerError::AccountFrozen(acct.id.clone()));
                }
                let nd = normal_delta(acct.account_type, p.direction, p.amount)?;
                let d = deltas.entry(acct.id.clone()).or_default();
                d.posted_delta = d
                    .posted_delta
                    .checked_add(nd)
                    .ok_or(LedgerError::ArithmeticOverflow)?;
            }

            let now = (self.clock)();
            let now_s = fmt_ts(&now);
            let mut new_versions = BTreeMap::new();
            for (aid, delta) in &deltas {
                let acct = accounts
                    .get_mut(aid)
                    .ok_or_else(|| LedgerError::AccountNotFound(aid.clone()))?;
                apply_delta_and_check_constraints(acct, delta)?;
                update_account_in_tx(tx, acct, &now_s)?;
                new_versions.insert(aid.clone(), acct.version);
            }

            let mut meta = BTreeMap::new();
            meta.insert("reversal_reason".to_string(), req.reason.clone());
            let entry = insert_entry_and_postings_in_tx(
                tx,
                EntryStatus::Posted,
                &format!("Reversal of {}: {}", original.id, req.reason),
                original.external_ref.as_deref(),
                Some(&original.id),
                original.fx_quote.as_ref(),
                &meta,
                &reversed_postings,
                None,
                &now,
            )?;

            append_audit_in_tx(
                tx,
                "entry.reversed",
                &req.actor,
                "journal_entry",
                &entry.id,
                &entry,
            )?;
            emit_outbox_in_tx(tx, "entry.reversed", &entry.id, &entry)?;

            let result = PostEntryResult {
                entry,
                idempotent_replay: false,
                account_versions: new_versions,
            };
            save_idempotency_in_tx(
                tx,
                scope,
                key,
                &req_hash,
                &result,
                Some(&result.entry.id),
                &now_s,
            )?;
            Ok((result, true))
        })
    }

    pub fn capture_hold(&self, req: &CaptureHoldRequest) -> Result<PostEntryResult, LedgerError> {
        let key = req.idempotency_key.trim();
        if key.is_empty() {
            return Err(LedgerError::InvalidInput(
                "idempotency_key must not be empty".to_string(),
            ));
        }
        // Versions are a precondition, not part of what is asked for: a retry may carry new ones.
        let req_hash = canonical_request_hash(&CaptureHoldRequest {
            expected_versions: BTreeMap::new(),
            ..req.clone()
        })?;
        // Keys stored by older builds hashed the versions too; an exact retry must still match.
        let legacy_hash = canonical_request_hash(req)?;
        let scope = "capture_hold";

        self.with_serializable_tx(true, |tx| {
            if let Some(replayed) =
                check_idempotency_in_tx(tx, scope, key, &[&req_hash, &legacy_hash])?
            {
                return Ok((replayed, false));
            }

            let hold = load_entry_in_tx(tx, &req.hold_entry_id)?;
            // Read under the write lock: what decides is when the capture takes effect.
            let now = (self.clock)();
            if let Some(expires_at) = hold.expires_at
                && expires_at <= if hold.status == EntryStatus::Pending { now } else { hold.updated_at }
            {
                return Err(LedgerError::HoldExpired {
                    entry_id: hold.id.clone(),
                    expires_at,
                });
            }
            if hold.status != EntryStatus::Pending {
                return Err(LedgerError::InvalidHoldState {
                    entry_id: hold.id.clone(),
                    status: hold.status.as_str().to_string(),
                });
            }

            let capture_postings: Vec<PostingInput> = match req.capture_amount {
                None => hold
                    .postings
                    .iter()
                    .map(|p| PostingInput {
                        account_id: p.account_id.clone(),
                        direction: p.direction,
                        amount: p.amount,
                        currency: p.currency.clone(),
                        memo: p.memo.clone(),
                    })
                    .collect(),
                Some(amt) => {
                    if hold.postings.len() != 2 || hold.postings[0].currency != hold.postings[1].currency {
                        return Err(LedgerError::InvalidInput(
                            "partial capture is only supported for 2-leg single-currency holds"
                                .to_string(),
                        ));
                    }
                    let orig_amt = hold.postings[0].amount;
                    if amt <= 0 || amt > orig_amt {
                        return Err(LedgerError::InvalidCaptureAmount {
                            entry_id: hold.id.clone(),
                            requested: amt,
                            original: orig_amt,
                        });
                    }
                    hold.postings
                        .iter()
                        .map(|p| PostingInput {
                            account_id: p.account_id.clone(),
                            direction: p.direction,
                            amount: amt,
                            currency: p.currency.clone(),
                            memo: Some(format!("partial capture of {}", hold.id)),
                        })
                        .collect()
                }
            };

            let mut account_ids: Vec<String> =
                hold.postings.iter().map(|p| p.account_id.clone()).collect();
            for aid in req.expected_versions.keys() {
                account_ids.push(aid.clone());
            }
            account_ids.sort();
            account_ids.dedup();

            let mut accounts = load_accounts_map_in_tx(tx, &account_ids)?;
            verify_expected_versions(&accounts, &req.expected_versions)?;

            let mut deltas: BTreeMap<String, AccountDelta> = BTreeMap::new();
            // Release original pending amounts.
            for p in &hold.postings {
                let acct = accounts
                    .get(&p.account_id)
                    .ok_or_else(|| LedgerError::AccountNotFound(p.account_id.clone()))?;
                if acct.frozen {
                    return Err(LedgerError::AccountFrozen(acct.id.clone()));
                }
                let nd = normal_delta(acct.account_type, p.direction, p.amount)?;
                let d = deltas.entry(acct.id.clone()).or_default();
                if nd >= 0 {
                    d.pending_inc_delta = d
                        .pending_inc_delta
                        .checked_sub(nd)
                        .ok_or(LedgerError::ArithmeticOverflow)?;
                } else {
                    let abs = nd.checked_neg().ok_or(LedgerError::ArithmeticOverflow)?;
                    d.pending_dec_delta = d
                        .pending_dec_delta
                        .checked_sub(abs)
                        .ok_or(LedgerError::ArithmeticOverflow)?;
                }
            }
            // Apply captured posted amounts.
            for p in &capture_postings {
                let acct = accounts
                    .get(&p.account_id)
                    .ok_or_else(|| LedgerError::AccountNotFound(p.account_id.clone()))?;
                let nd = normal_delta(acct.account_type, p.direction, p.amount)?;
                let d = deltas.entry(acct.id.clone()).or_default();
                d.posted_delta = d
                    .posted_delta
                    .checked_add(nd)
                    .ok_or(LedgerError::ArithmeticOverflow)?;
            }

            let now_s = fmt_ts(&now);
            let mut new_versions = BTreeMap::new();
            for (aid, delta) in &deltas {
                let acct = accounts
                    .get_mut(aid)
                    .ok_or_else(|| LedgerError::AccountNotFound(aid.clone()))?;
                apply_delta_and_check_constraints(acct, delta)?;
                update_account_in_tx(tx, acct, &now_s)?;
                new_versions.insert(aid.clone(), acct.version);
            }

            let mut meta = hold.metadata.clone();
            meta.insert("settled_hold_id".to_string(), hold.id.clone());
            let settled_entry = insert_entry_and_postings_in_tx(
                tx,
                EntryStatus::Posted,
                &format!("Capture of hold {}", hold.id),
                hold.external_ref.as_deref(),
                None,
                hold.fx_quote.as_ref(),
                &meta,
                &capture_postings,
                None,
                &now,
            )?;

            tx.execute(
                "UPDATE journal_entries SET status = 'captured', settled_entry_id = ?1, updated_at = ?2
                 WHERE id = ?3 AND status = 'pending'",
                params![settled_entry.id, now_s, hold.id],
            )
            .map_err(map_sqlite_err)?;

            append_audit_in_tx(
                tx,
                "hold.captured",
                &req.actor,
                "journal_entry",
                &settled_entry.id,
                &settled_entry,
            )?;
            emit_outbox_in_tx(tx, "hold.captured", &settled_entry.id, &settled_entry)?;

            let result = PostEntryResult {
                entry: settled_entry,
                idempotent_replay: false,
                account_versions: new_versions,
            };
            save_idempotency_in_tx(
                tx,
                scope,
                key,
                &req_hash,
                &result,
                Some(&result.entry.id),
                &now_s,
            )?;
            Ok((result, true))
        })
    }

    pub fn void_hold(&self, req: &VoidHoldRequest) -> Result<PostEntryResult, LedgerError> {
        let key = req.idempotency_key.trim();
        if key.is_empty() {
            return Err(LedgerError::InvalidInput(
                "idempotency_key must not be empty".to_string(),
            ));
        }
        // Versions are a precondition, not part of what is asked for: a retry may carry new ones.
        let req_hash = canonical_request_hash(&VoidHoldRequest {
            expected_versions: BTreeMap::new(),
            ..req.clone()
        })?;
        // Keys stored by older builds hashed the versions too; an exact retry must still match.
        let legacy_hash = canonical_request_hash(req)?;
        let scope = "void_hold";

        self.with_serializable_tx(true, |tx| {
            if let Some(replayed) =
                check_idempotency_in_tx(tx, scope, key, &[&req_hash, &legacy_hash])?
            {
                return Ok((replayed, false));
            }

            let hold = load_entry_in_tx(tx, &req.hold_entry_id)?;
            if hold.status != EntryStatus::Pending {
                return Err(LedgerError::InvalidHoldState {
                    entry_id: hold.id.clone(),
                    status: hold.status.as_str().to_string(),
                });
            }

            let mut account_ids: Vec<String> =
                hold.postings.iter().map(|p| p.account_id.clone()).collect();
            for aid in req.expected_versions.keys() {
                account_ids.push(aid.clone());
            }
            account_ids.sort();
            account_ids.dedup();

            let accounts = load_accounts_map_in_tx(tx, &account_ids)?;
            verify_expected_versions(&accounts, &req.expected_versions)?;

            let now = (self.clock)();
            let (hold, new_versions) =
                release_hold_in_tx(tx, hold, &req.reason, "hold.voided", &req.actor, now)?;

            let result = PostEntryResult {
                entry: hold,
                idempotent_replay: false,
                account_versions: new_versions,
            };
            save_idempotency_in_tx(
                tx,
                scope,
                key,
                &req_hash,
                &result,
                Some(&result.entry.id),
                &fmt_ts(&now),
            )?;
            Ok((result, true))
        })
    }

    /// Open holds whose expiry has passed, longest overdue first.
    pub fn due_hold_ids(&self) -> Result<Vec<String>, LedgerError> {
        let conn = self.open_conn()?;
        let mut stmt = conn
            .prepare(
                "SELECT id FROM journal_entries
                 WHERE status = 'pending' AND expires_at <= ?1
                 ORDER BY expires_at, id",
            )
            .map_err(map_sqlite_err)?;
        let rows = stmt
            .query_map(params![fmt_ts(&(self.clock)())], |r| r.get(0))
            .map_err(map_sqlite_err)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row.map_err(map_sqlite_err)?);
        }
        Ok(out)
    }

    /// Voids a hold whose expiry has passed and releases its funds. Returns `None`, changing
    /// nothing, if the hold is already settled or not due, so repeating the call is safe.
    pub fn expire_hold(&self, entry_id: &str) -> Result<Option<JournalEntry>, LedgerError> {
        self.with_serializable_tx(true, |tx| {
            let hold = load_entry_in_tx(tx, entry_id)?;
            let now = (self.clock)();
            if hold.status != EntryStatus::Pending || hold.expires_at.is_none_or(|t| t > now) {
                return Ok((None, false));
            }
            let (hold, _) =
                release_hold_in_tx(tx, hold, EXPIRED_REASON, "hold.expired", "system", now)?;
            Ok((Some(hold), true))
        })
    }

    pub fn get_entry(&self, entry_id: &str) -> Result<JournalEntry, LedgerError> {
        let conn = self.open_conn()?;
        let tx = conn.unchecked_transaction().map_err(map_sqlite_err)?;
        load_entry_in_tx(&tx, entry_id)
    }

    /// Holds that have been neither captured nor voided, oldest first.
    pub fn open_holds_page(&self, page: &PageRequest) -> Result<Page<JournalEntry>, LedgerError> {
        let conn = self.open_conn()?;
        // Entries and postings are separate queries, so read both from one snapshot.
        let tx = conn.unchecked_transaction().map_err(map_sqlite_err)?;
        let mut holds = ListQuery {
            select: "SELECT id, status, description, external_ref, reverses_entry_id,
                            settled_entry_id, fx_quote_json, metadata_json, created_at, updated_at,
                            void_reason, expires_at
                     FROM journal_entries",
            // Spelled out rather than bound, so that SQLite can use the partial index.
            filter: "status = 'pending'",
            filter_arg: None,
            table: "journal_entries",
            id: "id",
            order: "created_at, id",
        }
        .fetch(&tx, page, row_to_entry_header, |e| e.id.clone())?;
        for hold in &mut holds.items {
            hold.postings = load_postings_in_tx(&tx, &hold.id)?;
        }
        Ok(holds)
    }

    pub fn list_postings_for_account(
        &self,
        account_id: &str,
    ) -> Result<Vec<AccountPosting>, LedgerError> {
        Ok(self
            .account_postings_page(account_id, &PageRequest::default())?
            .items)
    }

    pub fn account_postings_page(
        &self,
        account_id: &str,
        page: &PageRequest,
    ) -> Result<Page<AccountPosting>, LedgerError> {
        ListQuery {
            select: "SELECT p.id, p.entry_id, p.ordinal, p.account_id, p.direction, p.amount, p.currency,
                            p.memo, p.created_at, e.status
                     FROM postings p
                     JOIN journal_entries e ON e.id = p.entry_id",
            filter: "p.account_id = ?1",
            filter_arg: Some(account_id),
            table: "postings p",
            id: "p.id",
            order: "p.created_at, p.ordinal, p.id",
        }
        .fetch(&self.open_conn()?, page, row_to_account_posting, |p| p.posting.id.clone())
    }

    pub fn all_journal_entries_with_postings(&self) -> Result<Vec<JournalEntry>, LedgerError> {
        let conn = self.open_conn()?;
        // Entries and postings are two queries, so read both from one snapshot.
        let tx = conn.unchecked_transaction().map_err(map_sqlite_err)?;
        load_journal_entries_with_postings(&tx)
    }

    pub fn list_audit_records(&self) -> Result<Vec<AuditRecord>, LedgerError> {
        load_audit_records(&self.open_conn()?)
    }

    pub fn audit_records_page(&self, page: &PageRequest) -> Result<Page<AuditRecord>, LedgerError> {
        load_audit_records_page(&self.open_conn()?, page)
    }

    pub fn list_outbox_events(&self) -> Result<Vec<OutboxEvent>, LedgerError> {
        load_outbox_events(&self.open_conn()?)
    }

    pub fn list_idempotency_records(&self) -> Result<Vec<IdempotencyRecord>, LedgerError> {
        load_idempotency_records(&self.open_conn()?)
    }

    pub fn register_webhook(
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

        self.with_serializable_tx(false, |tx| {
            let id = format!("wh_{}", Uuid::new_v4().simple());
            let now = Utc::now();
            let now_s = fmt_ts(&now);
            let event_types_json = serde_json::to_string(&req.event_types).map_err(map_json_err)?;
            tx.execute(
                "INSERT INTO webhook_endpoints (id, url, secret, event_types_json, active, created_at)
                 VALUES (?1, ?2, ?3, ?4, 1, ?5)",
                params![id, url, secret, event_types_json, now_s],
            )
            .map_err(map_sqlite_err)?;
            let ep = WebhookEndpoint {
                id: id.clone(),
                url: url.clone(),
                secret: secret.clone(),
                event_types: req.event_types.clone(),
                active: true,
                created_at: now,
            };
            append_audit_in_tx(tx, "webhook.registered", "system", "webhook", &id, &serde_json::json!({
                "id": ep.id,
                "url": ep.url,
                "event_types": ep.event_types,
            }))?;
            Ok((ep, true))
        })
    }

    pub fn list_webhooks(&self) -> Result<Vec<WebhookEndpoint>, LedgerError> {
        Ok(self.webhooks_page(&PageRequest::default())?.items)
    }

    pub fn webhooks_page(&self, page: &PageRequest) -> Result<Page<WebhookEndpoint>, LedgerError> {
        ListQuery {
            select: "SELECT id, url, secret, event_types_json, active, created_at
                     FROM webhook_endpoints",
            filter: "",
            filter_arg: None,
            table: "webhook_endpoints",
            id: "id",
            order: "created_at, id",
        }
        .fetch(&self.open_conn()?, page, row_to_webhook, |w| w.id.clone())
    }

    /// Disables or re-enables a webhook. While disabled it is sent nothing: new events are not
    /// queued for it, and deliveries already queued wait until it is enabled again. An attempt
    /// already leased by a dispatcher may still go out.
    pub fn set_webhook_active(
        &self,
        endpoint_id: &str,
        active: bool,
        actor: &str,
    ) -> Result<WebhookEndpoint, LedgerError> {
        self.with_serializable_tx(false, |tx| {
            let mut ep = tx
                .query_row(
                    "SELECT id, url, secret, event_types_json, active, created_at
                     FROM webhook_endpoints WHERE id = ?1",
                    params![endpoint_id],
                    row_to_webhook,
                )
                .optional()
                .map_err(map_sqlite_err)?
                .ok_or_else(|| LedgerError::WebhookNotFound(endpoint_id.to_string()))?;
            if ep.active == active {
                return Ok((ep, false));
            }
            tx.execute(
                "UPDATE webhook_endpoints SET active = ?1 WHERE id = ?2",
                params![i32::from(active), endpoint_id],
            )
            .map_err(map_sqlite_err)?;
            ep.active = active;
            let ev_type = if active {
                "webhook.enabled"
            } else {
                "webhook.disabled"
            };
            append_audit_in_tx(tx, ev_type, actor, "webhook", endpoint_id, &ep)?;
            Ok((ep, true))
        })
    }

    /// Endpoints that currently have at least one delivery ready to be leased.
    pub fn endpoints_with_due_deliveries(&self) -> Result<Vec<String>, LedgerError> {
        let conn = self.open_conn()?;
        let mut stmt = conn
            .prepare(
                "SELECT d.endpoint_id
                 FROM webhook_deliveries d
                 JOIN webhook_endpoints e ON e.id = d.endpoint_id
                 WHERE e.active = 1
                   AND (
                        (d.status = 'pending' AND d.next_attempt_at <= ?1)
                        OR (d.status = 'in_flight' AND d.locked_until <= ?1)
                   )
                 GROUP BY d.endpoint_id
                 ORDER BY MIN(d.next_attempt_at)",
            )
            .map_err(map_sqlite_err)?;
        let rows = stmt
            .query_map(params![fmt_ts(&Utc::now())], |r| r.get(0))
            .map_err(map_sqlite_err)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row.map_err(map_sqlite_err)?);
        }
        Ok(out)
    }

    pub fn lease_due_deliveries(
        &self,
        worker_id: &str,
        endpoint_id: &str,
        limit: usize,
        lease_secs: i64,
    ) -> Result<Vec<WebhookDelivery>, LedgerError> {
        self.with_serializable_tx(false, |tx| {
            let now = Utc::now();
            let now_s = fmt_ts(&now);
            let lease_until = now + chrono::Duration::seconds(lease_secs.max(1));
            let lease_until_s = fmt_ts(&lease_until);

            let mut stmt = tx
                .prepare(
                    "SELECT d.id, d.outbox_event_id, d.endpoint_id, e.url, e.secret,
                            o.event_type, o.payload_json, d.status, d.attempts, d.max_attempts,
                            d.next_attempt_at, d.last_http_status, d.last_error,
                            d.locked_by, d.locked_until, d.delivered_at, d.created_at, d.updated_at
                     FROM webhook_deliveries d
                     JOIN outbox_events o ON o.id = d.outbox_event_id
                     JOIN webhook_endpoints e ON e.id = d.endpoint_id
                     WHERE e.active = 1
                       AND d.endpoint_id = ?3
                       AND (
                            (d.status = 'pending' AND d.next_attempt_at <= ?1)
                            OR (d.status = 'in_flight' AND d.locked_until <= ?1)
                       )
                     ORDER BY d.next_attempt_at ASC
                     LIMIT ?2",
                )
                .map_err(map_sqlite_err)?;

            let mut candidates = Vec::new();
            let rows = stmt
                .query_map(params![now_s, limit as i64, endpoint_id], row_to_delivery)
                .map_err(map_sqlite_err)?;
            for row in rows {
                candidates.push(row.map_err(map_sqlite_err)?);
            }
            drop(stmt);

            let mut leased = Vec::with_capacity(candidates.len());
            for mut d in candidates {
                let next_attempts = d.attempts + 1;
                tx.execute(
                    "UPDATE webhook_deliveries
                     SET status = 'in_flight',
                         attempts = ?1,
                         locked_by = ?2,
                         locked_until = ?3,
                         updated_at = ?4
                     WHERE id = ?5",
                    params![next_attempts, worker_id, lease_until_s, now_s, d.id],
                )
                .map_err(map_sqlite_err)?;
                d.status = DeliveryStatus::InFlight;
                d.attempts = next_attempts;
                d.locked_by = Some(worker_id.to_string());
                d.locked_until = Some(lease_until);
                d.updated_at = now;
                leased.push(d);
            }

            let changed = !leased.is_empty();
            Ok((leased, changed))
        })
    }

    pub fn reclaim_stale_leases(&self) -> Result<usize, LedgerError> {
        self.with_serializable_tx(false, |tx| {
            let now_s = fmt_ts(&Utc::now());
            let count = tx
                .execute(
                    "UPDATE webhook_deliveries
                     SET status = 'pending', locked_by = NULL, locked_until = NULL,
                         next_attempt_at = ?1, updated_at = ?1
                     WHERE status = 'in_flight' AND locked_until <= ?1",
                    params![now_s],
                )
                .map_err(map_sqlite_err)?;
            Ok((count, count > 0))
        })
    }

    pub fn force_expire_in_flight_leases(&self) -> Result<usize, LedgerError> {
        self.with_serializable_tx(false, |tx| {
            let past = fmt_ts(&(Utc::now() - chrono::Duration::seconds(60)));
            let count = tx
                .execute(
                    "UPDATE webhook_deliveries
                     SET locked_until = ?1
                     WHERE status = 'in_flight'",
                    params![past],
                )
                .map_err(map_sqlite_err)?;
            Ok((count, count > 0))
        })
    }

    /// Records a successful attempt. Fails unless `worker_id` still holds the lease it was given
    /// for this `attempt`; the attempt number tells apart two leases taken by the same worker.
    pub fn mark_delivery_succeeded(
        &self,
        delivery_id: &str,
        worker_id: &str,
        attempt: u32,
        http_status: u16,
    ) -> Result<(), LedgerError> {
        self.with_serializable_tx(false, |tx| {
            let now_s = fmt_ts(&Utc::now());
            let updated = tx
                .execute(
                    "UPDATE webhook_deliveries
                     SET status = 'delivered',
                         last_http_status = ?1,
                         last_error = NULL,
                         locked_by = NULL,
                         locked_until = NULL,
                         delivered_at = ?2,
                         updated_at = ?2
                     WHERE id = ?3 AND status = 'in_flight' AND locked_by = ?4 AND attempts = ?5",
                    params![
                        i32::from(http_status),
                        now_s,
                        delivery_id,
                        worker_id,
                        attempt
                    ],
                )
                .map_err(map_sqlite_err)?;
            if updated == 0 {
                return Err(lease_lost_error(tx, delivery_id, worker_id, attempt)?);
            }
            Ok(((), true))
        })
    }

    /// Records a failed attempt, under the same lease rules as [`Self::mark_delivery_succeeded`].
    #[allow(clippy::too_many_arguments)]
    pub fn mark_delivery_failed(
        &self,
        delivery_id: &str,
        worker_id: &str,
        attempt: u32,
        http_status: Option<u16>,
        error_msg: &str,
        next_attempt_at: DateTime<Utc>,
        dead_letter: bool,
    ) -> Result<(), LedgerError> {
        self.with_serializable_tx(false, |tx| {
            let now_s = fmt_ts(&Utc::now());
            let status = if dead_letter {
                "dead_letter"
            } else {
                "pending"
            };
            let updated = tx
                .execute(
                    "UPDATE webhook_deliveries
                     SET status = ?1,
                         last_http_status = ?2,
                         last_error = ?3,
                         next_attempt_at = ?4,
                         locked_by = NULL,
                         locked_until = NULL,
                         updated_at = ?5
                     WHERE id = ?6 AND status = 'in_flight' AND locked_by = ?7 AND attempts = ?8",
                    params![
                        status,
                        http_status.map(i32::from),
                        error_msg,
                        fmt_ts(&next_attempt_at),
                        now_s,
                        delivery_id,
                        worker_id,
                        attempt
                    ],
                )
                .map_err(map_sqlite_err)?;
            if updated == 0 {
                return Err(lease_lost_error(tx, delivery_id, worker_id, attempt)?);
            }
            Ok(((), true))
        })
    }

    pub fn replay_dead_letter(&self, delivery_id: &str) -> Result<WebhookDelivery, LedgerError> {
        self.with_serializable_tx(false, |tx| {
            let now_s = fmt_ts(&Utc::now());
            let updated = tx
                .execute(
                    "UPDATE webhook_deliveries
                     SET status = 'pending',
                         attempts = 0,
                         max_attempts = MAX(max_attempts, ?3),
                         next_attempt_at = ?1,
                         locked_by = NULL,
                         locked_until = NULL,
                         last_error = NULL,
                         updated_at = ?1
                     WHERE id = ?2 AND status = 'dead_letter'",
                    params![now_s, delivery_id, DELIVERY_MAX_ATTEMPTS],
                )
                .map_err(map_sqlite_err)?;
            if updated == 0 {
                return Err(LedgerError::InvalidDeliveryState {
                    delivery_id: delivery_id.to_string(),
                    status: delivery_status_in_tx(tx, delivery_id)?,
                    expected: "dead_letter".to_string(),
                });
            }
            let d = tx
                .query_row(
                    "SELECT d.id, d.outbox_event_id, d.endpoint_id, e.url, e.secret,
                            o.event_type, o.payload_json, d.status, d.attempts, d.max_attempts,
                            d.next_attempt_at, d.last_http_status, d.last_error,
                            d.locked_by, d.locked_until, d.delivered_at, d.created_at, d.updated_at
                     FROM webhook_deliveries d
                     JOIN outbox_events o ON o.id = d.outbox_event_id
                     JOIN webhook_endpoints e ON e.id = d.endpoint_id
                     WHERE d.id = ?1",
                    params![delivery_id],
                    row_to_delivery,
                )
                .map_err(map_sqlite_err)?;
            Ok((d, true))
        })
    }

    pub fn list_deliveries(
        &self,
        status_filter: Option<DeliveryStatus>,
    ) -> Result<Vec<WebhookDelivery>, LedgerError> {
        load_deliveries(&self.open_conn()?, status_filter)
    }

    pub fn deliveries_page(
        &self,
        status_filter: Option<DeliveryStatus>,
        page: &PageRequest,
    ) -> Result<Page<WebhookDelivery>, LedgerError> {
        load_deliveries_page(&self.open_conn()?, status_filter, page)
    }

    /// Reads every table reconciliation compares from a single read transaction, so entries
    /// committed while it runs are either wholly visible or not visible at all.
    pub fn read_snapshot(&self) -> Result<LedgerSnapshot, LedgerError> {
        let conn = self.open_conn()?;
        let tx = conn.unchecked_transaction().map_err(map_sqlite_err)?;
        Ok(LedgerSnapshot {
            accounts: load_accounts(&tx)?,
            entries: load_journal_entries_with_postings(&tx)?,
            audit_records: load_audit_records(&tx)?,
            outbox_events: load_outbox_events(&tx)?,
            idempotency_records: load_idempotency_records(&tx)?,
            deliveries: load_deliveries(&tx, None)?,
        })
    }

    /// Executes raw SQL on a standalone connection (used by `CorruptionInjector` / immutability tests).
    pub fn execute_raw_sql(&self, sql: &str) -> Result<(), LedgerError> {
        let conn = self.open_conn()?;
        conn.execute_batch(sql).map_err(map_sqlite_err)
    }
}

/// Explicit corruption injector for testing automated reconciliation detection.
/// Temporarily drops immutability triggers solely on the test database file.
pub struct CorruptionInjector<'a> {
    store: &'a SqliteLedgerStore,
}

impl<'a> CorruptionInjector<'a> {
    pub fn new(store: &'a SqliteLedgerStore) -> Self {
        Self { store }
    }

    pub fn skew_account_balance(&self, account_id: &str, delta: i64) -> Result<(), LedgerError> {
        let conn = self.store.open_conn()?;
        conn.execute(
            "UPDATE accounts SET posted_balance = posted_balance + ?1 WHERE id = ?2",
            params![delta, account_id],
        )
        .map_err(map_sqlite_err)?;
        Ok(())
    }

    pub fn tamper_audit_payload(&self, seq: i64, new_payload: &str) -> Result<(), LedgerError> {
        let conn = self.store.open_conn()?;
        conn.execute_batch("DROP TRIGGER IF EXISTS trg_audit_log_no_update;")
            .map_err(map_sqlite_err)?;
        conn.execute(
            "UPDATE audit_log SET payload_json = ?1 WHERE seq = ?2",
            params![new_payload, seq],
        )
        .map_err(map_sqlite_err)?;
        conn.execute_batch(TRIGGERS_SQL).map_err(map_sqlite_err)?;
        Ok(())
    }

    pub fn delete_outbox_for_aggregate(&self, aggregate_id: &str) -> Result<(), LedgerError> {
        let conn = self.store.open_conn()?;
        conn.execute(
            "DELETE FROM webhook_deliveries WHERE outbox_event_id IN (SELECT id FROM outbox_events WHERE aggregate_id = ?1)",
            params![aggregate_id],
        )
        .map_err(map_sqlite_err)?;
        conn.execute(
            "DELETE FROM outbox_events WHERE aggregate_id = ?1",
            params![aggregate_id],
        )
        .map_err(map_sqlite_err)?;
        Ok(())
    }
}

fn load_accounts(conn: &Connection) -> Result<Vec<Account>, LedgerError> {
    Ok(load_accounts_page(conn, &PageRequest::default())?.items)
}

fn load_accounts_page(conn: &Connection, page: &PageRequest) -> Result<Page<Account>, LedgerError> {
    ListQuery {
        select: "SELECT id, code, name, account_type, currency, allow_negative,
                        min_balance, max_balance, frozen, posted_balance,
                        pending_increase, pending_decrease, version, metadata_json,
                        created_at, updated_at
                 FROM accounts",
        filter: "",
        filter_arg: None,
        table: "accounts",
        id: "id",
        order: "code",
    }
    .fetch(conn, page, row_to_account, |a| a.id.clone())
}

fn load_journal_entries_with_postings(conn: &Connection) -> Result<Vec<JournalEntry>, LedgerError> {
    let mut entry_stmt = conn
        .prepare(
            "SELECT id, status, description, external_ref, reverses_entry_id,
                    settled_entry_id, fx_quote_json, metadata_json, created_at, updated_at,
                    void_reason, expires_at
             FROM journal_entries ORDER BY created_at, id",
        )
        .map_err(map_sqlite_err)?;
    let mut entries = Vec::new();
    let entry_rows = entry_stmt
        .query_map([], row_to_entry_header)
        .map_err(map_sqlite_err)?;
    for row in entry_rows {
        entries.push(row.map_err(map_sqlite_err)?);
    }
    drop(entry_stmt);

    let mut posting_stmt = conn
        .prepare(
            "SELECT id, entry_id, ordinal, account_id, direction, amount, currency, memo, created_at
             FROM postings ORDER BY entry_id, ordinal",
        )
        .map_err(map_sqlite_err)?;
    let mut postings_by_entry: BTreeMap<String, Vec<Posting>> = BTreeMap::new();
    let posting_rows = posting_stmt
        .query_map([], row_to_posting)
        .map_err(map_sqlite_err)?;
    for row in posting_rows {
        let p = row.map_err(map_sqlite_err)?;
        postings_by_entry
            .entry(p.entry_id.clone())
            .or_default()
            .push(p);
    }

    for entry in &mut entries {
        entry.postings = postings_by_entry.remove(&entry.id).unwrap_or_default();
    }
    Ok(entries)
}

fn load_audit_records(conn: &Connection) -> Result<Vec<AuditRecord>, LedgerError> {
    Ok(load_audit_records_page(conn, &PageRequest::default())?.items)
}

fn load_audit_records_page(
    conn: &Connection,
    page: &PageRequest,
) -> Result<Page<AuditRecord>, LedgerError> {
    ListQuery {
        select: "SELECT seq, timestamp, event_type, actor, entity_type, entity_id,
                        payload_json, prev_hash, entry_hash
                 FROM audit_log",
        filter: "",
        filter_arg: None,
        table: "audit_log",
        id: "seq",
        order: "seq",
    }
    .fetch(conn, page, row_to_audit_record, |r| r.seq.to_string())
}

fn load_outbox_events(conn: &Connection) -> Result<Vec<OutboxEvent>, LedgerError> {
    let mut stmt = conn
        .prepare(
            "SELECT id, event_type, aggregate_id, payload_json, created_at
             FROM outbox_events ORDER BY created_at ASC",
        )
        .map_err(map_sqlite_err)?;
    let rows = stmt
        .query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, String>(3)?,
                row.get::<_, String>(4)?,
            ))
        })
        .map_err(map_sqlite_err)?;
    let mut out = Vec::new();
    for row in rows {
        let (id, event_type, aggregate_id, payload_json, created_at) =
            row.map_err(map_sqlite_err)?;
        out.push(OutboxEvent {
            id,
            event_type,
            aggregate_id,
            payload_json,
            created_at: parse_ts(&created_at)?,
        });
    }
    Ok(out)
}

fn load_idempotency_records(conn: &Connection) -> Result<Vec<IdempotencyRecord>, LedgerError> {
    let mut stmt = conn
        .prepare(
            "SELECT scope, idempotency_key, request_hash, response_json, journal_entry_id, created_at
             FROM idempotency_keys ORDER BY created_at ASC",
        )
        .map_err(map_sqlite_err)?;
    let rows = stmt
        .query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, String>(3)?,
                row.get::<_, Option<String>>(4)?,
                row.get::<_, String>(5)?,
            ))
        })
        .map_err(map_sqlite_err)?;
    let mut out = Vec::new();
    for row in rows {
        let (scope, idempotency_key, request_hash, response_json, journal_entry_id, created_at) =
            row.map_err(map_sqlite_err)?;
        out.push(IdempotencyRecord {
            scope,
            idempotency_key,
            request_hash,
            response_json,
            journal_entry_id,
            created_at: parse_ts(&created_at)?,
        });
    }
    Ok(out)
}

fn load_deliveries(
    conn: &Connection,
    status_filter: Option<DeliveryStatus>,
) -> Result<Vec<WebhookDelivery>, LedgerError> {
    Ok(load_deliveries_page(conn, status_filter, &PageRequest::default())?.items)
}

fn load_deliveries_page(
    conn: &Connection,
    status_filter: Option<DeliveryStatus>,
    page: &PageRequest,
) -> Result<Page<WebhookDelivery>, LedgerError> {
    ListQuery {
        select: "SELECT d.id, d.outbox_event_id, d.endpoint_id, e.url, e.secret,
                        o.event_type, o.payload_json, d.status, d.attempts, d.max_attempts,
                        d.next_attempt_at, d.last_http_status, d.last_error,
                        d.locked_by, d.locked_until, d.delivered_at, d.created_at, d.updated_at
                 FROM webhook_deliveries d
                 JOIN outbox_events o ON o.id = d.outbox_event_id
                 JOIN webhook_endpoints e ON e.id = d.endpoint_id",
        filter: if status_filter.is_some() {
            "d.status = ?1"
        } else {
            ""
        },
        filter_arg: status_filter.map(DeliveryStatus::as_str),
        table: "webhook_deliveries d",
        id: "d.id",
        order: "d.created_at, d.id",
    }
    .fetch(conn, page, row_to_delivery, |d| d.id.clone())
}

fn delivery_status_in_tx(tx: &Transaction<'_>, delivery_id: &str) -> Result<String, LedgerError> {
    tx.query_row(
        "SELECT status FROM webhook_deliveries WHERE id = ?1",
        params![delivery_id],
        |r| r.get(0),
    )
    .optional()
    .map_err(map_sqlite_err)?
    .ok_or_else(|| LedgerError::DeliveryNotFound(delivery_id.to_string()))
}

fn lease_lost_error(
    tx: &Transaction<'_>,
    delivery_id: &str,
    worker_id: &str,
    attempt: u32,
) -> Result<LedgerError, LedgerError> {
    Ok(LedgerError::InvalidDeliveryState {
        delivery_id: delivery_id.to_string(),
        status: delivery_status_in_tx(tx, delivery_id)?,
        expected: format!("in_flight with attempt {attempt} leased by {worker_id}"),
    })
}

#[derive(Default)]
pub(crate) struct AccountDelta {
    pub(crate) posted_delta: i64,
    pub(crate) pending_inc_delta: i64,
    pub(crate) pending_dec_delta: i64,
}

#[derive(Serialize)]
pub(crate) struct PostEntryHashPayload<'a> {
    description: &'a str,
    external_ref: Option<&'a str>,
    postings: &'a [PostingInput],
    pending: bool,
    // Left out when unset, so that keys stored before expiry existed still match.
    #[serde(skip_serializing_if = "Option::is_none")]
    expires_at: Option<DateTime<Utc>>,
    fx_quote: Option<&'a FxQuote>,
    metadata: &'a BTreeMap<String, String>,
}

impl<'a> PostEntryHashPayload<'a> {
    pub(crate) fn from_request(req: &'a PostEntryRequest) -> Self {
        Self {
            description: &req.description,
            external_ref: req.external_ref.as_deref(),
            postings: &req.postings,
            pending: req.pending,
            expires_at: req.expires_at,
            fx_quote: req.fx_quote.as_ref(),
            metadata: &req.metadata,
        }
    }
}

pub(crate) fn apply_delta_and_check_constraints(
    acct: &mut Account,
    delta: &AccountDelta,
) -> Result<(), LedgerError> {
    let new_posted = acct
        .posted_balance
        .checked_add(delta.posted_delta)
        .ok_or(LedgerError::ArithmeticOverflow)?;
    let new_pending_inc = acct
        .pending_increase
        .checked_add(delta.pending_inc_delta)
        .ok_or(LedgerError::ArithmeticOverflow)?;
    let new_pending_dec = acct
        .pending_decrease
        .checked_add(delta.pending_dec_delta)
        .ok_or(LedgerError::ArithmeticOverflow)?;
    let new_available = new_posted
        .checked_sub(new_pending_dec)
        .ok_or(LedgerError::ArithmeticOverflow)?;

    if !acct.allow_negative && new_available < 0 {
        let current_avail = acct.available_balance()?;
        let required = current_avail
            .checked_sub(new_available)
            .ok_or(LedgerError::ArithmeticOverflow)?;
        return Err(LedgerError::InsufficientFunds {
            account_id: acct.id.clone(),
            currency: acct.currency.clone(),
            available: current_avail,
            required,
        });
    }
    if let Some(min_b) = acct.min_balance
        && new_available < min_b
    {
        return Err(LedgerError::BalanceLimitExceeded {
            account_id: acct.id.clone(),
            currency: acct.currency.clone(),
            projected: new_available,
            limit: min_b,
        });
    }
    if let Some(max_b) = acct.max_balance
        && new_posted > max_b
    {
        return Err(LedgerError::BalanceLimitExceeded {
            account_id: acct.id.clone(),
            currency: acct.currency.clone(),
            projected: new_posted,
            limit: max_b,
        });
    }

    acct.posted_balance = new_posted;
    acct.pending_increase = new_pending_inc;
    acct.pending_decrease = new_pending_dec;
    Ok(())
}

pub(crate) fn verify_expected_versions(
    accounts: &BTreeMap<String, Account>,
    expected: &BTreeMap<String, u64>,
) -> Result<(), LedgerError> {
    for (aid, &exp_ver) in expected {
        let acct = accounts
            .get(aid)
            .ok_or_else(|| LedgerError::AccountNotFound(aid.clone()))?;
        if acct.version != exp_ver {
            return Err(LedgerError::VersionConflict {
                account_id: aid.clone(),
                expected: exp_ver,
                actual: acct.version,
            });
        }
    }
    Ok(())
}

fn load_account_in_tx(tx: &Transaction<'_>, account_id: &str) -> Result<Account, LedgerError> {
    tx.query_row(
        "SELECT id, code, name, account_type, currency, allow_negative,
                min_balance, max_balance, frozen, posted_balance,
                pending_increase, pending_decrease, version, metadata_json,
                created_at, updated_at
         FROM accounts WHERE id = ?1",
        params![account_id],
        row_to_account,
    )
    .optional()
    .map_err(map_sqlite_err)?
    .ok_or_else(|| LedgerError::AccountNotFound(account_id.to_string()))
}

fn load_accounts_map_in_tx(
    tx: &Transaction<'_>,
    account_ids: &[String],
) -> Result<BTreeMap<String, Account>, LedgerError> {
    let mut map = BTreeMap::new();
    for aid in account_ids {
        let acct = load_account_in_tx(tx, aid)?;
        map.insert(aid.clone(), acct);
    }
    Ok(map)
}

fn update_account_in_tx(
    tx: &Transaction<'_>,
    acct: &mut Account,
    now_s: &str,
) -> Result<(), LedgerError> {
    let old_ver = acct.version;
    let updated = tx
        .execute(
            "UPDATE accounts
             SET posted_balance = ?1,
                 pending_increase = ?2,
                 pending_decrease = ?3,
                 version = version + 1,
                 updated_at = ?4
             WHERE id = ?5 AND version = ?6",
            params![
                acct.posted_balance,
                acct.pending_increase,
                acct.pending_decrease,
                now_s,
                acct.id,
                old_ver,
            ],
        )
        .map_err(map_sqlite_err)?;
    if updated != 1 {
        return Err(LedgerError::VersionConflict {
            account_id: acct.id.clone(),
            expected: old_ver,
            actual: old_ver + 1,
        });
    }
    acct.version = old_ver + 1;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn insert_entry_and_postings_in_tx(
    tx: &Transaction<'_>,
    status: EntryStatus,
    description: &str,
    external_ref: Option<&str>,
    reverses_entry_id: Option<&str>,
    fx_quote: Option<&FxQuote>,
    metadata: &BTreeMap<String, String>,
    postings_in: &[PostingInput],
    expires_at: Option<DateTime<Utc>>,
    now: &DateTime<Utc>,
) -> Result<JournalEntry, LedgerError> {
    let entry_id = format!("je_{}", Uuid::new_v4().simple());
    let now_s = fmt_ts(now);
    let fx_quote_json = fx_quote
        .map(serde_json::to_string)
        .transpose()
        .map_err(map_json_err)?;
    let metadata_json = serde_json::to_string(metadata).map_err(map_json_err)?;

    tx.execute(
        "INSERT INTO journal_entries (
            id, status, description, external_ref, reverses_entry_id,
            settled_entry_id, fx_quote_json, metadata_json, created_at, updated_at,
            expires_at
        ) VALUES (?1, ?2, ?3, ?4, ?5, NULL, ?6, ?7, ?8, ?8, ?9)",
        params![
            entry_id,
            status.as_str(),
            description,
            external_ref,
            reverses_entry_id,
            fx_quote_json,
            metadata_json,
            now_s,
            expires_at.as_ref().map(fmt_ts),
        ],
    )
    .map_err(map_sqlite_err)?;

    let mut postings = Vec::with_capacity(postings_in.len());
    for (idx, p) in postings_in.iter().enumerate() {
        let pid = format!("pst_{}", Uuid::new_v4().simple());
        let currency = validate_currency_code(&p.currency)?;
        let ordinal = idx as u32;
        tx.execute(
            "INSERT INTO postings (
                id, entry_id, ordinal, account_id, direction, amount, currency, memo, created_at
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![
                pid,
                entry_id,
                ordinal,
                p.account_id,
                p.direction.as_str(),
                p.amount,
                currency,
                p.memo,
                now_s,
            ],
        )
        .map_err(map_sqlite_err)?;
        postings.push(Posting {
            id: pid,
            entry_id: entry_id.clone(),
            ordinal,
            account_id: p.account_id.clone(),
            direction: p.direction,
            amount: p.amount,
            currency,
            memo: p.memo.clone(),
            created_at: *now,
        });
    }

    Ok(JournalEntry {
        id: entry_id,
        status,
        description: description.to_string(),
        external_ref: external_ref.map(str::to_string),
        reverses_entry_id: reverses_entry_id.map(str::to_string),
        settled_entry_id: None,
        void_reason: None,
        expires_at,
        fx_quote: fx_quote.cloned(),
        metadata: metadata.clone(),
        postings,
        created_at: *now,
        updated_at: *now,
    })
}

/// Voids the open `hold` and gives back everything it reserved, even on frozen accounts. The caller
/// must have read `hold` in `tx` and seen that it is pending.
fn release_hold_in_tx(
    tx: &Transaction<'_>,
    mut hold: JournalEntry,
    reason: &str,
    event_type: &str,
    actor: &str,
    now: DateTime<Utc>,
) -> Result<(JournalEntry, BTreeMap<String, u64>), LedgerError> {
    let now_s = fmt_ts(&now);
    let mut accounts: BTreeMap<String, Account> = BTreeMap::new();
    for p in &hold.postings {
        if !accounts.contains_key(&p.account_id) {
            accounts.insert(p.account_id.clone(), load_account_in_tx(tx, &p.account_id)?);
        }
        let acct = accounts
            .get_mut(&p.account_id)
            .ok_or_else(|| LedgerError::AccountNotFound(p.account_id.clone()))?;
        let nd = normal_delta(acct.account_type, p.direction, p.amount)?;
        let pending = if nd >= 0 {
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
        update_account_in_tx(tx, acct, &now_s)?;
        new_versions.insert(aid.clone(), acct.version);
    }

    tx.execute(
        "UPDATE journal_entries SET status = 'voided', void_reason = ?1, updated_at = ?2
         WHERE id = ?3 AND status = 'pending'",
        params![reason, now_s, hold.id],
    )
    .map_err(map_sqlite_err)?;
    hold.status = EntryStatus::Voided;
    hold.void_reason = Some(reason.to_string());
    hold.updated_at = now;

    append_audit_in_tx(tx, event_type, actor, "journal_entry", &hold.id, &hold)?;
    emit_outbox_in_tx(tx, event_type, &hold.id, &hold)?;
    Ok((hold, new_versions))
}

fn load_entry_in_tx(tx: &Transaction<'_>, entry_id: &str) -> Result<JournalEntry, LedgerError> {
    let mut entry = tx
        .query_row(
            "SELECT id, status, description, external_ref, reverses_entry_id,
                    settled_entry_id, fx_quote_json, metadata_json, created_at, updated_at,
                    void_reason, expires_at
             FROM journal_entries WHERE id = ?1",
            params![entry_id],
            row_to_entry_header,
        )
        .optional()
        .map_err(map_sqlite_err)?
        .ok_or_else(|| LedgerError::EntryNotFound(entry_id.to_string()))?;
    entry.postings = load_postings_in_tx(tx, entry_id)?;
    Ok(entry)
}

fn load_postings_in_tx(tx: &Transaction<'_>, entry_id: &str) -> Result<Vec<Posting>, LedgerError> {
    let mut stmt = tx
        .prepare(
            "SELECT id, entry_id, ordinal, account_id, direction, amount, currency, memo, created_at
             FROM postings WHERE entry_id = ?1 ORDER BY ordinal ASC",
        )
        .map_err(map_sqlite_err)?;
    let rows = stmt
        .query_map(params![entry_id], row_to_posting)
        .map_err(map_sqlite_err)?;
    let mut postings = Vec::new();
    for row in rows {
        postings.push(row.map_err(map_sqlite_err)?);
    }
    Ok(postings)
}

fn check_idempotency_in_tx(
    tx: &Transaction<'_>,
    scope: &str,
    key: &str,
    accepted_hashes: &[&str],
) -> Result<Option<PostEntryResult>, LedgerError> {
    let existing: Option<(String, String)> = tx
        .query_row(
            "SELECT request_hash, response_json FROM idempotency_keys
             WHERE scope = ?1 AND idempotency_key = ?2",
            params![scope, key],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()
        .map_err(map_sqlite_err)?;

    let Some((stored_hash, response_json)) = existing else {
        return Ok(None);
    };

    if !accepted_hashes.contains(&stored_hash.as_str()) {
        return Err(LedgerError::IdempotencyConflict {
            key: key.to_string(),
            scope: scope.to_string(),
        });
    }

    let mut res: PostEntryResult = serde_json::from_str(&response_json).map_err(map_json_err)?;
    res.idempotent_replay = true;
    Ok(Some(res))
}

fn save_idempotency_in_tx(
    tx: &Transaction<'_>,
    scope: &str,
    key: &str,
    req_hash: &str,
    result: &PostEntryResult,
    journal_entry_id: Option<&str>,
    now_s: &str,
) -> Result<(), LedgerError> {
    let response_json = serde_json::to_string(result).map_err(map_json_err)?;
    tx.execute(
        "INSERT INTO idempotency_keys (
            scope, idempotency_key, request_hash, response_json, journal_entry_id, created_at
        ) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        params![scope, key, req_hash, response_json, journal_entry_id, now_s],
    )
    .map_err(map_sqlite_err)?;
    Ok(())
}

fn append_audit_in_tx<T: Serialize>(
    tx: &Transaction<'_>,
    event_type: &str,
    actor: &str,
    entity_type: &str,
    entity_id: &str,
    payload: &T,
) -> Result<AuditRecord, LedgerError> {
    let last: Option<(i64, String)> = tx
        .query_row(
            "SELECT seq, entry_hash FROM audit_log ORDER BY seq DESC LIMIT 1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()
        .map_err(map_sqlite_err)?;

    let (seq, prev_hash) = match last {
        Some((s, h)) => (s + 1, h),
        None => (1, GENESIS_HASH.to_string()),
    };

    let timestamp = fmt_ts(&Utc::now());
    let payload_json = serde_json::to_string(payload).map_err(map_json_err)?;
    let entry_hash = compute_audit_hash(
        seq,
        &prev_hash,
        &timestamp,
        event_type,
        actor,
        entity_type,
        entity_id,
        &payload_json,
    );

    tx.execute(
        "INSERT INTO audit_log (
            seq, timestamp, event_type, actor, entity_type, entity_id,
            payload_json, prev_hash, entry_hash
        ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
        params![
            seq,
            timestamp,
            event_type,
            actor,
            entity_type,
            entity_id,
            payload_json,
            prev_hash,
            entry_hash,
        ],
    )
    .map_err(map_sqlite_err)?;

    Ok(AuditRecord {
        seq,
        timestamp,
        event_type: event_type.to_string(),
        actor: actor.to_string(),
        entity_type: entity_type.to_string(),
        entity_id: entity_id.to_string(),
        payload_json,
        prev_hash,
        entry_hash,
    })
}

fn emit_outbox_in_tx<T: Serialize>(
    tx: &Transaction<'_>,
    event_type: &str,
    aggregate_id: &str,
    payload: &T,
) -> Result<String, LedgerError> {
    let event_id = format!("evt_{}", Uuid::new_v4().simple());
    let now_s = fmt_ts(&Utc::now());
    let payload_json = serde_json::to_string(payload).map_err(map_json_err)?;

    tx.execute(
        "INSERT INTO outbox_events (id, event_type, aggregate_id, payload_json, created_at)
         VALUES (?1, ?2, ?3, ?4, ?5)",
        params![event_id, event_type, aggregate_id, payload_json, now_s],
    )
    .map_err(map_sqlite_err)?;

    let mut stmt = tx
        .prepare("SELECT id, event_types_json, active FROM webhook_endpoints WHERE active = 1")
        .map_err(map_sqlite_err)?;
    let rows = stmt
        .query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, i32>(2)?,
            ))
        })
        .map_err(map_sqlite_err)?;

    let mut endpoint_ids = Vec::new();
    for row in rows {
        let (ep_id, event_types_json, active) = row.map_err(map_sqlite_err)?;
        let event_types: Vec<String> =
            serde_json::from_str(&event_types_json).map_err(map_json_err)?;
        if active != 0
            && (event_types.is_empty() || event_types.iter().any(|t| t == "*" || t == event_type))
        {
            endpoint_ids.push(ep_id);
        }
    }
    drop(stmt);

    for ep_id in endpoint_ids {
        let delivery_id = format!("dlv_{}", Uuid::new_v4().simple());
        tx.execute(
            "INSERT INTO webhook_deliveries (
                id, outbox_event_id, endpoint_id, status, attempts, max_attempts,
                next_attempt_at, created_at, updated_at
            ) VALUES (?1, ?2, ?3, 'pending', 0, ?5, ?4, ?4, ?4)",
            params![delivery_id, event_id, ep_id, now_s, DELIVERY_MAX_ATTEMPTS],
        )
        .map_err(map_sqlite_err)?;
    }

    Ok(event_id)
}

fn row_to_currency(row: &Row<'_>) -> rusqlite::Result<Currency> {
    let created_s: String = row.get(3)?;
    Ok(Currency {
        code: row.get(0)?,
        exponent: row.get(1)?,
        name: row.get(2)?,
        created_at: parse_ts(&created_s).map_err(to_from_sql_err)?,
    })
}

fn row_to_audit_record(row: &Row<'_>) -> rusqlite::Result<AuditRecord> {
    Ok(AuditRecord {
        seq: row.get(0)?,
        timestamp: row.get(1)?,
        event_type: row.get(2)?,
        actor: row.get(3)?,
        entity_type: row.get(4)?,
        entity_id: row.get(5)?,
        payload_json: row.get(6)?,
        prev_hash: row.get(7)?,
        entry_hash: row.get(8)?,
    })
}

fn row_to_webhook(row: &Row<'_>) -> rusqlite::Result<WebhookEndpoint> {
    let event_types_json: String = row.get(3)?;
    let created_s: String = row.get(5)?;
    Ok(WebhookEndpoint {
        id: row.get(0)?,
        url: row.get(1)?,
        secret: row.get(2)?,
        event_types: serde_json::from_str(&event_types_json).map_err(to_from_sql_err)?,
        active: row.get::<_, i32>(4)? != 0,
        created_at: parse_ts(&created_s).map_err(to_from_sql_err)?,
    })
}

fn row_to_account(row: &Row<'_>) -> rusqlite::Result<Account> {
    let account_type_s: String = row.get(3)?;
    let metadata_json: String = row.get(13)?;
    let created_s: String = row.get(14)?;
    let updated_s: String = row.get(15)?;
    let account_type = AccountType::parse(&account_type_s).map_err(to_from_sql_err)?;
    let metadata: BTreeMap<String, String> =
        serde_json::from_str(&metadata_json).map_err(to_from_sql_err)?;
    let created_at = parse_ts(&created_s).map_err(to_from_sql_err)?;
    let updated_at = parse_ts(&updated_s).map_err(to_from_sql_err)?;
    Ok(Account {
        id: row.get(0)?,
        code: row.get(1)?,
        name: row.get(2)?,
        account_type,
        currency: row.get(4)?,
        allow_negative: row.get::<_, i32>(5)? != 0,
        min_balance: row.get(6)?,
        max_balance: row.get(7)?,
        frozen: row.get::<_, i32>(8)? != 0,
        posted_balance: row.get(9)?,
        pending_increase: row.get(10)?,
        pending_decrease: row.get(11)?,
        version: row.get(12)?,
        metadata,
        created_at,
        updated_at,
    })
}

fn row_to_entry_header(row: &Row<'_>) -> rusqlite::Result<JournalEntry> {
    let status_s: String = row.get(1)?;
    let fx_quote_json: Option<String> = row.get(6)?;
    let metadata_json: String = row.get(7)?;
    let created_s: String = row.get(8)?;
    let updated_s: String = row.get(9)?;
    let expires_s: Option<String> = row.get(11)?;
    let status = EntryStatus::parse(&status_s).map_err(to_from_sql_err)?;
    let fx_quote: Option<FxQuote> = fx_quote_json
        .as_deref()
        .map(serde_json::from_str)
        .transpose()
        .map_err(to_from_sql_err)?;
    let metadata: BTreeMap<String, String> =
        serde_json::from_str(&metadata_json).map_err(to_from_sql_err)?;
    Ok(JournalEntry {
        id: row.get(0)?,
        status,
        description: row.get(2)?,
        external_ref: row.get(3)?,
        reverses_entry_id: row.get(4)?,
        settled_entry_id: row.get(5)?,
        void_reason: row.get(10)?,
        expires_at: expires_s
            .as_deref()
            .map(parse_ts)
            .transpose()
            .map_err(to_from_sql_err)?,
        fx_quote,
        metadata,
        postings: Vec::new(),
        created_at: parse_ts(&created_s).map_err(to_from_sql_err)?,
        updated_at: parse_ts(&updated_s).map_err(to_from_sql_err)?,
    })
}

fn row_to_posting(row: &Row<'_>) -> rusqlite::Result<Posting> {
    let dir_s: String = row.get(4)?;
    let created_s: String = row.get(8)?;
    Ok(Posting {
        id: row.get(0)?,
        entry_id: row.get(1)?,
        ordinal: row.get(2)?,
        account_id: row.get(3)?,
        direction: Direction::parse(&dir_s).map_err(to_from_sql_err)?,
        amount: row.get(5)?,
        currency: row.get(6)?,
        memo: row.get(7)?,
        created_at: parse_ts(&created_s).map_err(to_from_sql_err)?,
    })
}

fn row_to_account_posting(row: &Row<'_>) -> rusqlite::Result<AccountPosting> {
    let status_s: String = row.get(9)?;
    Ok(AccountPosting {
        posting: row_to_posting(row)?,
        entry_status: EntryStatus::parse(&status_s).map_err(to_from_sql_err)?,
    })
}

fn row_to_delivery(row: &Row<'_>) -> rusqlite::Result<WebhookDelivery> {
    let status_s: String = row.get(7)?;
    let next_attempt_s: String = row.get(10)?;
    let locked_until_s: Option<String> = row.get(14)?;
    let delivered_s: Option<String> = row.get(15)?;
    let created_s: String = row.get(16)?;
    let updated_s: String = row.get(17)?;
    Ok(WebhookDelivery {
        id: row.get(0)?,
        outbox_event_id: row.get(1)?,
        endpoint_id: row.get(2)?,
        endpoint_url: row.get(3)?,
        endpoint_secret: row.get(4)?,
        event_type: row.get(5)?,
        payload_json: row.get(6)?,
        status: DeliveryStatus::parse(&status_s).map_err(to_from_sql_err)?,
        attempts: row.get(8)?,
        max_attempts: row.get(9)?,
        next_attempt_at: parse_ts(&next_attempt_s).map_err(to_from_sql_err)?,
        last_http_status: row.get::<_, Option<i32>>(11)?.map(|v| v as u16),
        last_error: row.get(12)?,
        locked_by: row.get(13)?,
        locked_until: locked_until_s
            .as_deref()
            .map(parse_ts)
            .transpose()
            .map_err(to_from_sql_err)?,
        delivered_at: delivered_s
            .as_deref()
            .map(parse_ts)
            .transpose()
            .map_err(to_from_sql_err)?,
        created_at: parse_ts(&created_s).map_err(to_from_sql_err)?,
        updated_at: parse_ts(&updated_s).map_err(to_from_sql_err)?,
    })
}

pub(crate) fn fmt_ts(ts: &DateTime<Utc>) -> String {
    ts.to_rfc3339_opts(SecondsFormat::Nanos, true)
}

pub(crate) fn parse_ts(s: &str) -> Result<DateTime<Utc>, LedgerError> {
    DateTime::parse_from_rfc3339(s)
        .map(|dt| dt.with_timezone(&Utc))
        .map_err(|e| LedgerError::Storage(format!("invalid timestamp '{s}': {e}")))
}

fn is_busy_error(err: &rusqlite::Error) -> bool {
    matches!(
        err,
        rusqlite::Error::SqliteFailure(inner, _)
            if matches!(inner.code, ErrorCode::DatabaseBusy | ErrorCode::DatabaseLocked)
    )
}

pub(crate) fn map_sqlite_err(err: rusqlite::Error) -> LedgerError {
    if is_busy_error(&err) {
        return LedgerError::SerializationFailure(err.to_string());
    }
    LedgerError::Storage(err.to_string())
}

pub(crate) fn map_json_err(err: serde_json::Error) -> LedgerError {
    LedgerError::Storage(format!("json error: {err}"))
}

fn to_from_sql_err<E: std::fmt::Display>(err: E) -> rusqlite::Error {
    rusqlite::Error::FromSqlConversionFailure(
        0,
        rusqlite::types::Type::Text,
        Box::new(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            err.to_string(),
        )),
    )
}

fn backoff_sleep(attempt: u32) {
    let ms = (2_u64.saturating_pow(attempt.min(6))).min(50);
    thread::sleep(Duration::from_millis(ms));
}
