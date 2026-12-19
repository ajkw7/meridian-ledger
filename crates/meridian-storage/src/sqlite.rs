use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use chrono::{DateTime, SecondsFormat, Utc};
use meridian_core::{
    Account, AccountType, AuditRecord, CaptureHoldRequest, CreateAccountRequest,
    CreateCurrencyRequest, Currency, DeliveryStatus, Direction, EntryStatus, FaultInjector,
    FaultPoint, FxQuote, GENESIS_HASH, IdempotencyRecord, JournalEntry, LedgerError, OutboxEvent,
    PostEntryRequest, PostEntryResult, Posting, PostingInput, RegisterWebhookRequest,
    ReverseEntryRequest, VoidHoldRequest, WebhookDelivery, WebhookEndpoint, canonical_request_hash,
    compute_audit_hash, normal_delta, validate_currency_code, validate_postings_balanced,
};
use rusqlite::{Connection, ErrorCode, OptionalExtension, Row, Transaction, TransactionBehavior, params};
use serde::Serialize;
use uuid::Uuid;

use crate::schema::{SCHEMA_SQL, TRIGGERS_SQL};

#[derive(Clone)]
pub struct SqliteLedgerStore {
    db_path: PathBuf,
    fault_injector: Option<Arc<FaultInjector>>,
    max_busy_retries: u32,
}

impl SqliteLedgerStore {
    pub fn open(path: impl AsRef<Path>) -> Result<Self, LedgerError> {
        let db_path = path.as_ref().to_path_buf();
        let store = Self {
            db_path,
            fault_injector: None,
            max_busy_retries: 12,
        };
        let conn = store.open_conn()?;
        conn.execute_batch(SCHEMA_SQL).map_err(map_sqlite_err)?;
        conn.execute_batch(TRIGGERS_SQL).map_err(map_sqlite_err)?;
        Ok(store)
    }

    pub fn with_fault_injector(mut self, injector: Arc<FaultInjector>) -> Self {
        self.fault_injector = Some(injector);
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
        conn.busy_timeout(Duration::from_millis(5000))
            .map_err(map_sqlite_err)?;
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = FULL;
             PRAGMA foreign_keys = ON;",
        )
        .map_err(map_sqlite_err)?;
        Ok(conn)
    }

    fn should_inject(&self, point: FaultPoint) -> bool {
        self.fault_injector
            .as_ref()
            .is_some_and(|inj| inj.should_trigger(point))
    }

    fn with_serializable_tx<T, F>(&self, allow_fault_injection: bool, mut op: F) -> Result<T, LedgerError>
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
            append_audit_in_tx(tx, "currency.created", "system", "currency", &code, &currency)?;
            Ok((currency, true))
        })
    }

    pub fn list_currencies(&self) -> Result<Vec<Currency>, LedgerError> {
        let conn = self.open_conn()?;
        let mut stmt = conn
            .prepare("SELECT code, exponent, name, created_at FROM currencies ORDER BY code")
            .map_err(map_sqlite_err)?;
        let rows = stmt
            .query_map([], |row| {
                let code: String = row.get(0)?;
                let exponent: u8 = row.get(1)?;
                let name: String = row.get(2)?;
                let created_at: String = row.get(3)?;
                Ok((code, exponent, name, created_at))
            })
            .map_err(map_sqlite_err)?;

        let mut out = Vec::new();
        for row in rows {
            let (code, exponent, name, created_at) = row.map_err(map_sqlite_err)?;
            out.push(Currency {
                code,
                exponent,
                name,
                created_at: parse_ts(&created_at)?,
            });
        }
        Ok(out)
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
        let conn = self.open_conn()?;
        let mut stmt = conn
            .prepare(
                "SELECT id, code, name, account_type, currency, allow_negative,
                        min_balance, max_balance, frozen, posted_balance,
                        pending_increase, pending_decrease, version, metadata_json,
                        created_at, updated_at
                 FROM accounts ORDER BY code",
            )
            .map_err(map_sqlite_err)?;
        let rows = stmt.query_map([], row_to_account).map_err(map_sqlite_err)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row.map_err(map_sqlite_err)?);
        }
        Ok(out)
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

        let req_hash = canonical_request_hash(&PostEntryHashPayload::from_request(req))?;
        let scope = "post_entry";

        self.with_serializable_tx(true, |tx| {
            if let Some(replayed) = check_idempotency_in_tx(tx, scope, key, &req_hash)? {
                return Ok((replayed, false));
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
            let now = Utc::now();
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
                &now,
            )?;

            let event_type = if req.pending {
                "hold.created"
            } else {
                "entry.posted"
            };
            append_audit_in_tx(tx, event_type, &req.actor, "journal_entry", &entry.id, &entry)?;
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
        let req_hash = canonical_request_hash(req)?;
        let scope = "reverse_entry";

        self.with_serializable_tx(true, |tx| {
            if let Some(replayed) = check_idempotency_in_tx(tx, scope, key, &req_hash)? {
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

            let now = Utc::now();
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
                &now,
            )?;

            append_audit_in_tx(tx, "entry.reversed", &req.actor, "journal_entry", &entry.id, &entry)?;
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
        let req_hash = canonical_request_hash(req)?;
        let scope = "capture_hold";

        self.with_serializable_tx(true, |tx| {
            if let Some(replayed) = check_idempotency_in_tx(tx, scope, key, &req_hash)? {
                return Ok((replayed, false));
            }

            let hold = load_entry_in_tx(tx, &req.hold_entry_id)?;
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

            let now = Utc::now();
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
        let req_hash = canonical_request_hash(req)?;
        let scope = "void_hold";

        self.with_serializable_tx(true, |tx| {
            if let Some(replayed) = check_idempotency_in_tx(tx, scope, key, &req_hash)? {
                return Ok((replayed, false));
            }

            let mut hold = load_entry_in_tx(tx, &req.hold_entry_id)?;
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

            let mut accounts = load_accounts_map_in_tx(tx, &account_ids)?;
            verify_expected_versions(&accounts, &req.expected_versions)?;

            let mut deltas: BTreeMap<String, AccountDelta> = BTreeMap::new();
            for p in &hold.postings {
                let acct = accounts
                    .get(&p.account_id)
                    .ok_or_else(|| LedgerError::AccountNotFound(p.account_id.clone()))?;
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

            let now = Utc::now();
            let now_s = fmt_ts(&now);
            let mut new_versions = BTreeMap::new();
            for (aid, delta) in &deltas {
                let acct = accounts
                    .get_mut(aid)
                    .ok_or_else(|| LedgerError::AccountNotFound(aid.clone()))?;
                acct.pending_increase = acct
                    .pending_increase
                    .checked_add(delta.pending_inc_delta)
                    .ok_or(LedgerError::ArithmeticOverflow)?;
                acct.pending_decrease = acct
                    .pending_decrease
                    .checked_add(delta.pending_dec_delta)
                    .ok_or(LedgerError::ArithmeticOverflow)?;
                acct.updated_at = now;
                update_account_in_tx(tx, acct, &now_s)?;
                new_versions.insert(aid.clone(), acct.version);
            }

            tx.execute(
                "UPDATE journal_entries SET status = 'voided', updated_at = ?1
                 WHERE id = ?2 AND status = 'pending'",
                params![now_s, hold.id],
            )
            .map_err(map_sqlite_err)?;
            hold.status = EntryStatus::Voided;
            hold.updated_at = now;

            append_audit_in_tx(tx, "hold.voided", &req.actor, "journal_entry", &hold.id, &hold)?;
            emit_outbox_in_tx(tx, "hold.voided", &hold.id, &hold)?;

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
                &now_s,
            )?;
            Ok((result, true))
        })
    }

    pub fn get_entry(&self, entry_id: &str) -> Result<JournalEntry, LedgerError> {
        let conn = self.open_conn()?;
        let tx = conn
            .unchecked_transaction()
            .map_err(map_sqlite_err)?;
        load_entry_in_tx(&tx, entry_id)
    }

    pub fn list_postings_for_account(&self, account_id: &str) -> Result<Vec<Posting>, LedgerError> {
        let conn = self.open_conn()?;
        let mut stmt = conn
            .prepare(
                "SELECT id, entry_id, ordinal, account_id, direction, amount, currency, memo, created_at
                 FROM postings WHERE account_id = ?1 ORDER BY created_at, ordinal",
            )
            .map_err(map_sqlite_err)?;
        let rows = stmt
            .query_map(params![account_id], row_to_posting)
            .map_err(map_sqlite_err)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row.map_err(map_sqlite_err)?);
        }
        Ok(out)
    }

    pub fn all_journal_entries_with_postings(&self) -> Result<Vec<JournalEntry>, LedgerError> {
        let conn = self.open_conn()?;
        let mut entry_stmt = conn
            .prepare(
                "SELECT id, status, description, external_ref, reverses_entry_id,
                        settled_entry_id, fx_quote_json, metadata_json, created_at, updated_at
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

    pub fn list_audit_records(&self) -> Result<Vec<AuditRecord>, LedgerError> {
        let conn = self.open_conn()?;
        let mut stmt = conn
            .prepare(
                "SELECT seq, timestamp, event_type, actor, entity_type, entity_id,
                        payload_json, prev_hash, entry_hash
                 FROM audit_log ORDER BY seq ASC",
            )
            .map_err(map_sqlite_err)?;
        let rows = stmt
            .query_map([], |row| {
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
            })
            .map_err(map_sqlite_err)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row.map_err(map_sqlite_err)?);
        }
        Ok(out)
    }

    pub fn list_outbox_events(&self) -> Result<Vec<OutboxEvent>, LedgerError> {
        let conn = self.open_conn()?;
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

    pub fn list_idempotency_records(&self) -> Result<Vec<IdempotencyRecord>, LedgerError> {
        let conn = self.open_conn()?;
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
        let conn = self.open_conn()?;
        let mut stmt = conn
            .prepare(
                "SELECT id, url, secret, event_types_json, active, created_at
                 FROM webhook_endpoints ORDER BY created_at ASC",
            )
            .map_err(map_sqlite_err)?;
        let rows = stmt
            .query_map([], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, String>(3)?,
                    row.get::<_, i32>(4)?,
                    row.get::<_, String>(5)?,
                ))
            })
            .map_err(map_sqlite_err)?;
        let mut out = Vec::new();
        for row in rows {
            let (id, url, secret, event_types_json, active, created_at) =
                row.map_err(map_sqlite_err)?;
            let event_types: Vec<String> =
                serde_json::from_str(&event_types_json).map_err(map_json_err)?;
            out.push(WebhookEndpoint {
                id,
                url,
                secret,
                event_types,
                active: active != 0,
                created_at: parse_ts(&created_at)?,
            });
        }
        Ok(out)
    }

    pub fn lease_due_deliveries(
        &self,
        worker_id: &str,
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
                .query_map(params![now_s, limit as i64], row_to_delivery)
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

    pub fn mark_delivery_succeeded(
        &self,
        delivery_id: &str,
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
                     WHERE id = ?3",
                    params![i32::from(http_status), now_s, delivery_id],
                )
                .map_err(map_sqlite_err)?;
            if updated == 0 {
                return Err(LedgerError::DeliveryNotFound(delivery_id.to_string()));
            }
            Ok(((), true))
        })
    }

    pub fn mark_delivery_failed(
        &self,
        delivery_id: &str,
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
                     WHERE id = ?6",
                    params![
                        status,
                        http_status.map(i32::from),
                        error_msg,
                        fmt_ts(&next_attempt_at),
                        now_s,
                        delivery_id
                    ],
                )
                .map_err(map_sqlite_err)?;
            if updated == 0 {
                return Err(LedgerError::DeliveryNotFound(delivery_id.to_string()));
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
                         next_attempt_at = ?1,
                         locked_by = NULL,
                         locked_until = NULL,
                         last_error = NULL,
                         updated_at = ?1
                     WHERE id = ?2",
                    params![now_s, delivery_id],
                )
                .map_err(map_sqlite_err)?;
            if updated == 0 {
                return Err(LedgerError::DeliveryNotFound(delivery_id.to_string()));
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
        let conn = self.open_conn()?;
        let base_sql = "SELECT d.id, d.outbox_event_id, d.endpoint_id, e.url, e.secret,
                               o.event_type, o.payload_json, d.status, d.attempts, d.max_attempts,
                               d.next_attempt_at, d.last_http_status, d.last_error,
                               d.locked_by, d.locked_until, d.delivered_at, d.created_at, d.updated_at
                        FROM webhook_deliveries d
                        JOIN outbox_events o ON o.id = d.outbox_event_id
                        JOIN webhook_endpoints e ON e.id = d.endpoint_id";
        let mut out = Vec::new();
        if let Some(status) = status_filter {
            let sql = format!("{base_sql} WHERE d.status = ?1 ORDER BY d.created_at ASC");
            let mut stmt = conn.prepare(&sql).map_err(map_sqlite_err)?;
            let rows = stmt
                .query_map(params![status.as_str()], row_to_delivery)
                .map_err(map_sqlite_err)?;
            for row in rows {
                out.push(row.map_err(map_sqlite_err)?);
            }
        } else {
            let sql = format!("{base_sql} ORDER BY d.created_at ASC");
            let mut stmt = conn.prepare(&sql).map_err(map_sqlite_err)?;
            let rows = stmt
                .query_map([], row_to_delivery)
                .map_err(map_sqlite_err)?;
            for row in rows {
                out.push(row.map_err(map_sqlite_err)?);
            }
        }
        Ok(out)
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

#[derive(Default)]
struct AccountDelta {
    posted_delta: i64,
    pending_inc_delta: i64,
    pending_dec_delta: i64,
}

#[derive(Serialize)]
struct PostEntryHashPayload<'a> {
    description: &'a str,
    external_ref: Option<&'a str>,
    postings: &'a [PostingInput],
    pending: bool,
    fx_quote: Option<&'a FxQuote>,
    metadata: &'a BTreeMap<String, String>,
}

impl<'a> PostEntryHashPayload<'a> {
    fn from_request(req: &'a PostEntryRequest) -> Self {
        Self {
            description: &req.description,
            external_ref: req.external_ref.as_deref(),
            postings: &req.postings,
            pending: req.pending,
            fx_quote: req.fx_quote.as_ref(),
            metadata: &req.metadata,
        }
    }
}

fn apply_delta_and_check_constraints(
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

fn verify_expected_versions(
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
    now: &DateTime<Utc>,
) -> Result<JournalEntry, LedgerError> {
    let entry_id = format!("je_{}", Uuid::new_v4().simple());
    let now_s = fmt_ts(now);
    let fx_quote_json = fx_quote.map(serde_json::to_string).transpose().map_err(map_json_err)?;
    let metadata_json = serde_json::to_string(metadata).map_err(map_json_err)?;

    tx.execute(
        "INSERT INTO journal_entries (
            id, status, description, external_ref, reverses_entry_id,
            settled_entry_id, fx_quote_json, metadata_json, created_at, updated_at
        ) VALUES (?1, ?2, ?3, ?4, ?5, NULL, ?6, ?7, ?8, ?8)",
        params![
            entry_id,
            status.as_str(),
            description,
            external_ref,
            reverses_entry_id,
            fx_quote_json,
            metadata_json,
            now_s,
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
        fx_quote: fx_quote.cloned(),
        metadata: metadata.clone(),
        postings,
        created_at: *now,
        updated_at: *now,
    })
}

fn load_entry_in_tx(tx: &Transaction<'_>, entry_id: &str) -> Result<JournalEntry, LedgerError> {
    let mut entry = tx
        .query_row(
            "SELECT id, status, description, external_ref, reverses_entry_id,
                    settled_entry_id, fx_quote_json, metadata_json, created_at, updated_at
             FROM journal_entries WHERE id = ?1",
            params![entry_id],
            row_to_entry_header,
        )
        .optional()
        .map_err(map_sqlite_err)?
        .ok_or_else(|| LedgerError::EntryNotFound(entry_id.to_string()))?;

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
    entry.postings = postings;
    Ok(entry)
}

fn check_idempotency_in_tx(
    tx: &Transaction<'_>,
    scope: &str,
    key: &str,
    req_hash: &str,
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

    if stored_hash != req_hash {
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
            && (event_types.is_empty()
                || event_types.iter().any(|t| t == "*" || t == event_type))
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
            ) VALUES (?1, ?2, ?3, 'pending', 0, 5, ?4, ?4, ?4)",
            params![delivery_id, event_id, ep_id, now_s],
        )
        .map_err(map_sqlite_err)?;
    }

    Ok(event_id)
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

fn fmt_ts(ts: &DateTime<Utc>) -> String {
    ts.to_rfc3339_opts(SecondsFormat::Nanos, true)
}

fn parse_ts(s: &str) -> Result<DateTime<Utc>, LedgerError> {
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

fn map_sqlite_err(err: rusqlite::Error) -> LedgerError {
    if is_busy_error(&err) {
        return LedgerError::SerializationFailure(err.to_string());
    }
    LedgerError::Storage(err.to_string())
}

fn map_json_err(err: serde_json::Error) -> LedgerError {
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
