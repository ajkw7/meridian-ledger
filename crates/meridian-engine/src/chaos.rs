use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use chrono::Utc;
use meridian_core::{
    AccountType, CaptureHoldRequest, CreateAccountRequest, CreateCurrencyRequest, Direction,
    FaultInjector, FaultPoint, FxQuote, LedgerError, PostEntryRequest, PostingInput,
    ReconciliationReport, RegisterWebhookRequest, ReverseEntryRequest, VoidHoldRequest,
    verify_webhook_signature,
};
use meridian_storage::SqliteLedgerStore;
use serde::{Deserialize, Serialize};

use crate::reconciler::Reconciler;
use crate::webhook::{BoxFuture, WebhookDispatcher, WebhookTransport};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChaosConfig {
    pub seed: u64,
    pub workers: usize,
    pub operations: usize,
    pub fault_rate: f64,
    pub webhook_failure_rate: f64,
}

impl Default for ChaosConfig {
    fn default() -> Self {
        Self {
            seed: 42,
            workers: 8,
            operations: 300,
            fault_rate: 0.15,
            webhook_failure_rate: 0.25,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChaosReport {
    pub seed: u64,
    pub attempted_ops: usize,
    pub committed_ops: usize,
    pub idempotent_replays: usize,
    pub idempotency_conflicts: usize,
    pub occ_conflicts: usize,
    pub insufficient_funds: usize,
    pub fault_aborts_before_commit: u64,
    pub fault_after_commit_recovered: u64,
    pub sql_busy_faults: u64,
    pub webhook_delivered: usize,
    pub webhook_dead_lettered: usize,
    pub webhook_signatures_verified: usize,
    pub webhook_signature_failures: usize,
    pub reconciliation: ReconciliationReport,
}

struct ChaosRng(u64);

impl ChaosRng {
    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e3779b97f4a7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58476d1ce4e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d049bb133111eb);
        z ^ (z >> 31)
    }

    fn gen_range(&mut self, upper: usize) -> usize {
        if upper == 0 {
            return 0;
        }
        (self.next_u64() as usize) % upper
    }
}

struct VerifyingMockTransport {
    secret: String,
    verified: AtomicU64,
    failed_sig: AtomicU64,
}

impl WebhookTransport for VerifyingMockTransport {
    fn send<'a>(
        &'a self,
        _url: &'a str,
        headers: Vec<(String, String)>,
        body: Vec<u8>,
    ) -> BoxFuture<'a, Result<u16, String>> {
        Box::pin(async move {
            let sig = headers
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case("X-Meridian-Signature"))
                .map(|(_, v)| v.as_str())
                .unwrap_or("");
            if verify_webhook_signature(&self.secret, sig, &body, Utc::now().timestamp(), 300) {
                self.verified.fetch_add(1, Ordering::Relaxed);
                Ok(200)
            } else {
                self.failed_sig.fetch_add(1, Ordering::Relaxed);
                Ok(401)
            }
        })
    }
}

pub async fn run_chaos_campaign(
    store: Arc<SqliteLedgerStore>,
    config: ChaosConfig,
) -> Result<ChaosReport, LedgerError> {
    let injector = store
        .fault_injector()
        .unwrap_or_else(|| Arc::new(FaultInjector::new_seeded(config.seed)));
    let store = Arc::new((*store).clone().with_fault_injector(injector.clone()));

    let currencies = [("USD", 2), ("EUR", 2), ("GBP", 2), ("JPY", 0)];
    for (code, exp) in currencies {
        store.create_currency(&CreateCurrencyRequest {
            code: code.to_string(),
            exponent: exp,
            name: format!("{code} Currency"),
        })?;
    }

    let webhook_secret = "chaos_webhook_secret_key".to_string();
    store.register_webhook(&RegisterWebhookRequest {
        url: "http://mock.local/meridian-chaos".to_string(),
        secret: webhook_secret.clone(),
        event_types: vec!["*".to_string()],
    })?;

    let mut capital_accounts: BTreeMap<String, String> = BTreeMap::new();
    let mut fx_accounts: BTreeMap<String, String> = BTreeMap::new();
    let mut user_accounts_by_curr: BTreeMap<String, Vec<String>> = BTreeMap::new();

    for (code, _) in currencies {
        let cap = store.create_account(&CreateAccountRequest {
            code: format!("CAP-{code}"),
            name: format!("Capital {code}"),
            account_type: AccountType::Equity,
            currency: code.to_string(),
            allow_negative: true,
            min_balance: None,
            max_balance: None,
            metadata: BTreeMap::new(),
        })?;
        capital_accounts.insert(code.to_string(), cap.id);

        let fx = store.create_account(&CreateAccountRequest {
            code: format!("FX-CLEAR-{code}"),
            name: format!("FX Clearing {code}"),
            account_type: AccountType::Asset,
            currency: code.to_string(),
            allow_negative: true,
            min_balance: None,
            max_balance: None,
            metadata: BTreeMap::new(),
        })?;
        fx_accounts.insert(code.to_string(), fx.id);
    }

    // Create 10 customer/merchant accounts across all 4 currencies and fund them.
    let account_specs = [
        ("USD", "CUST-USD-1"),
        ("USD", "CUST-USD-2"),
        ("USD", "CUST-USD-3"),
        ("EUR", "CUST-EUR-1"),
        ("EUR", "CUST-EUR-2"),
        ("EUR", "CUST-EUR-3"),
        ("GBP", "CUST-GBP-1"),
        ("GBP", "CUST-GBP-2"),
        ("JPY", "CUST-JPY-1"),
        ("JPY", "CUST-JPY-2"),
    ];

    for (curr, acct_code) in account_specs {
        let acct = store.create_account(&CreateAccountRequest {
            code: acct_code.to_string(),
            name: acct_code.to_string(),
            account_type: AccountType::Asset,
            currency: curr.to_string(),
            allow_negative: false,
            min_balance: None,
            max_balance: None,
            metadata: BTreeMap::new(),
        })?;
        let cap_id = capital_accounts
            .get(curr)
            .ok_or_else(|| LedgerError::CurrencyNotFound(curr.to_string()))?;
        store.post_entry(&PostEntryRequest {
            idempotency_key: format!("seed-{acct_code}"),
            description: format!("Initial capital funding for {acct_code}"),
            external_ref: Some(format!("EXT-SEED-{acct_code}")),
            postings: vec![
                PostingInput {
                    account_id: acct.id.clone(),
                    direction: Direction::Debit,
                    amount: 500_000,
                    currency: curr.to_string(),
                    memo: Some("initial funding".to_string()),
                },
                PostingInput {
                    account_id: cap_id.clone(),
                    direction: Direction::Credit,
                    amount: 500_000,
                    currency: curr.to_string(),
                    memo: Some("initial equity".to_string()),
                },
            ],
            pending: false,
            expires_at: None,
            expected_versions: BTreeMap::new(),
            fx_quote: None,
            metadata: BTreeMap::new(),
            actor: "chaos-seed".to_string(),
        })?;
        user_accounts_by_curr
            .entry(curr.to_string())
            .or_default()
            .push(acct.id);
    }

    // Activate fault injection for the chaos workload.
    let rate = config.fault_rate.clamp(0.0, 0.8);
    injector.inject_with_probability(FaultPoint::BeforeCommit, rate * 0.45);
    injector.inject_with_probability(FaultPoint::AfterCommitBeforeResponse, rate * 0.35);
    injector.inject_with_probability(FaultPoint::SqlBusyContention, rate * 0.25);
    injector.inject_with_probability(
        FaultPoint::WebhookTransportFailure,
        config.webhook_failure_rate.clamp(0.0, 0.9),
    );
    injector.inject_with_probability(
        FaultPoint::WebhookCrashMidFlight,
        (config.webhook_failure_rate * 0.2).clamp(0.0, 0.3),
    );

    let shared_posted: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let shared_holds: Arc<Mutex<Vec<(String, i64)>>> = Arc::new(Mutex::new(Vec::new()));
    let shared_prev_req: Arc<Mutex<Option<PostEntryRequest>>> = Arc::new(Mutex::new(None));

    let attempted_ops = Arc::new(AtomicU64::new(0));
    let committed_ops = Arc::new(AtomicU64::new(0));
    let idempotent_replays = Arc::new(AtomicU64::new(0));
    let idempotency_conflicts = Arc::new(AtomicU64::new(0));
    let occ_conflicts = Arc::new(AtomicU64::new(0));
    let insufficient_funds = Arc::new(AtomicU64::new(0));
    let after_commit_recovered = Arc::new(AtomicU64::new(0));

    let workers = config.workers.max(1);
    let ops_per_worker = config.operations.div_ceil(workers);
    let mut handles = Vec::with_capacity(workers);

    for w in 0..workers {
        let store = store.clone();
        let user_accounts_by_curr = user_accounts_by_curr.clone();
        let fx_accounts = fx_accounts.clone();
        let shared_posted = shared_posted.clone();
        let shared_holds = shared_holds.clone();
        let shared_prev_req = shared_prev_req.clone();
        let attempted_ops = attempted_ops.clone();
        let committed_ops = committed_ops.clone();
        let idempotent_replays = idempotent_replays.clone();
        let idempotency_conflicts = idempotency_conflicts.clone();
        let occ_conflicts = occ_conflicts.clone();
        let insufficient_funds = insufficient_funds.clone();
        let after_commit_recovered = after_commit_recovered.clone();
        let seed = config.seed.wrapping_add((w as u64 + 1) * 1_000_003);

        handles.push(tokio::spawn(async move {
            let mut rng = ChaosRng(seed);
            let curr_list = ["USD", "EUR", "GBP", "JPY"];
            for i in 0..ops_per_worker {
                attempted_ops.fetch_add(1, Ordering::Relaxed);
                let op_kind = rng.gen_range(100);
                let idem_key = format!("chaos-w{w}-op{i}");

                let outcome: Result<(bool, String, bool, i64), LedgerError> = if op_kind < 40 {
                    // Single-currency transfer (optionally with OCC version check).
                    let curr = curr_list[rng.gen_range(curr_list.len())];
                    let Some(accts) = user_accounts_by_curr.get(curr) else {
                        continue;
                    };
                    let from_idx = rng.gen_range(accts.len());
                    let mut to_idx = rng.gen_range(accts.len());
                    if to_idx == from_idx {
                        to_idx = (to_idx + 1) % accts.len();
                    }
                    let from_id = accts[from_idx].clone();
                    let to_id = accts[to_idx].clone();
                    let amount = (rng.gen_range(2_500) + 100) as i64;
                    let mut expected_versions = BTreeMap::new();
                    if rng.gen_range(3) == 0
                        && let Ok(acct) = store.get_account(&from_id)
                    {
                        expected_versions.insert(from_id.clone(), acct.version);
                    }
                    let req = PostEntryRequest {
                        idempotency_key: idem_key,
                        description: format!("chaos transfer {curr}"),
                        external_ref: Some(format!("EXT-CHAOS-W{w}-{i}")),
                        postings: vec![
                            PostingInput {
                                account_id: from_id,
                                direction: Direction::Credit,
                                amount,
                                currency: curr.to_string(),
                                memo: None,
                            },
                            PostingInput {
                                account_id: to_id,
                                direction: Direction::Debit,
                                amount,
                                currency: curr.to_string(),
                                memo: None,
                            },
                        ],
                        pending: false,
                        expires_at: None,
                        expected_versions,
                        fx_quote: None,
                        metadata: BTreeMap::new(),
                        actor: format!("worker-{w}"),
                    };
                    if let Ok(mut slot) = shared_prev_req.lock() {
                        *slot = Some(req.clone());
                    }
                    match store.post_entry(&req) {
                        Ok(res) => Ok((res.idempotent_replay, res.entry.id, false, amount)),
                        Err(LedgerError::FaultInjected(msg))
                            if msg == "AfterCommitBeforeResponse" =>
                        {
                            // Retry with exact same idempotency key to prove zero-dup recovery.
                            match store.post_entry(&req) {
                                Ok(res) => {
                                    after_commit_recovered.fetch_add(1, Ordering::Relaxed);
                                    Ok((res.idempotent_replay, res.entry.id, false, amount))
                                }
                                Err(e) => Err(e),
                            }
                        }
                        Err(e) => Err(e),
                    }
                } else if op_kind < 60 {
                    // Multi-currency atomic 4-leg FX posting via clearing accounts.
                    let base = "USD";
                    let quote = "EUR";
                    let (Some(usd_accts), Some(eur_accts), Some(fx_usd), Some(fx_eur)) = (
                        user_accounts_by_curr.get(base),
                        user_accounts_by_curr.get(quote),
                        fx_accounts.get(base),
                        fx_accounts.get(quote),
                    ) else {
                        continue;
                    };
                    let usd_from = usd_accts[rng.gen_range(usd_accts.len())].clone();
                    let eur_to = eur_accts[rng.gen_range(eur_accts.len())].clone();
                    let usd_amt = (rng.gen_range(1_500) + 100) as i64;
                    let eur_amt = (usd_amt * 92) / 100;
                    let req = PostEntryRequest {
                        idempotency_key: idem_key,
                        description: "chaos atomic FX USD->EUR".to_string(),
                        external_ref: Some(format!("EXT-FX-W{w}-{i}")),
                        postings: vec![
                            PostingInput {
                                account_id: usd_from,
                                direction: Direction::Credit,
                                amount: usd_amt,
                                currency: base.to_string(),
                                memo: None,
                            },
                            PostingInput {
                                account_id: fx_usd.clone(),
                                direction: Direction::Debit,
                                amount: usd_amt,
                                currency: base.to_string(),
                                memo: None,
                            },
                            PostingInput {
                                account_id: fx_eur.clone(),
                                direction: Direction::Credit,
                                amount: eur_amt,
                                currency: quote.to_string(),
                                memo: None,
                            },
                            PostingInput {
                                account_id: eur_to,
                                direction: Direction::Debit,
                                amount: eur_amt,
                                currency: quote.to_string(),
                                memo: None,
                            },
                        ],
                        pending: false,
                        expires_at: None,
                        expected_versions: BTreeMap::new(),
                        fx_quote: Some(FxQuote {
                            base_currency: base.to_string(),
                            quote_currency: quote.to_string(),
                            rate_numerator: 92,
                            rate_denominator: 100,
                            clearing_account_codes: vec![
                                "FX-CLEAR-USD".to_string(),
                                "FX-CLEAR-EUR".to_string(),
                            ],
                        }),
                        metadata: BTreeMap::new(),
                        actor: format!("worker-{w}"),
                    };
                    match store.post_entry(&req) {
                        Ok(res) => Ok((res.idempotent_replay, res.entry.id, false, usd_amt)),
                        Err(LedgerError::FaultInjected(msg))
                            if msg == "AfterCommitBeforeResponse" =>
                        {
                            match store.post_entry(&req) {
                                Ok(res) => {
                                    after_commit_recovered.fetch_add(1, Ordering::Relaxed);
                                    Ok((res.idempotent_replay, res.entry.id, false, usd_amt))
                                }
                                Err(e) => Err(e),
                            }
                        }
                        Err(e) => Err(e),
                    }
                } else if op_kind < 72 {
                    // Create pending hold.
                    let curr = "USD";
                    let Some(accts) = user_accounts_by_curr.get(curr) else {
                        continue;
                    };
                    let from_id = accts[0].clone();
                    let to_id = accts[1].clone();
                    let amount = (rng.gen_range(800) + 100) as i64;
                    let req = PostEntryRequest {
                        idempotency_key: idem_key,
                        description: "chaos pending hold".to_string(),
                        external_ref: None,
                        postings: vec![
                            PostingInput {
                                account_id: from_id,
                                direction: Direction::Credit,
                                amount,
                                currency: curr.to_string(),
                                memo: None,
                            },
                            PostingInput {
                                account_id: to_id,
                                direction: Direction::Debit,
                                amount,
                                currency: curr.to_string(),
                                memo: None,
                            },
                        ],
                        pending: true,
                        expires_at: None,
                        expected_versions: BTreeMap::new(),
                        fx_quote: None,
                        metadata: BTreeMap::new(),
                        actor: format!("worker-{w}"),
                    };
                    match store.post_entry(&req) {
                        Ok(res) => Ok((res.idempotent_replay, res.entry.id, true, amount)),
                        Err(LedgerError::FaultInjected(msg))
                            if msg == "AfterCommitBeforeResponse" =>
                        {
                            match store.post_entry(&req) {
                                Ok(res) => {
                                    after_commit_recovered.fetch_add(1, Ordering::Relaxed);
                                    Ok((res.idempotent_replay, res.entry.id, true, amount))
                                }
                                Err(e) => Err(e),
                            }
                        }
                        Err(e) => Err(e),
                    }
                } else if op_kind < 82 {
                    // Capture or void a previously created hold.
                    let maybe_hold = shared_holds.lock().ok().and_then(|mut v| v.pop());
                    let Some((hold_id, orig_amt)) = maybe_hold else {
                        continue;
                    };
                    if rng.gen_range(2) == 0 {
                        let partial = (orig_amt / 2).max(1);
                        let req = CaptureHoldRequest {
                            idempotency_key: idem_key,
                            hold_entry_id: hold_id,
                            capture_amount: Some(partial),
                            actor: format!("worker-{w}"),
                            expected_versions: BTreeMap::new(),
                        };
                        match store.capture_hold(&req) {
                            Ok(res) => Ok((res.idempotent_replay, res.entry.id, false, partial)),
                            Err(e) => Err(e),
                        }
                    } else {
                        let req = VoidHoldRequest {
                            idempotency_key: idem_key,
                            hold_entry_id: hold_id,
                            reason: "chaos void".to_string(),
                            actor: format!("worker-{w}"),
                            expected_versions: BTreeMap::new(),
                        };
                        match store.void_hold(&req) {
                            Ok(res) => Ok((res.idempotent_replay, res.entry.id, false, 0)),
                            Err(e) => Err(e),
                        }
                    }
                } else if op_kind < 90 {
                    // Reverse a previously posted entry.
                    let maybe_id = shared_posted.lock().ok().and_then(|mut v| v.pop());
                    let Some(target_id) = maybe_id else {
                        continue;
                    };
                    let req = ReverseEntryRequest {
                        idempotency_key: idem_key,
                        entry_id: target_id,
                        reason: "chaos reversal".to_string(),
                        actor: format!("worker-{w}"),
                        expected_versions: BTreeMap::new(),
                    };
                    match store.reverse_entry(&req) {
                        Ok(res) => Ok((res.idempotent_replay, res.entry.id, false, 0)),
                        Err(e) => Err(e),
                    }
                } else {
                    // Deliberate idempotency replay OR conflict test.
                    let prev = shared_prev_req.lock().ok().and_then(|v| v.clone());
                    let Some(mut req) = prev else {
                        continue;
                    };
                    if rng.gen_range(2) == 0 {
                        // Exact replay
                        match store.post_entry(&req) {
                            Ok(res) => Ok((res.idempotent_replay, res.entry.id, false, 0)),
                            Err(e) => Err(e),
                        }
                    } else {
                        // Same key, mutated description -> IdempotencyConflict
                        req.description = format!("{}-MUTATED", req.description);
                        match store.post_entry(&req) {
                            Ok(res) => Ok((res.idempotent_replay, res.entry.id, false, 0)),
                            Err(e) => Err(e),
                        }
                    }
                };

                match outcome {
                    Ok((replayed, entry_id, is_hold, amt)) => {
                        if replayed {
                            idempotent_replays.fetch_add(1, Ordering::Relaxed);
                        } else {
                            committed_ops.fetch_add(1, Ordering::Relaxed);
                            if is_hold {
                                if let Ok(mut holds) = shared_holds.lock() {
                                    holds.push((entry_id, amt));
                                }
                            } else if op_kind < 60
                                && let Ok(mut posted) = shared_posted.lock()
                            {
                                posted.push(entry_id);
                            }
                        }
                    }
                    Err(LedgerError::IdempotencyConflict { .. }) => {
                        idempotency_conflicts.fetch_add(1, Ordering::Relaxed);
                    }
                    Err(LedgerError::VersionConflict { .. }) => {
                        occ_conflicts.fetch_add(1, Ordering::Relaxed);
                    }
                    Err(LedgerError::InsufficientFunds { .. }) => {
                        insufficient_funds.fetch_add(1, Ordering::Relaxed);
                    }
                    Err(_) => {}
                }
            }
        }));
    }

    for h in handles {
        h.await
            .map_err(|e| LedgerError::Storage(format!("chaos worker join error: {e}")))?;
    }

    // Drain webhook dispatcher with verifying mock transport.
    let transport = Arc::new(VerifyingMockTransport {
        secret: webhook_secret,
        verified: AtomicU64::new(0),
        failed_sig: AtomicU64::new(0),
    });
    let dispatcher = WebhookDispatcher::new(store.clone(), transport.clone(), "chaos-dispatcher")
        .with_backoff_ms(1)
        .with_lease_secs(1)
        .with_fault_injector(injector.clone());

    for _ in 0..8 {
        let stats = dispatcher.tick(200).await?;
        if stats.leased == 0 {
            break;
        }
    }

    // Disable faults and reclaim crashed leases to finish cleanly.
    injector.clear();
    let _ = store.force_expire_in_flight_leases()?;
    let _ = store.reclaim_stale_leases()?;
    for _ in 0..10 {
        let stats = dispatcher.tick(500).await?;
        if stats.leased == 0 {
            break;
        }
    }

    let delivered_list = store.list_deliveries(Some(meridian_core::DeliveryStatus::Delivered))?;
    let dead_letter_list =
        store.list_deliveries(Some(meridian_core::DeliveryStatus::DeadLetter))?;

    let reconciler = Reconciler::new(store.clone());
    let reconciliation = reconciler.reconcile_internal(true)?;

    Ok(ChaosReport {
        seed: config.seed,
        attempted_ops: attempted_ops.load(Ordering::Relaxed) as usize,
        committed_ops: committed_ops.load(Ordering::Relaxed) as usize,
        idempotent_replays: idempotent_replays.load(Ordering::Relaxed) as usize,
        idempotency_conflicts: idempotency_conflicts.load(Ordering::Relaxed) as usize,
        occ_conflicts: occ_conflicts.load(Ordering::Relaxed) as usize,
        insufficient_funds: insufficient_funds.load(Ordering::Relaxed) as usize,
        fault_aborts_before_commit: injector.trigger_count(FaultPoint::BeforeCommit),
        fault_after_commit_recovered: after_commit_recovered.load(Ordering::Relaxed),
        sql_busy_faults: injector.trigger_count(FaultPoint::SqlBusyContention),
        webhook_delivered: delivered_list.len(),
        webhook_dead_lettered: dead_letter_list.len(),
        webhook_signatures_verified: transport.verified.load(Ordering::Relaxed) as usize,
        webhook_signature_failures: transport.failed_sig.load(Ordering::Relaxed) as usize,
        reconciliation,
    })
}
