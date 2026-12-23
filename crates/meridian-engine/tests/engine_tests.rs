#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use axum::Router;
use axum::body::Bytes;
use axum::http::{HeaderMap, StatusCode};
use axum::routing::post;
use chrono::Utc;
use meridian_core::{
    AccountType, CreateAccountRequest, CreateCurrencyRequest, DeliveryStatus, Direction,
    DiscrepancyKind, ExternalReconStatus, ExternalStatementLine, FaultInjector, FaultPoint,
    LedgerError, PostEntryRequest, PostingInput, RegisterWebhookRequest, ReverseEntryRequest,
    verify_webhook_signature,
};
use meridian_engine::webhook::BoxFuture;
use meridian_engine::{
    ChaosConfig, HoldExpirer, Reconciler, ReqwestTransport, WebhookDispatcher, WebhookTransport,
    run_chaos_campaign,
};
use meridian_storage::{CorruptionInjector, SqliteLedgerStore};

fn seed_basic(store: &SqliteLedgerStore) -> (String, String, String) {
    store
        .create_currency(&CreateCurrencyRequest {
            code: "USD".into(),
            exponent: 2,
            name: "US Dollar".into(),
        })
        .unwrap();
    let eq = store
        .create_account(&CreateAccountRequest {
            code: "EQ".into(),
            name: "Equity".into(),
            account_type: AccountType::Equity,
            currency: "USD".into(),
            allow_negative: true,
            min_balance: None,
            max_balance: None,
            metadata: BTreeMap::new(),
        })
        .unwrap();
    let a = store
        .create_account(&CreateAccountRequest {
            code: "A".into(),
            name: "Alice".into(),
            account_type: AccountType::Asset,
            currency: "USD".into(),
            allow_negative: false,
            min_balance: None,
            max_balance: None,
            metadata: BTreeMap::new(),
        })
        .unwrap();
    let b = store
        .create_account(&CreateAccountRequest {
            code: "B".into(),
            name: "Bob".into(),
            account_type: AccountType::Asset,
            currency: "USD".into(),
            allow_negative: false,
            min_balance: None,
            max_balance: None,
            metadata: BTreeMap::new(),
        })
        .unwrap();
    store
        .post_entry(&PostEntryRequest {
            idempotency_key: "seed-1".into(),
            description: "seed".into(),
            external_ref: Some("REF-SEED".into()),
            postings: vec![
                PostingInput {
                    account_id: a.id.clone(),
                    direction: Direction::Debit,
                    amount: 5_000,
                    currency: "USD".into(),
                    memo: None,
                },
                PostingInput {
                    account_id: eq.id.clone(),
                    direction: Direction::Credit,
                    amount: 5_000,
                    currency: "USD".into(),
                    memo: None,
                },
            ],
            pending: false,
            expires_at: None,
            expected_versions: BTreeMap::new(),
            fx_quote: None,
            metadata: BTreeMap::new(),
            actor: "test".into(),
        })
        .unwrap();
    (eq.id, a.id, b.id)
}

#[tokio::test]
async fn end_to_end_http_webhook_retry_dead_letter_and_replay() {
    let tmp = tempfile::tempdir().unwrap();
    let injector = Arc::new(FaultInjector::new_seeded(99));
    let store = Arc::new(
        SqliteLedgerStore::open(tmp.path().join("wh.db"))
            .unwrap()
            .with_fault_injector(injector.clone()),
    );
    let secret = "whsec_e2e_secret".to_string();
    let fail_count = Arc::new(AtomicUsize::new(2)); // fail first 2 attempts with 500
    let received = Arc::new(AtomicUsize::new(0));
    let valid_sigs = Arc::new(AtomicUsize::new(0));

    let fc = fail_count.clone();
    let rec = received.clone();
    let vs = valid_sigs.clone();
    let sec = secret.clone();
    let app = Router::new().route(
        "/hook",
        post(move |headers: HeaderMap, body: Bytes| {
            let fc = fc.clone();
            let rec = rec.clone();
            let vs = vs.clone();
            let sec = sec.clone();
            async move {
                let prev = fc.load(Ordering::SeqCst);
                if prev > 0 {
                    fc.fetch_sub(1, Ordering::SeqCst);
                    return StatusCode::INTERNAL_SERVER_ERROR;
                }
                let sig = headers
                    .get("X-Meridian-Signature")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("");
                if verify_webhook_signature(&sec, sig, &body, Utc::now().timestamp(), 300) {
                    vs.fetch_add(1, Ordering::SeqCst);
                }
                rec.fetch_add(1, Ordering::SeqCst);
                StatusCode::OK
            }
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    store
        .register_webhook(&RegisterWebhookRequest {
            url: format!("http://{addr}/hook"),
            secret,
            event_types: vec!["entry.posted".into()],
        })
        .unwrap();

    let (_eq, _a, _b) = seed_basic(&store);
    let transport =
        Arc::new(ReqwestTransport::allowing_internal_targets(Duration::from_secs(5)).unwrap());
    let dispatcher = WebhookDispatcher::new(store.clone(), transport, "test-worker")
        .with_backoff_ms(5)
        .with_lease_secs(1)
        .with_fault_injector(injector.clone());

    // Simulate crash mid-flight -> expire lease -> reclaim -> retry -> succeed on attempt 3
    injector.inject_once(FaultPoint::WebhookCrashMidFlight);
    let stats1 = dispatcher.tick(10).await.unwrap();
    assert_eq!(stats1.crashed_mid_flight, 1);

    store.force_expire_in_flight_leases().unwrap();
    assert_eq!(store.reclaim_stale_leases().unwrap(), 1);

    for _ in 0..6 {
        dispatcher.tick(10).await.unwrap();
        if received.load(Ordering::SeqCst) >= 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(40)).await;
    }

    assert_eq!(received.load(Ordering::SeqCst), 1);
    assert_eq!(valid_sigs.load(Ordering::SeqCst), 1);
    assert_eq!(
        store
            .list_deliveries(Some(DeliveryStatus::Delivered))
            .unwrap()
            .len(),
        1
    );

    server.abort();
}

#[test]
fn reconciler_detects_all_corruption_types() {
    let tmp = tempfile::tempdir().unwrap();
    let store = Arc::new(SqliteLedgerStore::open(tmp.path().join("recon.db")).unwrap());
    let (_eq, alice, _bob) = seed_basic(&store);
    let reconciler = Reconciler::new(store.clone());

    let clean = reconciler.reconcile_internal(true).unwrap();
    assert!(clean.healthy);
    assert!(clean.discrepancies.is_empty());

    let entry_id = store.all_journal_entries_with_postings().unwrap()[0]
        .id
        .clone();
    let corrupter = CorruptionInjector::new(&store);
    corrupter.skew_account_balance(&alice, 777).unwrap();
    corrupter
        .tamper_audit_payload(1, "{\"evil\":true}")
        .unwrap();
    corrupter.delete_outbox_for_aggregate(&entry_id).unwrap();

    let bad = reconciler.reconcile_internal(false).unwrap();
    assert!(!bad.healthy);
    let kinds: Vec<_> = bad.discrepancies.iter().map(|d| d.kind).collect();
    assert!(kinds.contains(&DiscrepancyKind::AccountBalanceDrift));
    assert!(kinds.contains(&DiscrepancyKind::AuditChainBroken));
    assert!(kinds.contains(&DiscrepancyKind::MissingOutboxEvent));
}

#[test]
fn external_statement_reconciliation() {
    let tmp = tempfile::tempdir().unwrap();
    let store = Arc::new(SqliteLedgerStore::open(tmp.path().join("ext.db")).unwrap());
    let (_eq, alice, bob) = seed_basic(&store);
    store
        .post_entry(&PostEntryRequest {
            idempotency_key: "x-1".into(),
            description: "match".into(),
            external_ref: Some("REF-MATCH".into()),
            postings: vec![
                PostingInput {
                    account_id: alice.clone(),
                    direction: Direction::Credit,
                    amount: 100,
                    currency: "USD".into(),
                    memo: None,
                },
                PostingInput {
                    account_id: bob.clone(),
                    direction: Direction::Debit,
                    amount: 100,
                    currency: "USD".into(),
                    memo: None,
                },
            ],
            pending: false,
            expires_at: None,
            expected_versions: BTreeMap::new(),
            fx_quote: None,
            metadata: BTreeMap::new(),
            actor: "test".into(),
        })
        .unwrap();
    store
        .post_entry(&PostEntryRequest {
            idempotency_key: "x-2".into(),
            description: "mismatch".into(),
            external_ref: Some("REF-MISMATCH".into()),
            postings: vec![
                PostingInput {
                    account_id: alice.clone(),
                    direction: Direction::Credit,
                    amount: 200,
                    currency: "USD".into(),
                    memo: None,
                },
                PostingInput {
                    account_id: bob.clone(),
                    direction: Direction::Debit,
                    amount: 200,
                    currency: "USD".into(),
                    memo: None,
                },
            ],
            pending: false,
            expires_at: None,
            expected_versions: BTreeMap::new(),
            fx_quote: None,
            metadata: BTreeMap::new(),
            actor: "test".into(),
        })
        .unwrap();

    let reconciler = Reconciler::new(store);
    let report = reconciler
        .reconcile_external_statement(
            &alice,
            &[
                ExternalStatementLine {
                    external_ref: "REF-MATCH".into(),
                    currency: "USD".into(),
                    direction: Direction::Credit,
                    amount: 100,
                    timestamp: Utc::now(),
                },
                ExternalStatementLine {
                    external_ref: "REF-MISMATCH".into(),
                    currency: "USD".into(),
                    direction: Direction::Credit,
                    amount: 999,
                    timestamp: Utc::now(),
                },
                ExternalStatementLine {
                    external_ref: "REF-ONLY-EXT".into(),
                    currency: "USD".into(),
                    direction: Direction::Credit,
                    amount: 50,
                    timestamp: Utc::now(),
                },
            ],
        )
        .unwrap();
    assert_eq!(report.matched_count, 1);
    assert_eq!(report.mismatch_count, 1);
    assert_eq!(report.missing_in_ledger_count, 1);
    assert_eq!(report.missing_in_external_count, 1); // REF-SEED
    assert!(
        report
            .items
            .iter()
            .any(|i| i.status == ExternalReconStatus::Matched)
    );
}

#[tokio::test]
async fn chaos_campaign_remains_healthy_under_fault_injection() {
    let tmp = tempfile::tempdir().unwrap();
    let injector = Arc::new(FaultInjector::new_seeded(2026));
    let store = Arc::new(
        SqliteLedgerStore::open(tmp.path().join("chaos.db"))
            .unwrap()
            .with_fault_injector(injector),
    );
    let report = run_chaos_campaign(
        store,
        ChaosConfig {
            seed: 2026,
            workers: 6,
            operations: 200,
            fault_rate: 0.18,
            webhook_failure_rate: 0.25,
        },
    )
    .await
    .unwrap();

    assert!(
        report.reconciliation.healthy,
        "reconciliation failed: {:?}",
        report.reconciliation.discrepancies
    );
    assert_eq!(report.webhook_signature_failures, 0);
    assert!(report.committed_ops > 0);
    assert!(report.fault_aborts_before_commit > 0);
    assert!(report.fault_after_commit_recovered > 0);
}

#[tokio::test]
async fn https_webhooks_start_a_tls_handshake() {
    use tokio::io::AsyncReadExt;

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let first_byte = tokio::spawn(async move {
        let (mut sock, _) = listener.accept().await.unwrap();
        sock.read_u8().await.unwrap()
    });
    let transport = ReqwestTransport::allowing_internal_targets(Duration::from_secs(5)).unwrap();
    // The peer hangs up instead of answering, so the request itself must fail.
    let res = transport
        .send(&format!("https://{addr}/hook"), vec![], b"{}".to_vec())
        .await;
    assert!(res.is_err());
    let byte = tokio::time::timeout(Duration::from_secs(5), first_byte)
        .await
        .expect("client never connected: no TLS backend")
        .unwrap();
    assert_eq!(byte, 0x16, "expected a TLS ClientHello");
}

fn post_ref(
    store: &SqliteLedgerStore,
    key: &str,
    ext_ref: &str,
    (debit, credit): (&str, &str),
    amount: i64,
) -> String {
    let leg = |account_id: &str, direction| PostingInput {
        account_id: account_id.into(),
        direction,
        amount,
        currency: "USD".into(),
        memo: None,
    };
    store
        .post_entry(&PostEntryRequest {
            idempotency_key: key.into(),
            description: key.into(),
            external_ref: Some(ext_ref.into()),
            postings: vec![leg(debit, Direction::Debit), leg(credit, Direction::Credit)],
            pending: false,
            expires_at: None,
            expected_versions: BTreeMap::new(),
            fx_quote: None,
            metadata: BTreeMap::new(),
            actor: "test".into(),
        })
        .unwrap()
        .entry
        .id
}

fn line(ext_ref: &str, currency: &str, direction: Direction, amount: i64) -> ExternalStatementLine {
    ExternalStatementLine {
        external_ref: ext_ref.into(),
        currency: currency.into(),
        direction,
        amount,
        timestamp: Utc::now(),
    }
}

#[test]
fn external_reconciliation_nets_signed_amounts_per_reference_and_currency() {
    use Direction::{Credit, Debit};

    let tmp = tempfile::tempdir().unwrap();
    let store = Arc::new(SqliteLedgerStore::open(tmp.path().join("net.db")).unwrap());
    let (eq, alice, bob) = seed_basic(&store);
    let reversed = post_ref(&store, "rev", "REF-REVERSED", (&bob, &alice), 100);
    store
        .reverse_entry(&ReverseEntryRequest {
            idempotency_key: "rev-r".into(),
            entry_id: reversed,
            reason: "oops".into(),
            actor: "test".into(),
            expected_versions: BTreeMap::new(),
        })
        .unwrap();
    post_ref(&store, "split", "REF-SPLIT", (&bob, &alice), 300);
    post_ref(&store, "side", "REF-WRONG-SIDE", (&bob, &alice), 40);
    post_ref(&store, "curr", "REF-CURRENCY", (&bob, &alice), 50);

    let reconciler = Reconciler::new(store);
    let report = reconciler
        .reconcile_external_statement(
            &alice,
            &[
                line("REF-SEED", "usd", Debit, 5_000),
                line("REF-REVERSED", "USD", Credit, 100),
                line("REF-REVERSED", "USD", Debit, 100),
                line("REF-SPLIT", "USD", Credit, 100),
                line("REF-SPLIT", "USD", Credit, 200),
                line("REF-WRONG-SIDE", "USD", Debit, 40),
                line("REF-CURRENCY", "EUR", Credit, 50),
            ],
        )
        .unwrap();
    let got: Vec<_> = report
        .items
        .iter()
        .map(|i| {
            let r = i.external_ref.as_str();
            (
                r,
                i.currency.as_str(),
                i.status,
                i.ledger_amount,
                i.external_amount,
            )
        })
        .collect();
    use ExternalReconStatus::{AmountMismatch, Matched, MissingInExternal, MissingInLedger};
    assert_eq!(
        got,
        vec![
            ("REF-CURRENCY", "EUR", MissingInLedger, None, Some(-50)),
            ("REF-CURRENCY", "USD", MissingInExternal, Some(-50), None),
            ("REF-REVERSED", "USD", Matched, Some(0), Some(0)),
            ("REF-SEED", "USD", Matched, Some(5_000), Some(5_000)),
            ("REF-SPLIT", "USD", Matched, Some(-300), Some(-300)),
            ("REF-WRONG-SIDE", "USD", AmountMismatch, Some(-40), Some(40)),
        ]
    );

    // On a credit-normal account a credit is the positive side.
    let equity = reconciler
        .reconcile_external_statement(&eq, &[line("REF-SEED", "USD", Credit, 5_000)])
        .unwrap();
    assert_eq!(equity.matched_count, 1);
    assert_eq!(equity.items[0].ledger_amount, Some(5_000));

    let overflow = reconciler.reconcile_external_statement(
        &alice,
        &[
            line("BIG", "USD", Debit, i64::MAX),
            line("BIG", "USD", Debit, 1),
        ],
    );
    assert_eq!(overflow.unwrap_err(), LedgerError::ArithmeticOverflow);
    let negative = reconciler.reconcile_external_statement(&alice, &[line("N", "USD", Debit, -1)]);
    assert!(matches!(negative, Err(LedgerError::InvalidInput(_))));
}

#[test]
fn internal_reconciliation_is_consistent_while_entries_are_posted() {
    let tmp = tempfile::tempdir().unwrap();
    let store = Arc::new(SqliteLedgerStore::open(tmp.path().join("snap.db")).unwrap());
    let (eq, alice, _bob) = seed_basic(&store);
    let stop = Arc::new(AtomicBool::new(false));
    let writer = {
        let (store, stop) = (store.clone(), stop.clone());
        std::thread::spawn(move || {
            let mut n = 0;
            while !stop.load(Ordering::SeqCst) {
                post_ref(&store, &format!("w-{n}"), "REF-W", (&alice, &eq), 1);
                n += 1;
            }
        })
    };
    let reconciler = Reconciler::new(store);
    // Nothing guarantees that the writer gets to run during a fixed number of reconciliations, so
    // go on until entries have appeared between them often enough.
    let deadline = std::time::Instant::now() + Duration::from_secs(60);
    let mut reports = vec![reconciler.reconcile_internal(false).unwrap()];
    let mut times_grown = 0;
    while reports.len() < 40 || times_grown < 10 {
        assert!(!writer.is_finished(), "the writer failed");
        assert!(
            std::time::Instant::now() < deadline,
            "the writer made no progress"
        );
        let report = reconciler.reconcile_internal(false).unwrap();
        if report.entries_checked > reports[reports.len() - 1].entries_checked {
            times_grown += 1;
        }
        reports.push(report);
    }
    stop.store(true, Ordering::SeqCst);
    writer.join().unwrap();
    for report in &reports {
        assert!(report.healthy, "false alarms: {:?}", report.discrepancies);
    }
}

#[tokio::test]
async fn transport_blocks_internal_targets_and_does_not_follow_redirects() {
    let hits = Arc::new(AtomicUsize::new(0));
    let h = hits.clone();
    let app = Router::new()
        .route(
            "/redirect",
            post(|| async { (StatusCode::TEMPORARY_REDIRECT, [("Location", "/target")]) }),
        )
        .route(
            "/target",
            post(move || {
                h.fetch_add(1, Ordering::SeqCst);
                async { StatusCode::OK }
            }),
        );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let blocking = ReqwestTransport::new(Duration::from_secs(5)).unwrap();
    for host in ["127.0.0.1", "localhost"] {
        let url = format!("http://{host}:{port}/target");
        assert!(blocking.send(&url, vec![], vec![]).await.is_err(), "{url}");
    }
    assert_eq!(hits.load(Ordering::SeqCst), 0);

    let open = ReqwestTransport::allowing_internal_targets(Duration::from_secs(5)).unwrap();
    let url = format!("http://127.0.0.1:{port}/redirect");
    assert_eq!(open.send(&url, vec![], vec![]).await, Ok(307));
    assert_eq!(hits.load(Ordering::SeqCst), 0);
    server.abort();
}

/// Behaves according to the URL path: `/hang` never answers, `/panic` panics, `/steal` settles the
/// delivery itself so the dispatcher finds its lease gone, anything else returns 200.
struct ScriptedTransport {
    store: Arc<SqliteLedgerStore>,
}

impl WebhookTransport for ScriptedTransport {
    fn send<'a>(
        &'a self,
        url: &'a str,
        headers: Vec<(String, String)>,
        _body: Vec<u8>,
    ) -> BoxFuture<'a, Result<u16, String>> {
        Box::pin(async move {
            if url.ends_with("/hang") {
                std::future::pending::<()>().await;
            }
            assert!(!url.ends_with("/panic"), "scripted panic");
            if url.ends_with("/steal") {
                let (_, id) = headers
                    .iter()
                    .find(|(k, _)| k == "X-Meridian-Delivery-Id")
                    .unwrap();
                self.store.mark_delivery_succeeded(id, "w", 1, 200).unwrap();
            }
            Ok(200)
        })
    }
}

fn register_paths(store: &SqliteLedgerStore, paths: &[&str]) {
    for path in paths {
        store
            .register_webhook(&RegisterWebhookRequest {
                url: format!("http://hooks.test/{path}"),
                secret: "s".into(),
                event_types: vec![],
            })
            .unwrap();
    }
}

#[tokio::test]
async fn one_failing_delivery_does_not_abort_the_batch() {
    let tmp = tempfile::tempdir().unwrap();
    let store = Arc::new(SqliteLedgerStore::open(tmp.path().join("batch.db")).unwrap());
    register_paths(&store, &["steal", "panic", "ok1", "ok2"]);
    seed_basic(&store);
    let transport = Arc::new(ScriptedTransport {
        store: store.clone(),
    });
    let stats = WebhookDispatcher::new(store.clone(), transport, "w")
        .tick(10)
        .await
        .unwrap();
    assert_eq!((stats.leased, stats.delivered, stats.errors), (4, 2, 2));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_hanging_endpoint_does_not_delay_the_others() {
    let tmp = tempfile::tempdir().unwrap();
    let store = Arc::new(SqliteLedgerStore::open(tmp.path().join("hang.db")).unwrap());
    register_paths(&store, &["hang", "ok"]);
    let (eq, alice, _bob) = seed_basic(&store);
    let transport = Arc::new(ScriptedTransport {
        store: store.clone(),
    });
    let dispatcher = Arc::new(WebhookDispatcher::new(store.clone(), transport, "w"));
    let (_shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    let looper = tokio::spawn(dispatcher.run_loop(Duration::from_millis(20), shutdown_rx));

    // The second event is posted while the first request to `/hang` is still outstanding.
    for expected in 1..=2 {
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while store
            .list_deliveries(Some(DeliveryStatus::Delivered))
            .unwrap()
            .len()
            < expected
        {
            assert!(
                std::time::Instant::now() < deadline,
                "event {expected} was held up"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        post_ref(
            &store,
            &format!("more-{expected}"),
            "REF-M",
            (&alice, &eq),
            1,
        );
    }
    looper.abort();
}

#[tokio::test]
async fn failed_deliveries_are_scheduled_seconds_later_with_many_attempts_left() {
    let tmp = tempfile::tempdir().unwrap();
    let injector = Arc::new(FaultInjector::new_seeded(1));
    let store = Arc::new(SqliteLedgerStore::open(tmp.path().join("retry.db")).unwrap());
    register_paths(&store, &["ok"]);
    seed_basic(&store);
    injector.inject_once(FaultPoint::WebhookTransportFailure);
    let transport = Arc::new(ScriptedTransport {
        store: store.clone(),
    });
    let dispatcher =
        WebhookDispatcher::new(store.clone(), transport, "w").with_fault_injector(injector);
    assert_eq!(dispatcher.tick(10).await.unwrap().retried, 1);
    let delivery = store.list_deliveries(None).unwrap().remove(0);
    assert_eq!(delivery.max_attempts, meridian_core::DELIVERY_MAX_ATTEMPTS);
    assert!(delivery.next_attempt_at > Utc::now() + chrono::Duration::seconds(3));
}

#[tokio::test]
async fn expiry_loop_releases_due_holds_past_a_failing_one() {
    let tmp = tempfile::tempdir().unwrap();
    let store = Arc::new(SqliteLedgerStore::open(tmp.path().join("expiry.db")).unwrap());
    let (_eq, alice, bob) = seed_basic(&store);
    let expires_at = Utc::now() + chrono::Duration::hours(1);
    let hold = |key: &str, expires_at| {
        let leg = |account_id: &str, direction| PostingInput {
            account_id: account_id.into(),
            direction,
            amount: 100,
            currency: "USD".into(),
            memo: None,
        };
        let request = PostEntryRequest {
            idempotency_key: key.into(),
            description: key.into(),
            external_ref: None,
            postings: vec![leg(&alice, Direction::Credit), leg(&bob, Direction::Debit)],
            pending: true,
            expires_at,
            expected_versions: BTreeMap::new(),
            fx_quote: None,
            metadata: BTreeMap::new(),
            actor: "test".into(),
        };
        store.post_entry(&request).unwrap().entry.id
    };
    hold("due-1", Some(expires_at));
    hold("due-2", Some(expires_at));
    let later = hold("later", Some(expires_at + chrono::Duration::hours(1)));
    let forever = hold("forever", None);

    let injector = Arc::new(FaultInjector::new_seeded(1));
    injector.inject_once(FaultPoint::BeforeCommit);
    let after_expiry = Arc::new(
        (*store)
            .clone()
            .with_fault_injector(injector)
            .with_clock(Arc::new(move || expires_at)),
    );
    let expirer = Arc::new(HoldExpirer::new(after_expiry));
    assert_eq!(expirer.expire_due().unwrap(), 1);

    // The one that failed is picked up by the loop, which then stops when told to.
    let (stop, stopped) = tokio::sync::watch::channel(false);
    let looper = tokio::spawn(expirer.run_loop(Duration::from_millis(10), stopped));
    let open = || {
        let holds = store.open_holds_page(&Default::default()).unwrap().items;
        holds.into_iter().map(|h| h.id).collect::<Vec<_>>()
    };
    let deadline = std::time::Instant::now() + Duration::from_secs(30);
    while open().len() > 2 {
        assert!(std::time::Instant::now() < deadline, "hold was not expired");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    stop.send(true).unwrap();
    looper.await.unwrap();
    assert_eq!(open(), [later, forever]);
    assert_eq!(store.get_account(&alice).unwrap().pending_decrease, 200);
    assert!(
        Reconciler::new(store.clone())
            .reconcile_internal(false)
            .unwrap()
            .healthy
    );
}
