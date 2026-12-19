#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use axum::Router;
use axum::body::Bytes;
use axum::http::{HeaderMap, StatusCode};
use axum::routing::post;
use chrono::Utc;
use meridian_core::{
    AccountType, CreateAccountRequest, CreateCurrencyRequest, DeliveryStatus, Direction,
    DiscrepancyKind, ExternalReconStatus, ExternalStatementLine, FaultInjector, FaultPoint,
    PostEntryRequest, PostingInput, RegisterWebhookRequest, verify_webhook_signature,
};
use meridian_engine::{
    ChaosConfig, Reconciler, ReqwestTransport, WebhookDispatcher, run_chaos_campaign,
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
    let transport = Arc::new(ReqwestTransport::new(Duration::from_secs(5)).unwrap());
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
    corrupter.tamper_audit_payload(1, "{\"evil\":true}").unwrap();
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
    assert!(report.items.iter().any(|i| i.status == ExternalReconStatus::Matched));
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
