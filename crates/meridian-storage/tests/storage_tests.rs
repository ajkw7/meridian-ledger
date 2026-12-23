#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicI64, Ordering};
use std::thread;

use chrono::{DateTime, Utc};
use meridian_core::{
    AccountType, CaptureHoldRequest, CreateAccountRequest, CreateCurrencyRequest, DeliveryStatus,
    Direction, EntryStatus, FaultInjector, FaultPoint, JournalEntry, LedgerError, PostEntryRequest,
    PostEntryResult, PostingInput, RegisterWebhookRequest, ReverseEntryRequest, VoidHoldRequest,
    verify_audit_chain,
};
use meridian_storage::schema::MIGRATIONS;
use meridian_storage::{Clock, Page, PageRequest, SqliteLedgerStore};

fn setup_store() -> (tempfile::TempDir, SqliteLedgerStore, String, String, String) {
    let tmp = tempfile::tempdir().unwrap();
    let store = SqliteLedgerStore::open(tmp.path().join("ledger.db")).unwrap();
    store
        .create_currency(&CreateCurrencyRequest {
            code: "USD".into(),
            exponent: 2,
            name: "US Dollar".into(),
        })
        .unwrap();
    store
        .create_currency(&CreateCurrencyRequest {
            code: "EUR".into(),
            exponent: 2,
            name: "Euro".into(),
        })
        .unwrap();

    let equity = store
        .create_account(&CreateAccountRequest {
            code: "EQ-USD".into(),
            name: "Equity USD".into(),
            account_type: AccountType::Equity,
            currency: "USD".into(),
            allow_negative: true,
            min_balance: None,
            max_balance: None,
            metadata: BTreeMap::new(),
        })
        .unwrap();
    let alice = store
        .create_account(&CreateAccountRequest {
            code: "ALICE-USD".into(),
            name: "Alice USD".into(),
            account_type: AccountType::Asset,
            currency: "USD".into(),
            allow_negative: false,
            min_balance: None,
            max_balance: None,
            metadata: BTreeMap::new(),
        })
        .unwrap();
    let bob = store
        .create_account(&CreateAccountRequest {
            code: "BOB-USD".into(),
            name: "Bob USD".into(),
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
            idempotency_key: "fund-alice".into(),
            description: "fund alice".into(),
            external_ref: None,
            postings: vec![
                PostingInput {
                    account_id: alice.id.clone(),
                    direction: Direction::Debit,
                    amount: 10_000,
                    currency: "USD".into(),
                    memo: None,
                },
                PostingInput {
                    account_id: equity.id.clone(),
                    direction: Direction::Credit,
                    amount: 10_000,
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

    (tmp, store, equity.id, alice.id, bob.id)
}

#[test]
fn idempotency_replay_and_conflict() {
    let (_tmp, store, _eq, alice, bob) = setup_store();
    let req = PostEntryRequest {
        idempotency_key: "xfer-1".into(),
        description: "payment".into(),
        external_ref: Some("ext-1".into()),
        postings: vec![
            PostingInput {
                account_id: alice.clone(),
                direction: Direction::Credit,
                amount: 2_500,
                currency: "USD".into(),
                memo: None,
            },
            PostingInput {
                account_id: bob.clone(),
                direction: Direction::Debit,
                amount: 2_500,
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
    };

    let first = store.post_entry(&req).unwrap();
    assert!(!first.idempotent_replay);
    let second = store.post_entry(&req).unwrap();
    assert!(second.idempotent_replay);
    assert_eq!(first.entry.id, second.entry.id);
    assert_eq!(store.get_account(&alice).unwrap().posted_balance, 7_500);
    assert_eq!(store.list_outbox_events().unwrap().len(), 2); // seed + xfer-1 only

    let mut mutated = req;
    mutated.postings[0].amount = 3_000;
    mutated.postings[1].amount = 3_000;
    assert!(matches!(
        store.post_entry(&mutated),
        Err(LedgerError::IdempotencyConflict { .. })
    ));
}

#[test]
fn concurrent_hot_account_serializable_no_overdraft() {
    let (_tmp, store, _eq, alice, bob) = setup_store();
    let store = Arc::new(store);
    let mut handles = Vec::new();
    // Alice has 10,000. 16 threads each try to debit 1,000 -> exactly 10 must succeed, 6 must fail.
    for i in 0..16 {
        let s = store.clone();
        let a = alice.clone();
        let b = bob.clone();
        handles.push(thread::spawn(move || {
            s.post_entry(&PostEntryRequest {
                idempotency_key: format!("hot-{i}"),
                description: "concurrent debit".into(),
                external_ref: None,
                postings: vec![
                    PostingInput {
                        account_id: a,
                        direction: Direction::Credit,
                        amount: 1_000,
                        currency: "USD".into(),
                        memo: None,
                    },
                    PostingInput {
                        account_id: b,
                        direction: Direction::Debit,
                        amount: 1_000,
                        currency: "USD".into(),
                        memo: None,
                    },
                ],
                pending: false,
                expires_at: None,
                expected_versions: BTreeMap::new(),
                fx_quote: None,
                metadata: BTreeMap::new(),
                actor: "thread".into(),
            })
        }));
    }

    let mut ok = 0;
    let mut insuff = 0;
    for h in handles {
        match h.join().unwrap() {
            Ok(_) => ok += 1,
            Err(LedgerError::InsufficientFunds { .. }) => insuff += 1,
            Err(other) => panic!("unexpected error: {other}"),
        }
    }
    assert_eq!(ok, 10);
    assert_eq!(insuff, 6);
    assert_eq!(store.get_account(&alice).unwrap().posted_balance, 0);
    assert_eq!(store.get_account(&bob).unwrap().posted_balance, 10_000);
}

#[test]
fn occ_version_conflict_is_enforced() {
    let (_tmp, store, _eq, alice, bob) = setup_store();
    let stale_ver = store.get_account(&alice).unwrap().version - 1;
    let mut expected_versions = BTreeMap::new();
    expected_versions.insert(alice.clone(), stale_ver);

    let err = store.post_entry(&PostEntryRequest {
        idempotency_key: "occ-stale".into(),
        description: "stale version".into(),
        external_ref: None,
        postings: vec![
            PostingInput {
                account_id: alice,
                direction: Direction::Credit,
                amount: 100,
                currency: "USD".into(),
                memo: None,
            },
            PostingInput {
                account_id: bob,
                direction: Direction::Debit,
                amount: 100,
                currency: "USD".into(),
                memo: None,
            },
        ],
        pending: false,
        expires_at: None,
        expected_versions,
        fx_quote: None,
        metadata: BTreeMap::new(),
        actor: "test".into(),
    });
    assert!(matches!(err, Err(LedgerError::VersionConflict { .. })));
}

#[test]
fn multi_currency_atomic_rollback_when_one_leg_fails() {
    let (_tmp, store, _eq, alice_usd, _bob_usd) = setup_store();
    let fx_usd = store
        .create_account(&CreateAccountRequest {
            code: "FX-USD".into(),
            name: "FX USD".into(),
            account_type: AccountType::Asset,
            currency: "USD".into(),
            allow_negative: true,
            min_balance: None,
            max_balance: None,
            metadata: BTreeMap::new(),
        })
        .unwrap();
    let fx_eur = store
        .create_account(&CreateAccountRequest {
            code: "FX-EUR".into(),
            name: "FX EUR".into(),
            account_type: AccountType::Asset,
            currency: "EUR".into(),
            allow_negative: true,
            min_balance: None,
            max_balance: None,
            metadata: BTreeMap::new(),
        })
        .unwrap();
    let bob_eur = store
        .create_account(&CreateAccountRequest {
            code: "BOB-EUR".into(),
            name: "Bob EUR".into(),
            account_type: AccountType::Asset,
            currency: "EUR".into(),
            allow_negative: false,
            min_balance: None,
            max_balance: None,
            metadata: BTreeMap::new(),
        })
        .unwrap();
    // Freeze bob_eur so the EUR leg fails after USD leg is validated.
    store
        .set_account_frozen(&bob_eur.id, true, "admin")
        .unwrap();

    let err = store.post_entry(&PostEntryRequest {
        idempotency_key: "fx-fail".into(),
        description: "fx should rollback".into(),
        external_ref: None,
        postings: vec![
            PostingInput {
                account_id: alice_usd.clone(),
                direction: Direction::Credit,
                amount: 1_000,
                currency: "USD".into(),
                memo: None,
            },
            PostingInput {
                account_id: fx_usd.id.clone(),
                direction: Direction::Debit,
                amount: 1_000,
                currency: "USD".into(),
                memo: None,
            },
            PostingInput {
                account_id: fx_eur.id,
                direction: Direction::Credit,
                amount: 920,
                currency: "EUR".into(),
                memo: None,
            },
            PostingInput {
                account_id: bob_eur.id,
                direction: Direction::Debit,
                amount: 920,
                currency: "EUR".into(),
                memo: None,
            },
        ],
        pending: false,
        expires_at: None,
        expected_versions: BTreeMap::new(),
        fx_quote: None,
        metadata: BTreeMap::new(),
        actor: "test".into(),
    });
    assert!(matches!(err, Err(LedgerError::AccountFrozen(_))));
    assert_eq!(
        store.get_account(&alice_usd).unwrap().posted_balance,
        10_000
    );
    assert_eq!(store.get_account(&fx_usd.id).unwrap().posted_balance, 0);
}

#[test]
fn pending_hold_partial_capture_void_and_reversal() {
    let (_tmp, store, _eq, alice, bob) = setup_store();

    // Hold 6,000 -> available drops to 4,000
    let hold1 = store
        .post_entry(&PostEntryRequest {
            idempotency_key: "hold-1".into(),
            description: "card hold".into(),
            external_ref: None,
            postings: vec![
                PostingInput {
                    account_id: alice.clone(),
                    direction: Direction::Credit,
                    amount: 6_000,
                    currency: "USD".into(),
                    memo: None,
                },
                PostingInput {
                    account_id: bob.clone(),
                    direction: Direction::Debit,
                    amount: 6_000,
                    currency: "USD".into(),
                    memo: None,
                },
            ],
            pending: true,
            expires_at: None,
            expected_versions: BTreeMap::new(),
            fx_quote: None,
            metadata: BTreeMap::new(),
            actor: "test".into(),
        })
        .unwrap();
    assert_eq!(hold1.entry.status, EntryStatus::Pending);
    assert_eq!(
        store
            .get_account(&alice)
            .unwrap()
            .available_balance()
            .unwrap(),
        4_000
    );

    // Partial capture 4,500 -> alice posted=5,500, pending=0
    let cap = store
        .capture_hold(&CaptureHoldRequest {
            idempotency_key: "cap-1".into(),
            hold_entry_id: hold1.entry.id.clone(),
            capture_amount: Some(4_500),
            actor: "test".into(),
            expected_versions: BTreeMap::new(),
        })
        .unwrap();
    assert_eq!(store.get_account(&alice).unwrap().posted_balance, 5_500);
    assert_eq!(store.get_account(&alice).unwrap().pending_decrease, 0);
    assert_eq!(store.get_account(&bob).unwrap().posted_balance, 4_500);

    // Double capture rejected
    assert!(matches!(
        store.capture_hold(&CaptureHoldRequest {
            idempotency_key: "cap-2".into(),
            hold_entry_id: hold1.entry.id,
            capture_amount: Some(100),
            actor: "test".into(),
            expected_versions: BTreeMap::new(),
        }),
        Err(LedgerError::InvalidHoldState { .. })
    ));

    // Hold + Void
    let hold2 = store
        .post_entry(&PostEntryRequest {
            idempotency_key: "hold-2".into(),
            description: "temp hold".into(),
            external_ref: None,
            postings: vec![
                PostingInput {
                    account_id: alice.clone(),
                    direction: Direction::Credit,
                    amount: 2_000,
                    currency: "USD".into(),
                    memo: None,
                },
                PostingInput {
                    account_id: bob.clone(),
                    direction: Direction::Debit,
                    amount: 2_000,
                    currency: "USD".into(),
                    memo: None,
                },
            ],
            pending: true,
            expires_at: None,
            expected_versions: BTreeMap::new(),
            fx_quote: None,
            metadata: BTreeMap::new(),
            actor: "test".into(),
        })
        .unwrap();
    store
        .void_hold(&VoidHoldRequest {
            idempotency_key: "void-2".into(),
            hold_entry_id: hold2.entry.id,
            reason: "canceled".into(),
            actor: "test".into(),
            expected_versions: BTreeMap::new(),
        })
        .unwrap();
    assert_eq!(store.get_account(&alice).unwrap().pending_decrease, 0);
    assert_eq!(store.get_account(&alice).unwrap().posted_balance, 5_500);

    // Reverse captured entry
    store
        .reverse_entry(&ReverseEntryRequest {
            idempotency_key: "rev-1".into(),
            entry_id: cap.entry.id.clone(),
            reason: "refund".into(),
            actor: "test".into(),
            expected_versions: BTreeMap::new(),
        })
        .unwrap();
    assert_eq!(store.get_account(&alice).unwrap().posted_balance, 10_000);
    assert_eq!(store.get_account(&bob).unwrap().posted_balance, 0);

    // Double reverse rejected across different idempotency key
    assert!(matches!(
        store.reverse_entry(&ReverseEntryRequest {
            idempotency_key: "rev-2".into(),
            entry_id: cap.entry.id,
            reason: "duplicate refund".into(),
            actor: "test".into(),
            expected_versions: BTreeMap::new(),
        }),
        Err(LedgerError::AlreadyReversed(_))
    ));

    // Bob's postings: captured hold, its settlement, voided hold, reversal.
    let postings = store.list_postings_for_account(&bob).unwrap();
    let statuses: Vec<_> = postings.iter().map(|p| p.entry_status).collect();
    use EntryStatus::{Captured, Posted, Voided};
    assert_eq!(statuses, vec![Captured, Posted, Voided, Posted]);
    let json = serde_json::to_value(&postings[2]).unwrap();
    assert_eq!(json["entry_status"], "voided");
    assert_eq!(json["amount"], 2_000);
}

#[test]
fn immutability_triggers_and_fault_injection_atomicity() {
    let (_tmp, store, _eq, alice, bob) = setup_store();

    // Direct SQL mutation on immutable tables must fail.
    assert!(
        store
            .execute_raw_sql("UPDATE postings SET amount = 1;")
            .is_err()
    );
    assert!(store.execute_raw_sql("DELETE FROM postings;").is_err());
    assert!(
        store
            .execute_raw_sql("UPDATE audit_log SET actor = 'evil';")
            .is_err()
    );
    assert!(store.execute_raw_sql("DELETE FROM audit_log;").is_err());
    assert!(
        store
            .execute_raw_sql("DELETE FROM journal_entries;")
            .is_err()
    );

    let injector = Arc::new(FaultInjector::new_seeded(7));
    let store = store.with_fault_injector(injector.clone());

    let req = PostEntryRequest {
        idempotency_key: "fault-before".into(),
        description: "abort before commit".into(),
        external_ref: None,
        postings: vec![
            PostingInput {
                account_id: alice.clone(),
                direction: Direction::Credit,
                amount: 1_000,
                currency: "USD".into(),
                memo: None,
            },
            PostingInput {
                account_id: bob.clone(),
                direction: Direction::Debit,
                amount: 1_000,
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
    };

    let audit_before = store.list_audit_records().unwrap().len();
    let outbox_before = store.list_outbox_events().unwrap().len();

    injector.inject_once(FaultPoint::BeforeCommit);
    assert!(matches!(
        store.post_entry(&req),
        Err(LedgerError::FaultInjected(_))
    ));
    assert_eq!(store.get_account(&alice).unwrap().posted_balance, 10_000);
    assert_eq!(store.list_audit_records().unwrap().len(), audit_before);
    assert_eq!(store.list_outbox_events().unwrap().len(), outbox_before);

    // AfterCommitBeforeResponse commits durably; retry with same key replays cleanly.
    let mut req2 = req;
    req2.idempotency_key = "fault-after".into();
    injector.inject_once(FaultPoint::AfterCommitBeforeResponse);
    assert!(matches!(
        store.post_entry(&req2),
        Err(LedgerError::FaultInjected(_))
    ));
    assert_eq!(store.get_account(&alice).unwrap().posted_balance, 9_000);
    let replay = store.post_entry(&req2).unwrap();
    assert!(replay.idempotent_replay);
    assert_eq!(store.get_account(&alice).unwrap().posted_balance, 9_000);
    assert_eq!(store.list_outbox_events().unwrap().len(), outbox_before + 1);
}

#[test]
fn webhook_registration_rejects_unsupported_urls() {
    let (_tmp, store, _eq, _alice, _bob) = setup_store();
    let register = |url: &str| {
        store.register_webhook(&RegisterWebhookRequest {
            url: url.into(),
            secret: "s".into(),
            event_types: vec![],
        })
    };
    for bad in [
        "ftp://example.com/x",
        "file:///etc/passwd",
        "example.com/hook",
        "https://",
    ] {
        assert!(
            matches!(register(bad), Err(LedgerError::InvalidInput(_))),
            "{bad} should be rejected"
        );
    }
    assert!(register("https://example.com/hook").is_ok());
    assert!(register("HTTP://example.com/hook").is_ok());
    assert_eq!(store.list_webhooks().unwrap().len(), 2);
}

#[test]
fn delivery_updates_require_the_current_lease() {
    let (_tmp, store, eq, alice, _bob) = setup_store();
    store
        .register_webhook(&RegisterWebhookRequest {
            url: "https://example.com/hook".into(),
            secret: "s".into(),
            event_types: vec![],
        })
        .unwrap();
    let leg = |account_id: &str, direction| PostingInput {
        account_id: account_id.into(),
        direction,
        amount: 1,
        currency: "USD".into(),
        memo: None,
    };
    store
        .post_entry(&PostEntryRequest {
            idempotency_key: "lease".into(),
            description: "lease".into(),
            external_ref: None,
            postings: vec![leg(&alice, Direction::Debit), leg(&eq, Direction::Credit)],
            pending: false,
            expires_at: None,
            expected_versions: BTreeMap::new(),
            fx_quote: None,
            metadata: BTreeMap::new(),
            actor: "test".into(),
        })
        .unwrap();
    let status = || store.list_deliveries(None).unwrap()[0].status;
    let is_state_error =
        |r: Result<(), LedgerError>| matches!(r, Err(LedgerError::InvalidDeliveryState { .. }));
    let now = chrono::Utc::now();

    let endpoint = store.endpoints_with_due_deliveries().unwrap().remove(0);
    let first = store
        .lease_due_deliveries("w1", &endpoint, 1, 30)
        .unwrap()
        .remove(0);
    let id = first.id.as_str();
    assert!(is_state_error(
        store.mark_delivery_succeeded(id, "w2", 1, 200)
    ));
    assert!(is_state_error(store.replay_dead_letter(id).map(|_| ())));

    // The lease expires and the same worker name takes a second one; the first is now stale.
    store.force_expire_in_flight_leases().unwrap();
    let second = store
        .lease_due_deliveries("w1", &endpoint, 1, 30)
        .unwrap()
        .remove(0);
    assert_eq!((first.attempts, second.attempts), (1, 2));
    assert!(is_state_error(
        store.mark_delivery_failed(id, "w1", 1, None, "late", now, true)
    ));
    assert_eq!(status(), DeliveryStatus::InFlight);
    store.mark_delivery_succeeded(id, "w1", 2, 200).unwrap();

    // Nothing may reopen a delivered webhook.
    assert!(is_state_error(
        store.mark_delivery_failed(id, "w1", 2, None, "late", now, false)
    ));
    assert!(is_state_error(store.replay_dead_letter(id).map(|_| ())));
    assert_eq!(status(), DeliveryStatus::Delivered);
    assert_eq!(
        store.replay_dead_letter("nope").unwrap_err(),
        LedgerError::DeliveryNotFound("nope".into())
    );
}

fn transfer(key: &str, from: &str, to: &str, amount: i64, pending: bool) -> PostEntryRequest {
    let leg = |account_id: &str, direction| PostingInput {
        account_id: account_id.into(),
        direction,
        amount,
        currency: "USD".into(),
        memo: None,
    };
    PostEntryRequest {
        idempotency_key: key.into(),
        description: key.into(),
        external_ref: None,
        postings: vec![leg(from, Direction::Credit), leg(to, Direction::Debit)],
        pending,
        expires_at: None,
        expected_versions: BTreeMap::new(),
        fx_quote: None,
        metadata: BTreeMap::new(),
        actor: "test".into(),
    }
}

#[test]
fn duplicate_account_code_is_a_distinct_error() {
    let (_tmp, store, _eq, _alice, _bob) = setup_store();
    let audit_before = store.list_audit_records().unwrap().len();
    let err = store
        .create_account(&CreateAccountRequest {
            code: " ALICE-USD ".into(),
            name: "Another Alice".into(),
            account_type: AccountType::Asset,
            currency: "USD".into(),
            allow_negative: false,
            min_balance: None,
            max_balance: None,
            metadata: BTreeMap::new(),
        })
        .unwrap_err();
    assert_eq!(err, LedgerError::DuplicateAccountCode("ALICE-USD".into()));
    assert_eq!(store.list_accounts().unwrap().len(), 3);
    assert_eq!(store.list_audit_records().unwrap().len(), audit_before);
}

/// Runs the same retry scenarios against capture, void and reverse. `call` takes the idempotency
/// key, target entry, expected versions, and whether to alter the request itself.
fn check_retries_with_new_versions(
    target_pending: bool,
    alice_after: i64,
    call: impl Fn(
        &SqliteLedgerStore,
        &str,
        &str,
        BTreeMap<String, u64>,
        bool,
    ) -> Result<PostEntryResult, LedgerError>
    + Sync,
) {
    let (_tmp, store, _eq, alice, bob) = setup_store();
    let injector = Arc::new(FaultInjector::new_seeded(1));
    let store = store.with_fault_injector(injector.clone());
    let version = || store.get_account(&alice).unwrap().version;
    let versions = |v: u64| BTreeMap::from([(alice.clone(), v)]);
    let state = || {
        (
            store.list_accounts().unwrap(),
            store.all_journal_entries_with_postings().unwrap(),
            store.list_audit_records().unwrap().len(),
            store.list_outbox_events().unwrap().len(),
        )
    };
    let target = |key: &str| {
        let req = transfer(key, &alice, &bob, 1_000, target_pending);
        store.post_entry(&req).unwrap().entry.id
    };

    // A stale version posts nothing and does not use up the key.
    let first = target("t1");
    let before = state();
    let stale = versions(version() - 1);
    let err = call(&store, "k1", &first, stale.clone(), false).unwrap_err();
    assert!(matches!(err, LedgerError::VersionConflict { .. }), "{err}");
    assert_eq!(state(), before);

    // The retry with the current version commits, but its response is lost.
    injector.inject_once(FaultPoint::AfterCommitBeforeResponse);
    let err = call(&store, "k1", &first, versions(version()), false).unwrap_err();
    assert!(matches!(err, LedgerError::FaultInjected(_)), "{err}");
    let committed = state();
    assert_eq!(
        store.get_account(&alice).unwrap().posted_balance,
        alice_after
    );

    // Further retries return that result whatever versions they carry, and post nothing.
    let mut replayed = Vec::new();
    for retry in [versions(version()), stale, BTreeMap::new()] {
        let res = call(&store, "k1", &first, retry, false).unwrap();
        assert!(res.idempotent_replay);
        replayed.push(res.entry.id);
    }
    replayed.dedup();
    assert_eq!(replayed.len(), 1);
    assert!(committed.1.iter().any(|e| e.id == replayed[0]));

    // Neither an altered request under the same key nor a fresh key can repeat the operation.
    let err = call(&store, "k1", &first, versions(version()), true).unwrap_err();
    assert!(
        matches!(err, LedgerError::IdempotencyConflict { .. }),
        "{err}"
    );
    let err = call(&store, "k2", &first, versions(version()), false).unwrap_err();
    assert!(
        matches!(
            err,
            LedgerError::InvalidHoldState { .. } | LedgerError::AlreadyReversed(_)
        ),
        "{err}"
    );
    assert_eq!(state(), committed);

    // Concurrent retries, some with the current version and some stale: one posts, once.
    let second = target("t2");
    let current = version();
    let entries_before = state().1.len();
    let results: Vec<_> = thread::scope(|s| {
        let handles: Vec<_> = (0..12)
            .map(|i| {
                let (store, call, second) = (&store, &call, &second);
                let expected = versions(current - i % 2);
                s.spawn(move || call(store, "k3", second, expected, false))
            })
            .collect();
        handles.into_iter().map(|h| h.join().unwrap()).collect()
    });
    let mut posted = 0;
    for res in results {
        match res {
            Ok(r) if r.idempotent_replay => {}
            Ok(_) => posted += 1,
            Err(LedgerError::VersionConflict { .. }) => {}
            Err(other) => panic!("unexpected error: {other}"),
        }
    }
    assert_eq!(posted, 1);
    assert_eq!(version(), current + 1);
    assert!(state().1.len() <= entries_before + 1);
}

#[test]
fn capture_retries_with_new_versions_never_post_twice() {
    check_retries_with_new_versions(
        true,
        9_000,
        |store, key, entry, expected_versions, altered| {
            store.capture_hold(&CaptureHoldRequest {
                idempotency_key: key.into(),
                hold_entry_id: entry.into(),
                capture_amount: altered.then_some(1),
                actor: "test".into(),
                expected_versions,
            })
        },
    );
}

#[test]
fn void_retries_with_new_versions_never_apply_twice() {
    check_retries_with_new_versions(
        true,
        10_000,
        |store, key, entry, expected_versions, altered| {
            store.void_hold(&VoidHoldRequest {
                idempotency_key: key.into(),
                hold_entry_id: entry.into(),
                reason: if altered { "other" } else { "expired" }.into(),
                actor: "test".into(),
                expected_versions,
            })
        },
    );
}

#[test]
fn reverse_retries_with_new_versions_never_post_twice() {
    check_retries_with_new_versions(
        false,
        10_000,
        |store, key, entry, expected_versions, altered| {
            store.reverse_entry(&ReverseEntryRequest {
                idempotency_key: key.into(),
                entry_id: entry.into(),
                reason: if altered { "other" } else { "refund" }.into(),
                actor: "test".into(),
                expected_versions,
            })
        },
    );
}

/// Every row of every table, limited to the columns schema version 1 had.
fn dump_v1_columns(path: &std::path::Path, columns: &[(String, String)]) -> Vec<String> {
    let conn = rusqlite::Connection::open(path).unwrap();
    let mut out = Vec::new();
    for (table, cols) in columns {
        let mut stmt = conn
            .prepare(&format!("SELECT {cols} FROM {table} ORDER BY rowid"))
            .unwrap();
        let n = stmt.column_count();
        let mut rows = stmt.query([]).unwrap();
        while let Some(row) = rows.next().unwrap() {
            let values: Vec<rusqlite::types::Value> = (0..n).map(|i| row.get(i).unwrap()).collect();
            out.push(format!("{table}: {values:?}"));
        }
    }
    out
}

/// A database written by the last build without migrations: see `fixtures/schema_v1.sql`.
fn create_v1_database(path: &std::path::Path) -> Vec<(String, String)> {
    let conn = rusqlite::Connection::open(path).unwrap();
    // The dump lists tables alphabetically, so rows can precede the ones they reference.
    conn.execute_batch("PRAGMA foreign_keys = OFF;").unwrap();
    conn.execute_batch(include_str!("fixtures/schema_v1.sql"))
        .unwrap();
    let broken = conn
        .prepare("PRAGMA foreign_key_check")
        .unwrap()
        .exists([])
        .unwrap();
    assert!(!broken);
    let mut stmt = conn
        .prepare(
            "SELECT m.name, group_concat(c.name) FROM sqlite_master m, pragma_table_info(m.name) c
             WHERE m.type = 'table' GROUP BY m.name",
        )
        .unwrap();
    let rows = stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?))).unwrap();
    rows.map(Result::unwrap).collect()
}

fn user_version(path: &std::path::Path) -> i64 {
    let conn = rusqlite::Connection::open(path).unwrap();
    conn.query_row("PRAGMA user_version", [], |r| r.get(0))
        .unwrap()
}

#[test]
fn v1_database_is_upgraded_in_place_without_losing_data() {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("v1.db");
    let columns = create_v1_database(&path);
    let before = dump_v1_columns(&path, &columns);
    assert!(before.len() > 30);
    assert_eq!(user_version(&path), 0);

    // Several processes may start on the old file at once.
    thread::scope(|s| {
        for _ in 0..4 {
            s.spawn(|| SqliteLedgerStore::open_existing(&path).unwrap());
        }
    });
    assert_eq!(user_version(&path), MIGRATIONS.len() as i64);
    assert_eq!(dump_v1_columns(&path, &columns), before);

    let store = SqliteLedgerStore::open(&path).unwrap();
    assert!(verify_audit_chain(&store.list_audit_records().unwrap()).valid);
    assert!(
        store
            .execute_raw_sql("UPDATE postings SET amount = 1;")
            .is_err()
    );

    let entries = store.all_journal_entries_with_postings().unwrap();
    let id_of = |description: &str| {
        entries
            .iter()
            .find(|e| e.description == description)
            .unwrap()
            .id
            .clone()
    };
    let voided = store.get_entry(&id_of("hold-voided")).unwrap();
    assert_eq!(
        (voided.status, voided.void_reason),
        (EntryStatus::Voided, None)
    );

    // Keys stored by the old build still protect against a second posting.
    let alice = store.get_account_by_code("ALICE").unwrap();
    let mut capture = CaptureHoldRequest {
        idempotency_key: "capture".into(),
        hold_entry_id: id_of("hold-captured"),
        capture_amount: Some(2_500),
        actor: "v1".into(),
        expected_versions: BTreeMap::from([(alice.id.clone(), 5)]),
    };
    assert!(store.capture_hold(&capture).unwrap().idempotent_replay);
    // The old hash covered the versions, so this cannot be recognised as the same request.
    capture.expected_versions = BTreeMap::from([(alice.id.clone(), alice.version)]);
    assert!(matches!(
        store.capture_hold(&capture),
        Err(LedgerError::IdempotencyConflict { .. })
    ));
    let void = |key: &str, hold: &str, reason: &str| {
        store.void_hold(&VoidHoldRequest {
            idempotency_key: key.into(),
            hold_entry_id: hold.into(),
            reason: reason.into(),
            actor: "v1".into(),
            expected_versions: BTreeMap::from([(alice.id.clone(), alice.version)]),
        })
    };
    assert!(
        void("void", &voided.id, "customer cancelled")
            .unwrap()
            .idempotent_replay
    );
    assert_eq!(dump_v1_columns(&path, &columns), before);

    // The upgraded file is fully usable.
    let open = store
        .open_holds_page(&PageRequest::default())
        .unwrap()
        .items;
    assert_eq!(open.len(), 1);
    // Requests hash as before expiry existed, so the key of this hold still matches.
    let bob = &open[0]
        .postings
        .iter()
        .find(|p| p.account_id != alice.id)
        .unwrap()
        .account_id;
    let mut again = transfer("hold-open", &alice.id, bob, 1_000, true);
    assert!(store.post_entry(&again).unwrap().idempotent_replay);
    again.expires_at = Some(at(1));
    assert!(matches!(
        store.post_entry(&again),
        Err(LedgerError::IdempotencyConflict { .. })
    ));
    // Holds from before expiry existed never expire.
    assert_eq!(open[0].expires_at, None);
    let much_later = store.clone().with_clock(Arc::new(|| at(1_000_000_000)));
    assert!(much_later.due_hold_ids().unwrap().is_empty());
    assert_eq!(much_later.expire_hold(&open[0].id).unwrap(), None);
    void("void-open", &open[0].id, "no longer needed").unwrap();
    let reason = store.get_entry(&open[0].id).unwrap().void_reason;
    assert_eq!(reason.as_deref(), Some("no longer needed"));
}

#[test]
fn database_from_a_newer_build_is_refused() {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("ledger.db");
    SqliteLedgerStore::open(&path)
        .unwrap()
        .execute_raw_sql("PRAGMA user_version = 99;")
        .unwrap();
    assert!(matches!(
        SqliteLedgerStore::open(&path),
        Err(LedgerError::InvalidInput(_))
    ));
    assert_eq!(user_version(&path), 99);
}

#[test]
fn void_reason_is_stored_and_audited() {
    let (_tmp, store, _eq, alice, bob) = setup_store();
    let hold = store
        .post_entry(&transfer("h", &alice, &bob, 10, true))
        .unwrap()
        .entry;
    assert_eq!(hold.void_reason, None);
    let voided = store
        .void_hold(&VoidHoldRequest {
            idempotency_key: "v".into(),
            hold_entry_id: hold.id.clone(),
            reason: "order cancelled".into(),
            actor: "test".into(),
            expected_versions: BTreeMap::new(),
        })
        .unwrap()
        .entry;
    assert_eq!(voided.void_reason.as_deref(), Some("order cancelled"));
    assert_eq!(store.get_entry(&hold.id).unwrap(), voided);
    let audit = store.list_audit_records().unwrap();
    assert!(
        audit
            .last()
            .unwrap()
            .payload_json
            .contains("order cancelled")
    );
    // Like the rest of a settled entry, the reason cannot be rewritten.
    assert!(
        store
            .execute_raw_sql("UPDATE journal_entries SET void_reason = 'x';")
            .is_err()
    );
}

#[test]
fn disabled_webhook_gets_no_new_events_and_keeps_its_queue() {
    let (_tmp, store, _eq, alice, bob) = setup_store();
    let hook = store
        .register_webhook(&RegisterWebhookRequest {
            url: "https://example.com/hook".into(),
            secret: "s".into(),
            event_types: vec![],
        })
        .unwrap()
        .id;
    let post = |key: &str| {
        store
            .post_entry(&transfer(key, &alice, &bob, 1, false))
            .unwrap()
    };
    post("queued");

    assert!(
        !store
            .set_webhook_active(&hook, false, "test")
            .unwrap()
            .active
    );
    let audit_len = store.list_audit_records().unwrap().len();
    assert!(
        !store
            .set_webhook_active(&hook, false, "test")
            .unwrap()
            .active
    );
    assert_eq!(store.list_audit_records().unwrap().len(), audit_len);
    post("while-disabled");
    assert!(store.endpoints_with_due_deliveries().unwrap().is_empty());
    assert!(
        store
            .lease_due_deliveries("w", &hook, 10, 30)
            .unwrap()
            .is_empty()
    );

    assert!(
        store
            .set_webhook_active(&hook, true, "test")
            .unwrap()
            .active
    );
    post("after");
    let sent: Vec<_> = store
        .lease_due_deliveries("w", &hook, 10, 30)
        .unwrap()
        .into_iter()
        .map(|d| {
            serde_json::from_str::<JournalEntry>(&d.payload_json)
                .unwrap()
                .description
        })
        .collect();
    assert_eq!(sent, ["queued", "after"]);

    let audit = store.list_audit_records().unwrap();
    assert!(
        audit
            .iter()
            .any(|r| r.event_type == "webhook.disabled" && r.actor == "test")
    );
    assert_eq!(
        store.set_webhook_active("nope", false, "test").unwrap_err(),
        LedgerError::WebhookNotFound("nope".into())
    );
}

/// Reads a list three ways and checks that pages join up to the whole list.
fn check_pages<T: PartialEq + std::fmt::Debug>(
    min_len: usize,
    fetch: impl Fn(&PageRequest) -> Result<Page<T>, LedgerError>,
) {
    let all = fetch(&PageRequest::default()).unwrap();
    assert_eq!(all.next, None);
    assert!(all.items.len() >= min_len, "only {} items", all.items.len());
    for limit in [1, 2, all.items.len() as u32] {
        let mut request = PageRequest {
            limit: Some(limit),
            after: None,
        };
        let mut joined = Vec::new();
        loop {
            let page = fetch(&request).unwrap();
            assert!(!page.items.is_empty() && page.items.len() <= limit as usize);
            joined.extend(page.items);
            let Some(next) = page.next else { break };
            request.after = Some(next);
        }
        assert_eq!(joined, all.items);
    }
    for (limit, after) in [
        (Some(0), None),
        (Some(1_001), None),
        (None, Some("nope".to_string())),
    ] {
        assert!(matches!(
            fetch(&PageRequest { limit, after }),
            Err(LedgerError::InvalidInput(_))
        ));
    }
}

#[test]
fn pages_cover_every_list_exactly_once() {
    let (_tmp, store, _eq, alice, bob) = setup_store();
    // Two endpoints, so that each event creates two deliveries with the same timestamp.
    for _ in 0..2 {
        store
            .register_webhook(&RegisterWebhookRequest {
                url: "https://example.com/hook".into(),
                secret: "s".into(),
                event_types: vec![],
            })
            .unwrap();
    }
    for i in 0..5 {
        store
            .post_entry(&transfer(&format!("p{i}"), &alice, &bob, 1, i % 2 == 0))
            .unwrap();
    }
    check_pages(2, |p| store.currencies_page(p));
    check_pages(3, |p| store.accounts_page(p));
    check_pages(5, |p| store.account_postings_page(&bob, p));
    check_pages(3, |p| store.open_holds_page(p));
    check_pages(10, |p| store.audit_records_page(p));
    check_pages(2, |p| store.webhooks_page(p));
    check_pages(10, |p| store.deliveries_page(None, p));
    check_pages(10, |p| {
        store.deliveries_page(Some(DeliveryStatus::Pending), p)
    });
    let delivered = store.deliveries_page(Some(DeliveryStatus::Delivered), &PageRequest::default());
    assert!(delivered.unwrap().items.is_empty());
}

/// A moment `secs` after a fixed point far in the future, so that only test clocks reach it.
fn at(secs: i64) -> DateTime<Utc> {
    DateTime::from_timestamp(4_000_000_000 + secs, 0).unwrap()
}

/// A clock that stands still at `at(0)` until the returned counter is changed.
fn test_clock() -> (Clock, Arc<AtomicI64>) {
    let secs = Arc::new(AtomicI64::new(0));
    let reader = secs.clone();
    (Arc::new(move || at(reader.load(Ordering::SeqCst))), secs)
}

fn hold_until(key: &str, from: &str, to: &str, secs: i64) -> PostEntryRequest {
    PostEntryRequest {
        expires_at: Some(at(secs)),
        ..transfer(key, from, to, 1_000, true)
    }
}

fn capture(
    store: &SqliteLedgerStore,
    key: &str,
    hold: &str,
) -> Result<PostEntryResult, LedgerError> {
    store.capture_hold(&CaptureHoldRequest {
        idempotency_key: key.into(),
        hold_entry_id: hold.into(),
        capture_amount: None,
        actor: "test".into(),
        expected_versions: BTreeMap::new(),
    })
}

fn count_events(store: &SqliteLedgerStore, event_type: &str, id: Option<&str>) -> usize {
    let events = store.list_outbox_events().unwrap();
    let audit = store.list_audit_records().unwrap();
    let sent = events
        .iter()
        .filter(|e| e.event_type == event_type && id.is_none_or(|id| e.aggregate_id == id))
        .count();
    let audited = audit
        .iter()
        .filter(|r| r.event_type == event_type && id.is_none_or(|id| r.entity_id == id))
        .count();
    assert_eq!(sent, audited);
    sent
}

#[test]
fn expired_hold_releases_its_funds_once_and_survives_restarts() {
    let (tmp, store, _eq, alice, bob) = setup_store();
    let (clock, secs) = test_clock();
    let store = store.with_clock(clock.clone());
    store
        .register_webhook(&RegisterWebhookRequest {
            url: "https://example.com/hook".into(),
            secret: "s".into(),
            event_types: vec!["hold.expired".into()],
        })
        .unwrap();
    let request = hold_until("h", &alice, &bob, 60);
    let hold = store.post_entry(&request).unwrap().entry;
    secs.store(1, Ordering::SeqCst);
    let forever = store
        .post_entry(&transfer("forever", &alice, &bob, 500, true))
        .unwrap()
        .entry;
    assert_eq!(hold.expires_at, Some(at(60)));
    assert_eq!(store.get_entry(&hold.id).unwrap(), hold);
    let listed = store
        .open_holds_page(&PageRequest::default())
        .unwrap()
        .items;
    assert_eq!(listed, [hold.clone(), forever.clone()]);
    assert!(
        store
            .execute_raw_sql("UPDATE journal_entries SET expires_at = NULL;")
            .is_err()
    );

    // One second early nothing happens.
    secs.store(59, Ordering::SeqCst);
    assert!(store.due_hold_ids().unwrap().is_empty());
    assert_eq!(store.expire_hold(&hold.id).unwrap(), None);

    // The process stops, and the expiry passes while it is down.
    drop(store);
    secs.store(60, Ordering::SeqCst);
    let reopen = || {
        SqliteLedgerStore::open(tmp.path().join("ledger.db"))
            .unwrap()
            .with_clock(clock.clone())
    };
    let store = reopen();
    // Capture is refused even though nothing has released the funds yet.
    let refused = LedgerError::HoldExpired {
        entry_id: hold.id.clone(),
        expires_at: at(60),
    };
    assert_eq!(capture(&store, "c", &hold.id).unwrap_err(), refused);
    assert_eq!(store.get_account(&alice).unwrap().pending_decrease, 1_500);
    // Frozen accounts still get their funds back.
    store.set_account_frozen(&alice, true, "test").unwrap();

    // A crash before the commit changes nothing; one after it loses nothing.
    let injector = Arc::new(FaultInjector::new_seeded(1));
    let faulty = store.clone().with_fault_injector(injector.clone());
    injector.inject_once(FaultPoint::BeforeCommit);
    assert!(faulty.expire_hold(&hold.id).is_err());
    assert_eq!(
        store.due_hold_ids().unwrap(),
        std::slice::from_ref(&hold.id)
    );
    injector.inject_once(FaultPoint::AfterCommitBeforeResponse);
    assert!(faulty.expire_hold(&hold.id).is_err());

    let store = reopen();
    assert!(store.due_hold_ids().unwrap().is_empty());
    assert_eq!(store.expire_hold(&hold.id).unwrap(), None);
    let expired = store.get_entry(&hold.id).unwrap();
    assert_eq!(expired.status, EntryStatus::Voided);
    assert_eq!(expired.void_reason.as_deref(), Some("expired"));
    let a = store.get_account(&alice).unwrap();
    assert_eq!((a.posted_balance, a.pending_decrease), (10_000, 500));
    assert_eq!(store.get_account(&bob).unwrap().pending_increase, 500);
    assert_eq!(count_events(&store, "hold.expired", Some(&hold.id)), 1);
    let sent = store.list_deliveries(None).unwrap();
    assert_eq!(sent.len(), 1);
    assert_eq!(
        serde_json::from_str::<JournalEntry>(&sent[0].payload_json).unwrap(),
        expired
    );
    let open = store
        .open_holds_page(&PageRequest::default())
        .unwrap()
        .items;
    assert_eq!(open, [forever]);

    // Late retries: creating returns the original hold, capturing is still refused.
    let replay = store.post_entry(&request).unwrap();
    assert!(replay.idempotent_replay);
    assert_eq!(replay.entry, hold);
    assert_eq!(capture(&store, "c", &hold.id).unwrap_err(), refused);
    assert_eq!(store.get_account(&alice).unwrap(), a);
    assert!(verify_audit_chain(&store.list_audit_records().unwrap()).valid);
}

#[test]
fn capture_before_expiry_can_be_retried_after_it() {
    let (_tmp, store, _eq, alice, bob) = setup_store();
    let (clock, secs) = test_clock();
    let store = store.with_clock(clock);
    let request = hold_until("h", &alice, &bob, 60);
    let hold = store.post_entry(&request).unwrap().entry.id;
    secs.store(59, Ordering::SeqCst);
    let captured = capture(&store, "c", &hold).unwrap();

    secs.store(61, Ordering::SeqCst);
    let retried = capture(&store, "c", &hold).unwrap();
    assert!(retried.idempotent_replay);
    assert_eq!(retried.entry.id, captured.entry.id);
    assert!(matches!(
        capture(&store, "other", &hold),
        Err(LedgerError::InvalidHoldState { .. })
    ));
    assert_eq!(store.expire_hold(&hold).unwrap(), None);
    let a = store.get_account(&alice).unwrap();
    assert_eq!((a.posted_balance, a.pending_decrease), (9_000, 0));
}

#[test]
fn hold_expiry_is_validated() {
    let (_tmp, store, _eq, alice, bob) = setup_store();
    let (clock, _secs) = test_clock();
    let store = store.with_clock(clock);
    let mut posted = hold_until("posted", &alice, &bob, 60);
    posted.pending = false;
    let mut distant = hold_until("distant", &alice, &bob, 60);
    distant.expires_at = Some(at(300_000_000_000));
    let not_after_now = hold_until("now", &alice, &bob, 0);
    for bad in [posted, distant, not_after_now] {
        let err = store.post_entry(&bad).unwrap_err();
        assert!(matches!(err, LedgerError::InvalidInput(_)), "{err}");
    }
    assert_eq!(store.get_account(&alice).unwrap().pending_decrease, 0);
}

#[test]
fn capture_and_expiry_racing_settle_a_hold_once() {
    let (_tmp, store, _eq, alice, bob) = setup_store();
    let (clock, secs) = test_clock();
    let store = store.with_clock(clock);
    let rounds = 15;
    let mut captured_in_total = 0;
    for round in 0..rounds {
        secs.store(0, Ordering::SeqCst);
        let request = hold_until(&format!("h{round}"), &alice, &bob, 60);
        let hold = store.post_entry(&request).unwrap().entry.id;
        let before = store.get_account(&alice).unwrap().posted_balance;
        let barrier = std::sync::Barrier::new(9);
        let (captures, releases) = thread::scope(|s| {
            let capturing: Vec<_> = (0..4)
                .map(|i| {
                    let (store, hold, barrier) = (&store, &hold, &barrier);
                    s.spawn(move || {
                        barrier.wait();
                        capture(store, &format!("c{round}-{i}"), hold).is_ok()
                    })
                })
                .collect();
            let expiring: Vec<_> = (0..4)
                .map(|_| {
                    s.spawn(|| {
                        barrier.wait();
                        while secs.load(Ordering::SeqCst) < 60 {
                            thread::yield_now();
                        }
                        store.expire_hold(&hold).unwrap().is_some()
                    })
                })
                .collect();
            barrier.wait();
            // Vary which side tends to come first.
            thread::sleep(std::time::Duration::from_millis(round % 5 * 3));
            secs.store(60, Ordering::SeqCst);
            let wins = |handles: Vec<thread::ScopedJoinHandle<'_, bool>>| {
                handles
                    .into_iter()
                    .map(|h| h.join().unwrap())
                    .filter(|won| *won)
                    .count()
            };
            (wins(capturing), wins(expiring))
        });
        assert_eq!(captures + releases, 1, "round {round}");
        captured_in_total += captures;
        assert_eq!(count_events(&store, "hold.expired", Some(&hold)), releases);
        let a = store.get_account(&alice).unwrap();
        assert_eq!(a.pending_decrease, 0);
        assert_eq!(a.posted_balance, before - 1_000 * captures as i64);
        // Fund the next round.
        if captures == 1 {
            store
                .post_entry(&transfer(
                    &format!("back{round}"),
                    &bob,
                    &alice,
                    1_000,
                    false,
                ))
                .unwrap();
        }
    }
    assert_eq!(
        count_events(&store, "hold.captured", None),
        captured_in_total
    );
}
