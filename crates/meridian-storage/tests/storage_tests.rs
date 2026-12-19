#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::BTreeMap;
use std::sync::Arc;
use std::thread;

use meridian_core::{
    AccountType, CaptureHoldRequest, CreateAccountRequest, CreateCurrencyRequest, Direction,
    EntryStatus, FaultInjector, FaultPoint, LedgerError, PostEntryRequest, PostingInput,
    ReverseEntryRequest, VoidHoldRequest,
};
use meridian_storage::SqliteLedgerStore;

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
    store.set_account_frozen(&bob_eur.id, true, "admin").unwrap();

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
        expected_versions: BTreeMap::new(),
        fx_quote: None,
        metadata: BTreeMap::new(),
        actor: "test".into(),
    });
    assert!(matches!(err, Err(LedgerError::AccountFrozen(_))));
    assert_eq!(store.get_account(&alice_usd).unwrap().posted_balance, 10_000);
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
            expected_versions: BTreeMap::new(),
            fx_quote: None,
            metadata: BTreeMap::new(),
            actor: "test".into(),
        })
        .unwrap();
    assert_eq!(hold1.entry.status, EntryStatus::Pending);
    assert_eq!(
        store.get_account(&alice).unwrap().available_balance().unwrap(),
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
}

#[test]
fn immutability_triggers_and_fault_injection_atomicity() {
    let (_tmp, store, _eq, alice, bob) = setup_store();

    // Direct SQL mutation on immutable tables must fail.
    assert!(store.execute_raw_sql("UPDATE postings SET amount = 1;").is_err());
    assert!(store.execute_raw_sql("DELETE FROM postings;").is_err());
    assert!(store.execute_raw_sql("UPDATE audit_log SET actor = 'evil';").is_err());
    assert!(store.execute_raw_sql("DELETE FROM audit_log;").is_err());
    assert!(store.execute_raw_sql("DELETE FROM journal_entries;").is_err());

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
