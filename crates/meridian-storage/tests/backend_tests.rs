//! One behaviour for every backend: each case below runs against SQLite and, when
//! `MERIDIAN_TEST_POSTGRES_URL` names a server on which it may create databases, against PostgreSQL:
//! `cargo test -p meridian-storage --features postgres -- --include-ignored`.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::Ordering;

use chrono::Utc;
use common::*;
use meridian_core::{
    AccountType, CreateAccountRequest, CreateCurrencyRequest, DeliveryStatus, Direction,
    EntryStatus, FaultInjector, FaultPoint, FxQuote, JournalEntry, LedgerError, PostEntryRequest,
    PostEntryResult, RegisterWebhookRequest, verify_audit_chain,
};
use meridian_storage::{LedgerStore, Page, PageRequest};
use tokio::task::JoinSet;

macro_rules! for_each_backend {
    ($($case:ident,)*) => {
        mod sqlite {
            $(
                #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
                async fn $case() {
                    let tmp = tempfile::tempdir().unwrap();
                    let backend = super::Backend::Sqlite(tmp.path().join("ledger.db"));
                    super::$case(backend).await;
                }
            )*
        }

        #[cfg(feature = "postgres")]
        mod postgres {
            $(
                #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
                #[ignore = "requires MERIDIAN_TEST_POSTGRES_URL"]
                async fn $case() {
                    super::with_postgres(|url| super::$case(super::Backend::Postgres(url))).await;
                }
            )*
        }
    };
}

for_each_backend! {
    reads_return_what_was_written,
    every_change_is_audited_and_announced,
    inputs_are_checked,
    currency_codes_ignore_case,
    keys_are_required_and_replayed,
    retries_may_carry_new_versions,
    stale_versions_are_refused,
    captures_never_exceed_the_hold,
    captures_and_reversals_keep_the_original_details,
    balances_are_checked_per_entry,
    limits_apply_to_the_right_balance,
    frozen_accounts_only_get_holds_released,
    holds_expire_once,
    expiry_is_validated,
    pages_cover_every_list_exactly_once,
    lists_are_sorted_by_byte,
    delivery_updates_require_the_current_lease,
    abandoned_leases_count_as_attempts,
    dead_letters_can_be_replayed,
    disabled_webhooks_keep_their_queue,
    concurrent_posts_all_succeed,
    concurrent_requests_under_one_key_act_once,
    concurrent_spending_never_overdraws,
    capture_and_expiry_settle_a_hold_once,
    faults_never_apply_anything_twice,
    history_is_immutable,
}

async fn state(
    store: &LedgerStore,
) -> (Vec<meridian_core::Account>, Vec<JournalEntry>, usize, usize) {
    let s = store.read_snapshot().await.unwrap();
    (
        s.accounts,
        s.entries,
        s.audit_records.len(),
        s.outbox_events.len(),
    )
}

fn is_invalid<T>(result: Result<T, LedgerError>) -> bool {
    matches!(result, Err(LedgerError::InvalidInput(_)))
}

async fn reads_return_what_was_written(b: Backend) {
    let Ledger {
        store, alice, bob, ..
    } = setup(b.open().await).await;
    let created = store
        .create_account(&CreateAccountRequest {
            min_balance: Some(-5),
            max_balance: Some(500),
            allow_negative: true,
            metadata: BTreeMap::from([("k".to_string(), "v".to_string())]),
            ..account(" X ", AccountType::Expense, "EUR")
        })
        .await
        .unwrap();
    assert_eq!((created.code.as_str(), created.name.as_str()), ("X", "X"));
    assert!(created.id.starts_with("acct_"));
    assert_eq!(store.get_account(&created.id).await.unwrap(), created);
    assert_eq!(store.get_account_by_code("X").await.unwrap(), created);

    let mut request = transfer("k", &alice, &bob, 100);
    request.description = " spaced ".into();
    request.external_ref = Some("EXT".into());
    request.metadata = BTreeMap::from([("k".to_string(), "v".to_string())]);
    request.postings[0].memo = Some("memo".into());
    let posted = store.post_entry(&request).await.unwrap().entry;
    assert_eq!(posted.description, " spaced ");
    assert!(posted.id.starts_with("je_"));
    assert_eq!(store.get_entry(&posted.id).await.unwrap(), posted);
    let all = store.all_journal_entries_with_postings().await.unwrap();
    assert_eq!(all.last(), Some(&posted));
    assert_eq!(
        store.get_entry("nope").await.unwrap_err(),
        LedgerError::EntryNotFound("nope".into())
    );
}

async fn every_change_is_audited_and_announced(b: Backend) {
    let (clock, secs) = test_clock();
    let Ledger {
        store, alice, bob, ..
    } = setup(b.open_with(Some(clock), None).await).await;
    let hook = store
        .register_webhook(&webhook(&["entry.posted"]), false)
        .await
        .unwrap();
    store
        .set_webhook_active(&hook.id, false, "ops")
        .await
        .unwrap();
    store
        .set_webhook_active(&hook.id, true, "ops")
        .await
        .unwrap();
    // Repeating a currency or a webhook state changes nothing, so it is not audited.
    create_currency(&store, "USD").await;
    store
        .set_webhook_active(&hook.id, true, "ops")
        .await
        .unwrap();
    store.set_account_frozen(&bob, true, "ops").await.unwrap();
    let thawed = store.set_account_frozen(&bob, false, "ops").await.unwrap();

    let mut lapsing = hold("lapsing", &alice, &bob, 5);
    lapsing.expires_at = Some(at(60));
    let lapsing = store.post_entry(&lapsing).await.unwrap().entry;
    let mut held = Vec::new();
    for key in ["h1", "h2"] {
        let request = hold(key, &alice, &bob, 10);
        held.push(store.post_entry(&request).await.unwrap().entry);
    }
    let captured = store.capture_hold(&capture("c", &held[0].id, None)).await;
    let captured = captured.unwrap().entry;
    let voided = store
        .void_hold(&void("v", &held[1].id))
        .await
        .unwrap()
        .entry;
    let reversed = store.reverse_entry(&reverse("r", &captured.id)).await;
    let reversed = reversed.unwrap().entry;
    secs.store(60, Ordering::SeqCst);
    let expired = store.expire_hold(&lapsing.id).await.unwrap().unwrap();

    let audit = store.list_audit_records().await.unwrap();
    assert!(verify_audit_chain(&audit).valid);
    let types: Vec<_> = audit.iter().map(|r| r.event_type.as_str()).collect();
    assert_eq!(
        types,
        [
            "currency.created",
            "currency.created",
            "account.created",
            "account.created",
            "account.created",
            "entry.posted",
            "webhook.registered",
            "webhook.disabled",
            "webhook.enabled",
            "account.frozen",
            "account.unfrozen",
            "hold.created",
            "hold.created",
            "hold.created",
            "hold.captured",
            "hold.voided",
            "entry.reversed",
            "hold.expired",
        ]
    );
    // The payload is the whole changed object, but never a webhook secret.
    let payload = |i: usize| serde_json::from_str::<serde_json::Value>(&audit[i].payload_json);
    assert_eq!(payload(0).unwrap()["exponent"], 2);
    assert_eq!(payload(3).unwrap()["id"], alice);
    assert_eq!(payload(6).unwrap()["url"], hook.url);
    assert_eq!(payload(10).unwrap(), serde_json::to_value(&thawed).unwrap());
    assert!(
        audit[6..9]
            .iter()
            .all(|r| !r.payload_json.contains("secret"))
    );
    assert_eq!(
        (audit[7].actor.as_str(), audit[17].actor.as_str()),
        ("ops", "system")
    );

    let events = store.list_outbox_events().await.unwrap();
    let announced: Vec<_> = events
        .iter()
        .map(|e| {
            let entry: JournalEntry = serde_json::from_str(&e.payload_json).unwrap();
            assert_eq!(entry.id, e.aggregate_id);
            (e.event_type.as_str(), entry)
        })
        .skip(1)
        .collect();
    assert_eq!(
        announced,
        [
            ("hold.created", lapsing),
            ("hold.created", held[0].clone()),
            ("hold.created", held[1].clone()),
            ("hold.captured", captured),
            ("hold.voided", voided.clone()),
            ("entry.reversed", reversed),
            ("hold.expired", expired.clone()),
        ]
    );
    assert_eq!(voided.void_reason.as_deref(), Some("cancelled"));
    assert_eq!(expired.void_reason.as_deref(), Some("expired"));
}

async fn inputs_are_checked(b: Backend) {
    let Ledger {
        store, alice, bob, ..
    } = setup(b.open().await).await;
    let before = state(&store).await;

    let currency = |code: &str, exponent, name: &str| CreateCurrencyRequest {
        code: code.into(),
        exponent,
        name: name.into(),
    };
    for bad in [
        currency("GBP", 9, "Pound"),
        currency("GBP", 2, " "),
        currency("??", 2, "x"),
        currency("USD", 3, "again"),
    ] {
        assert!(is_invalid(store.create_currency(&bad).await), "{bad:?}");
    }

    let good = account("NEW", AccountType::Asset, "USD");
    for bad in [
        CreateAccountRequest {
            code: " ".into(),
            ..good.clone()
        },
        CreateAccountRequest {
            name: " ".into(),
            ..good.clone()
        },
        CreateAccountRequest {
            min_balance: Some(2),
            max_balance: Some(1),
            ..good.clone()
        },
    ] {
        assert!(is_invalid(store.create_account(&bad).await), "{bad:?}");
    }
    let duplicate = account(" ALICE-USD ", AccountType::Asset, "USD");
    assert_eq!(
        store.create_account(&duplicate).await.unwrap_err(),
        LedgerError::DuplicateAccountCode("ALICE-USD".into())
    );
    let unknown = account("NEW", AccountType::Asset, "GBP");
    assert_eq!(
        store.create_account(&unknown).await.unwrap_err(),
        LedgerError::CurrencyNotFound("GBP".into())
    );

    let good = transfer("k", &alice, &bob, 1);
    let blank = PostEntryRequest {
        description: " ".into(),
        ..good.clone()
    };
    assert!(is_invalid(store.post_entry(&blank).await));
    let one_leg = PostEntryRequest {
        postings: good.postings[..1].to_vec(),
        ..good.clone()
    };
    assert!(is_invalid(store.post_entry(&one_leg).await));
    let euros = entry(
        "eur",
        vec![
            leg(&alice, Direction::Credit, 1, "EUR"),
            leg(&bob, Direction::Debit, 1, "EUR"),
        ],
    );
    assert!(matches!(
        store.post_entry(&euros).await,
        Err(LedgerError::CurrencyMismatch { .. })
    ));
    assert_eq!(
        store
            .post_entry(&transfer("k", &alice, "nope", 1))
            .await
            .unwrap_err(),
        LedgerError::AccountNotFound("nope".into())
    );

    for (url, secret) in [
        ("ftp://example.com/x", "s"),
        ("https://", "s"),
        (" ", "s"),
        ("https://example.com", " "),
        ("http://127.0.0.1/x", "s"),
    ] {
        let request = RegisterWebhookRequest {
            url: url.into(),
            secret: secret.into(),
            event_types: vec![],
        };
        let result = store.register_webhook(&request, false).await;
        assert!(is_invalid(result), "{url:?} {secret:?}");
    }
    assert_eq!(state(&store).await, before);
    let internal = RegisterWebhookRequest {
        url: "http://127.0.0.1/x".into(),
        ..webhook(&[])
    };
    assert!(store.register_webhook(&internal, true).await.is_ok());
}

async fn currency_codes_ignore_case(b: Backend) {
    let Ledger {
        store, alice, bob, ..
    } = setup(b.open().await).await;
    let request = entry(
        "k",
        vec![
            leg(&alice, Direction::Credit, 7, "usd"),
            leg(&bob, Direction::Debit, 7, " Usd "),
        ],
    );
    let posted = store.post_entry(&request).await.unwrap().entry;
    assert!(posted.postings.iter().all(|p| p.currency == "USD"));
    assert_eq!(store.get_entry(&posted.id).await.unwrap(), posted);
}

async fn keys_are_required_and_replayed(b: Backend) {
    let Ledger {
        store, alice, bob, ..
    } = setup(b.open().await).await;
    let held = store.post_entry(&hold("h", &alice, &bob, 10)).await;
    let held = held.unwrap().entry.id;
    let posted = store.post_entry(&transfer("t", &alice, &bob, 10)).await;
    let posted = posted.unwrap().entry.id;
    let before = state(&store).await;
    assert!(is_invalid(
        store.post_entry(&transfer(" ", &alice, &bob, 1)).await
    ));
    assert!(is_invalid(
        store.capture_hold(&capture(" ", &held, None)).await
    ));
    assert!(is_invalid(store.void_hold(&void("", &held)).await));
    assert!(is_invalid(store.reverse_entry(&reverse("", &posted)).await));
    assert_eq!(state(&store).await, before);

    let request = transfer("k", &alice, &bob, 25);
    let first = store.post_entry(&request).await.unwrap();
    assert!(!first.idempotent_replay);
    // Neither the actor, the versions nor blanks around the key belong to what is asked for.
    let retry = PostEntryRequest {
        idempotency_key: " k ".into(),
        actor: "someone else".into(),
        expected_versions: BTreeMap::from([(alice.clone(), 1)]),
        ..request.clone()
    };
    let replay = store.post_entry(&retry).await.unwrap();
    assert_eq!(
        replay,
        PostEntryResult {
            idempotent_replay: true,
            ..first
        }
    );
    let altered = PostEntryRequest {
        external_ref: Some("x".into()),
        ..request
    };
    assert_eq!(
        store.post_entry(&altered).await.unwrap_err(),
        LedgerError::IdempotencyConflict {
            key: "k".into(),
            scope: "post_entry".into()
        }
    );
    // The same key may be used once for each kind of operation.
    assert!(store.capture_hold(&capture("k", &held, None)).await.is_ok());
    assert!(store.reverse_entry(&reverse("k", &posted)).await.is_ok());
    assert_eq!(balances(&store, &bob).await, (35, 0, 0));
}

async fn retries_may_carry_new_versions(b: Backend) {
    let Ledger {
        store, alice, bob, ..
    } = setup(b.open().await).await;
    let mut targets = Vec::new();
    for key in ["h1", "h2"] {
        let request = hold(key, &alice, &bob, 10);
        targets.push(store.post_entry(&request).await.unwrap().entry.id);
    }
    let posted = store.post_entry(&transfer("t", &alice, &bob, 10)).await;
    targets.push(posted.unwrap().entry.id);

    for (i, target) in targets.iter().enumerate() {
        let call = async |key: &str, version: Option<u64>, altered: bool| {
            let expected_versions = version.map(|v| (alice.clone(), v)).into_iter().collect();
            match i {
                0 => {
                    let mut req = capture(key, target, altered.then_some(1));
                    req.expected_versions = expected_versions;
                    store.capture_hold(&req).await
                }
                1 => {
                    let mut req = void(key, target);
                    req.expected_versions = expected_versions;
                    req.reason.push_str(if altered { "!" } else { "" });
                    store.void_hold(&req).await
                }
                _ => {
                    let mut req = reverse(key, target);
                    req.expected_versions = expected_versions;
                    req.reason.push_str(if altered { "!" } else { "" });
                    store.reverse_entry(&req).await
                }
            }
        };
        let version = store.get_account(&alice).await.unwrap().version;
        // A stale version changes nothing and does not use up the key.
        let before = state(&store).await;
        let err = call("k", Some(version - 1), false).await.unwrap_err();
        assert!(matches!(err, LedgerError::VersionConflict { .. }), "{err}");
        assert_eq!(state(&store).await, before);

        let first = call("k", Some(version), false).await.unwrap();
        assert_eq!(first.account_versions[&alice], version + 1);
        let after = state(&store).await;
        for retry in [Some(version), Some(version + 1), Some(1), None] {
            let replay = call("k", retry, false).await.unwrap();
            assert!(replay.idempotent_replay);
            assert_eq!(replay.entry, first.entry);
            assert_eq!(replay.account_versions, first.account_versions);
        }
        let err = call("k", None, true).await.unwrap_err();
        assert!(
            matches!(err, LedgerError::IdempotencyConflict { .. }),
            "{err}"
        );
        let err = call("other", None, false).await.unwrap_err();
        assert!(
            matches!(
                err,
                LedgerError::InvalidHoldState { .. } | LedgerError::AlreadyReversed(_)
            ),
            "{err}"
        );
        assert_eq!(state(&store).await, after);
    }
}

async fn stale_versions_are_refused(b: Backend) {
    let Ledger {
        store,
        equity,
        alice,
        bob,
    } = setup(b.open().await).await;
    let version = store.get_account(&alice).await.unwrap().version;
    let mut request = transfer("k", &alice, &bob, 100);
    // Also for an account the entry does not touch.
    for (id, expected) in [(&alice, version + 1), (&equity, 99)] {
        request.expected_versions = BTreeMap::from([(id.clone(), expected)]);
        assert_eq!(
            store.post_entry(&request).await.unwrap_err(),
            LedgerError::VersionConflict {
                account_id: id.clone(),
                expected,
                actual: store.get_account(id).await.unwrap().version,
            }
        );
    }
    request.expected_versions = BTreeMap::from([("nope".to_string(), 1)]);
    assert!(matches!(
        store.post_entry(&request).await,
        Err(LedgerError::AccountNotFound(_))
    ));

    request.expected_versions = BTreeMap::from([(alice.clone(), version)]);
    let versions = store.post_entry(&request).await.unwrap().account_versions;
    assert_eq!(versions.len(), 2);
    for (id, version) in versions {
        assert_eq!(store.get_account(&id).await.unwrap().version, version);
    }
}

/// $10.00 from Alice to `EUR` as a hold with four legs and a quote.
async fn hold_fx(ledger: &Ledger) -> JournalEntry {
    let Ledger { store, alice, .. } = ledger;
    let fx_usd = open_account(store, "FX-USD", AccountType::Asset, "USD", true).await;
    let fx_eur = open_account(store, "FX-EUR", AccountType::Asset, "EUR", true).await;
    let carol = open_account(store, "CAROL-EUR", AccountType::Asset, "EUR", false).await;
    let request = PostEntryRequest {
        pending: true,
        external_ref: Some("EXT-1".into()),
        metadata: BTreeMap::from([("order".to_string(), "7".to_string())]),
        fx_quote: Some(FxQuote {
            base_currency: "USD".into(),
            quote_currency: "EUR".into(),
            rate_numerator: 92,
            rate_denominator: 100,
            clearing_account_codes: vec!["FX-USD".into(), "FX-EUR".into()],
        }),
        ..entry(
            "fx",
            vec![
                leg(alice, Direction::Credit, 1_000, "USD"),
                leg(&fx_usd, Direction::Debit, 1_000, "USD"),
                leg(&fx_eur, Direction::Credit, 920, "EUR"),
                leg(&carol, Direction::Debit, 920, "EUR"),
            ],
        )
    };
    store.post_entry(&request).await.unwrap().entry
}

async fn captures_never_exceed_the_hold(b: Backend) {
    let ledger = setup(b.open().await).await;
    let Ledger {
        store, alice, bob, ..
    } = &ledger;
    let held = store.post_entry(&hold("h", alice, bob, 100)).await.unwrap();
    let id = held.entry.id;
    let before = state(store).await;
    for requested in [101, 5_000, 0, -1] {
        assert_eq!(
            store
                .capture_hold(&capture("c", &id, Some(requested)))
                .await
                .unwrap_err(),
            LedgerError::InvalidCaptureAmount {
                entry_id: id.clone(),
                requested,
                original: 100
            }
        );
    }
    assert_eq!(state(store).await, before);
    let part = store.capture_hold(&capture("c", &id, Some(60))).await;
    let part = part.unwrap().entry;
    assert_eq!(
        part.postings[0].memo.as_deref(),
        Some(format!("partial capture of {id}").as_str())
    );
    assert_eq!(balances(store, alice).await, (9_940, 0, 0));
    assert_eq!(balances(store, bob).await, (60, 0, 0));
    assert_eq!(
        store.get_entry(&id).await.unwrap().settled_entry_id,
        Some(part.id)
    );
    assert!(matches!(
        store.capture_hold(&capture("again", &id, Some(40))).await,
        Err(LedgerError::InvalidHoldState { .. })
    ));

    // One amount has no meaning for two currencies, so such a hold is captured whole or not at all.
    let fx = hold_fx(&ledger).await;
    let before = state(store).await;
    assert!(is_invalid(
        store.capture_hold(&capture("fx", &fx.id, Some(500))).await
    ));
    assert_eq!(state(store).await, before);
    let whole = store.capture_hold(&capture("fx", &fx.id, None)).await;
    let amounts: Vec<_> = whole
        .unwrap()
        .entry
        .postings
        .into_iter()
        .map(|p| (p.currency, p.amount))
        .collect();
    let expected = [("USD", 1_000), ("USD", 1_000), ("EUR", 920), ("EUR", 920)];
    assert_eq!(amounts, expected.map(|(c, a)| (c.to_string(), a)));

    let mut three = hold("three", alice, bob, 10);
    three.postings[1].amount = 4;
    three.postings.push(leg(bob, Direction::Debit, 6, "USD"));
    let three = store.post_entry(&three).await.unwrap().entry.id;
    assert!(is_invalid(
        store.capture_hold(&capture("3", &three, Some(5))).await
    ));
}

async fn captures_and_reversals_keep_the_original_details(b: Backend) {
    let ledger = setup(b.open().await).await;
    let store = &ledger.store;
    let held = hold_fx(&ledger).await;
    let captured = store.capture_hold(&capture("c", &held.id, None)).await;
    let captured = captured.unwrap().entry;
    assert_eq!(captured.description, format!("Capture of hold {}", held.id));
    assert_eq!(captured.external_ref, held.external_ref);
    assert_eq!(captured.fx_quote, held.fx_quote);
    let mut metadata = held.metadata.clone();
    metadata.insert("settled_hold_id".into(), held.id.clone());
    assert_eq!(captured.metadata, metadata);

    let reversed = store.reverse_entry(&reverse("r", &captured.id)).await;
    let reversed = reversed.unwrap().entry;
    assert_eq!(
        reversed.description,
        format!("Reversal of {}: refund", captured.id)
    );
    assert_eq!(reversed.external_ref, held.external_ref);
    assert_eq!(reversed.fx_quote, held.fx_quote);
    assert_eq!(reversed.reverses_entry_id.as_ref(), Some(&captured.id));
    assert_eq!(reversed.metadata["reversal_reason"], "refund");
    for (r, p) in reversed.postings.iter().zip(&captured.postings) {
        assert_eq!((r.direction, r.amount), (p.direction.opposite(), p.amount));
        assert_eq!(r.memo, Some(format!("reversal of {}", p.id)));
    }
    assert_eq!(store.get_entry(&reversed.id).await.unwrap(), reversed);
}

async fn balances_are_checked_per_entry(b: Backend) {
    let Ledger {
        store, alice, bob, ..
    } = setup(b.open().await).await;
    // Bob has nothing: the credit alone would overdraw him, the entry as a whole does not.
    let mut through = transfer("through", &alice, &bob, 50);
    through
        .postings
        .insert(0, leg(&bob, Direction::Credit, 50, "USD"));
    through
        .postings
        .push(leg(&alice, Direction::Debit, 50, "USD"));
    let versions = store.post_entry(&through).await.unwrap().account_versions;
    assert_eq!(balances(&store, &bob).await, (0, 0, 0));
    // However many legs an account has, an entry raises its version once.
    assert_eq!(versions[&bob], 2);

    let mut split = transfer("split", &alice, &bob, 6_000);
    split.postings.extend(split.postings.clone());
    assert_eq!(
        store.post_entry(&split).await.unwrap_err(),
        LedgerError::InsufficientFunds {
            account_id: alice,
            currency: "USD".into(),
            available: 10_000,
            required: 12_000
        }
    );
}

async fn limits_apply_to_the_right_balance(b: Backend) {
    let Ledger { store, alice, .. } = setup(b.open().await).await;
    let capped = CreateAccountRequest {
        max_balance: Some(100),
        ..account("CAPPED", AccountType::Asset, "USD")
    };
    let capped = store.create_account(&capped).await.unwrap().id;
    let floor = CreateAccountRequest {
        min_balance: Some(-20),
        allow_negative: true,
        ..account("FLOOR", AccountType::Asset, "USD")
    };
    let floor = store.create_account(&floor).await.unwrap().id;

    // The maximum is about posted money: reservations do not count until captured.
    let first = store.post_entry(&hold("h1", &alice, &capped, 80)).await;
    let second = store.post_entry(&hold("h2", &alice, &capped, 80)).await;
    let (first, second) = (first.unwrap().entry.id, second.unwrap().entry.id);
    store
        .capture_hold(&capture("c1", &first, None))
        .await
        .unwrap();
    assert_eq!(
        store
            .capture_hold(&capture("c2", &second, None))
            .await
            .unwrap_err(),
        LedgerError::BalanceLimitExceeded {
            account_id: capped.clone(),
            currency: "USD".into(),
            projected: 160,
            limit: 100
        }
    );
    assert_eq!(balances(&store, &capped).await, (80, 80, 0));

    // The minimum is about available money, which reservations reduce.
    let request = hold("h3", &floor, &alice, 15);
    store.post_entry(&request).await.unwrap();
    assert_eq!(
        store
            .post_entry(&transfer("t", &floor, &alice, 6))
            .await
            .unwrap_err(),
        LedgerError::BalanceLimitExceeded {
            account_id: floor,
            currency: "USD".into(),
            projected: -21,
            limit: -20
        }
    );
}

async fn frozen_accounts_only_get_holds_released(b: Backend) {
    let Ledger {
        store, alice, bob, ..
    } = setup(b.open().await).await;
    let posted = store.post_entry(&transfer("t", &alice, &bob, 10)).await;
    let posted = posted.unwrap().entry.id;
    let held = store.post_entry(&hold("h", &alice, &bob, 10)).await;
    let held = held.unwrap().entry.id;
    let frozen = store.set_account_frozen(&alice, true, "ops").await.unwrap();
    assert!(frozen.frozen);
    let refused = LedgerError::AccountFrozen(alice.clone());
    let err = store.post_entry(&transfer("t2", &alice, &bob, 1)).await;
    assert_eq!(err.unwrap_err(), refused);
    let err = store.capture_hold(&capture("c", &held, None)).await;
    assert_eq!(err.unwrap_err(), refused);
    let err = store.reverse_entry(&reverse("r", &posted)).await;
    assert_eq!(err.unwrap_err(), refused);
    store.void_hold(&void("v", &held)).await.unwrap();
    assert_eq!(balances(&store, &alice).await, (9_990, 0, 0));
    assert_eq!(
        store
            .set_account_frozen("nope", true, "ops")
            .await
            .unwrap_err(),
        LedgerError::AccountNotFound("nope".into())
    );
}

async fn holds_expire_once(b: Backend) {
    let (clock, secs) = test_clock();
    let Ledger {
        store, alice, bob, ..
    } = setup(b.open_with(Some(clock.clone()), None).await).await;
    let request = PostEntryRequest {
        expires_at: Some(at(60)),
        ..hold("h", &alice, &bob, 1_000)
    };
    let held = store.post_entry(&request).await.unwrap().entry;
    let forever = store.post_entry(&hold("f", &alice, &bob, 500)).await;
    let forever = forever.unwrap().entry;
    assert_eq!(held.expires_at, Some(at(60)));

    secs.store(59, Ordering::SeqCst);
    assert!(store.due_hold_ids().await.unwrap().is_empty());
    assert_eq!(store.expire_hold(&held.id).await.unwrap(), None);
    secs.store(60, Ordering::SeqCst);
    let store = b.open_with(Some(clock), None).await;
    let refused = LedgerError::HoldExpired {
        entry_id: held.id.clone(),
        expires_at: at(60),
    };
    let late = capture("c", &held.id, None);
    assert_eq!(store.capture_hold(&late).await.unwrap_err(), refused);
    assert_eq!(balances(&store, &alice).await, (10_000, 0, 1_500));
    assert_eq!(
        store.due_hold_ids().await.unwrap(),
        std::slice::from_ref(&held.id)
    );

    // Frozen accounts still get their funds back.
    store.set_account_frozen(&alice, true, "ops").await.unwrap();
    let expired = store.expire_hold(&held.id).await.unwrap().unwrap();
    assert_eq!(expired.status, EntryStatus::Voided);
    assert_eq!(store.get_entry(&held.id).await.unwrap(), expired);
    assert_eq!(store.expire_hold(&held.id).await.unwrap(), None);
    assert_eq!(store.expire_hold(&forever.id).await.unwrap(), None);
    assert_eq!(balances(&store, &alice).await, (10_000, 0, 500));
    assert_eq!(balances(&store, &bob).await, (0, 500, 0));
    let open = store.open_holds_page(&PageRequest::default()).await;
    assert_eq!(open.unwrap().items, [forever]);

    // Late retries: creating returns the original hold, capturing is still refused.
    let replay = store.post_entry(&request).await.unwrap();
    assert!(replay.idempotent_replay);
    assert_eq!(replay.entry, held);
    assert_eq!(store.capture_hold(&late).await.unwrap_err(), refused);
}

async fn expiry_is_validated(b: Backend) {
    let (clock, _secs) = test_clock();
    let Ledger {
        store, alice, bob, ..
    } = setup(b.open_with(Some(clock), None).await).await;
    let mut on_posted = transfer("posted", &alice, &bob, 1);
    on_posted.expires_at = Some(at(60));
    assert!(is_invalid(store.post_entry(&on_posted).await));
    for secs in [0, -60, 300_000_000_000] {
        let mut request = hold("h", &alice, &bob, 1);
        request.expires_at = Some(at(secs));
        assert!(is_invalid(store.post_entry(&request).await), "{secs}");
    }
    assert_eq!(balances(&store, &alice).await, (10_000, 0, 0));
}

/// Reads a list whole and in pages of several sizes, and checks that the pages join up to it.
async fn check_pages<T: PartialEq + std::fmt::Debug>(
    min_len: usize,
    fetch: impl AsyncFn(&PageRequest) -> Result<Page<T>, LedgerError>,
) {
    let all = fetch(&PageRequest::default()).await.unwrap();
    assert_eq!(all.next, None);
    assert!(all.items.len() >= min_len, "only {} items", all.items.len());
    for limit in [1, 2, all.items.len() as u32, 1_000] {
        let mut request = PageRequest {
            limit: Some(limit),
            after: None,
        };
        let mut joined = Vec::new();
        loop {
            let page = fetch(&request).await.unwrap();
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
        assert!(is_invalid(fetch(&PageRequest { limit, after }).await));
    }
}

async fn pages_cover_every_list_exactly_once(b: Backend) {
    // A clock that stands still gives all entries one timestamp, so only ids tell them apart.
    let (clock, _secs) = test_clock();
    let Ledger {
        store, alice, bob, ..
    } = setup(b.open_with(Some(clock), None).await).await;
    for _ in 0..2 {
        store.register_webhook(&webhook(&[]), false).await.unwrap();
    }
    for i in 0..6 {
        let mut request = transfer(&format!("p{i}"), &alice, &bob, 1);
        request.pending = i % 2 == 0;
        store.post_entry(&request).await.unwrap();
    }
    check_pages(2, async |p| store.currencies_page(p).await).await;
    check_pages(3, async |p| store.accounts_page(p).await).await;
    check_pages(6, async |p| store.account_postings_page(&bob, p).await).await;
    check_pages(3, async |p| store.open_holds_page(p).await).await;
    check_pages(10, async |p| store.audit_records_page(p).await).await;
    check_pages(2, async |p| store.webhooks_page(p).await).await;
    check_pages(12, async |p| store.deliveries_page(None, p).await).await;
    let pending = Some(DeliveryStatus::Pending);
    check_pages(12, async |p| store.deliveries_page(pending, p).await).await;
    let delivered = store.list_deliveries(Some(DeliveryStatus::Delivered)).await;
    assert!(delivered.unwrap().is_empty());
}

async fn lists_are_sorted_by_byte(b: Backend) {
    let store = b.open().await;
    create_currency(&store, "USD").await;
    for code in ["b", "a-1", "A2", "a1", "B", "_x", "é"] {
        open_account(&store, code, AccountType::Asset, "USD", false).await;
    }
    let codes: Vec<_> = store
        .list_accounts()
        .await
        .unwrap()
        .into_iter()
        .map(|a| a.code)
        .collect();
    assert_eq!(codes, ["A2", "B", "_x", "a-1", "a1", "b", "é"]);
    check_pages(7, async |p| store.accounts_page(p).await).await;
}

fn is_state_error<T>(result: Result<T, LedgerError>) -> bool {
    matches!(result, Err(LedgerError::InvalidDeliveryState { .. }))
}

async fn only_delivery(store: &LedgerStore) -> meridian_core::WebhookDelivery {
    let mut all = store.list_deliveries(None).await.unwrap();
    assert_eq!(all.len(), 1);
    all.remove(0)
}

async fn delivery_updates_require_the_current_lease(b: Backend) {
    let Ledger {
        store, alice, bob, ..
    } = setup(b.open().await).await;
    let hook = store.register_webhook(&webhook(&["*"]), false).await;
    let hook = hook.unwrap().id;
    let request = transfer("k", &alice, &bob, 1);
    store.post_entry(&request).await.unwrap();
    let now = Utc::now();

    assert_eq!(
        store.endpoints_with_due_deliveries().await.unwrap(),
        std::slice::from_ref(&hook)
    );
    let first = store.lease_due_deliveries("w1", &hook, 5, 30).await;
    let first = first.unwrap().remove(0);
    assert_eq!(first, only_delivery(&store).await);
    assert_eq!(
        (first.status, first.attempts),
        (DeliveryStatus::InFlight, 1)
    );
    let id = first.id.as_str();
    assert!(
        store
            .endpoints_with_due_deliveries()
            .await
            .unwrap()
            .is_empty()
    );
    let nothing = store.lease_due_deliveries("w2", &hook, 5, 30).await;
    assert!(nothing.unwrap().is_empty());
    assert!(is_state_error(
        store.mark_delivery_succeeded(id, "w2", 1, 200).await
    ));
    assert!(is_state_error(store.replay_dead_letter(id).await));

    // The lease runs out and the same worker name takes a second one; the first is now stale.
    store.force_expire_in_flight_leases().await.unwrap();
    assert_eq!(
        store.endpoints_with_due_deliveries().await.unwrap(),
        std::slice::from_ref(&hook)
    );
    let second = store.lease_due_deliveries("w1", &hook, 5, 30).await;
    assert_eq!(second.unwrap()[0].attempts, 2);
    let late = store.mark_delivery_failed(id, "w1", 1, None, "late", now, true);
    assert!(is_state_error(late.await));
    assert_eq!(only_delivery(&store).await.status, DeliveryStatus::InFlight);
    store
        .mark_delivery_succeeded(id, "w1", 2, 204)
        .await
        .unwrap();

    // Nothing may reopen a delivered webhook.
    let late = store.mark_delivery_failed(id, "w1", 2, None, "late", now, false);
    assert!(is_state_error(late.await));
    assert!(is_state_error(store.replay_dead_letter(id).await));
    let done = only_delivery(&store).await;
    assert_eq!((done.status, done.attempts), (DeliveryStatus::Delivered, 2));
    assert_eq!((done.last_http_status, done.last_error), (Some(204), None));
    let unknown = LedgerError::DeliveryNotFound("nope".into());
    assert_eq!(store.replay_dead_letter("nope").await.unwrap_err(), unknown);
    let err = store.mark_delivery_succeeded("nope", "w1", 1, 200).await;
    assert_eq!(err.unwrap_err(), unknown);
}

async fn abandoned_leases_count_as_attempts(b: Backend) {
    let Ledger {
        store, alice, bob, ..
    } = setup(b.open().await).await;
    let hook = store
        .register_webhook(&webhook(&[]), false)
        .await
        .unwrap()
        .id;
    let request = transfer("k", &alice, &bob, 1);
    store.post_entry(&request).await.unwrap();
    for attempt in 1..=3 {
        let leased = store.lease_due_deliveries("w", &hook, 5, 30).await.unwrap();
        assert_eq!(leased[0].attempts, attempt);
        assert_eq!(store.reclaim_stale_leases().await.unwrap(), 0);
        store.force_expire_in_flight_leases().await.unwrap();
        assert_eq!(store.reclaim_stale_leases().await.unwrap(), 1);
        let d = only_delivery(&store).await;
        assert_eq!((d.status, d.attempts), (DeliveryStatus::Pending, attempt));
        assert_eq!((d.locked_by, d.locked_until), (None, None));
    }
}

async fn dead_letters_can_be_replayed(b: Backend) {
    let Ledger {
        store, alice, bob, ..
    } = setup(b.open().await).await;
    let hook = store
        .register_webhook(&webhook(&[]), false)
        .await
        .unwrap()
        .id;
    let request = transfer("k", &alice, &bob, 1);
    store.post_entry(&request).await.unwrap();
    let max = only_delivery(&store).await.max_attempts;
    // As if it had been queued by a build that gave up sooner.
    raw_sql(&store, "UPDATE webhook_deliveries SET max_attempts = 1;")
        .await
        .unwrap();
    let id = store
        .lease_due_deliveries("w", &hook, 1, 30)
        .await
        .unwrap()
        .remove(0)
        .id;
    let next = Utc::now();
    store
        .mark_delivery_failed(&id, "w", 1, Some(500), "boom", next, true)
        .await
        .unwrap();
    let dead = only_delivery(&store).await;
    assert_eq!(dead.status, DeliveryStatus::DeadLetter);
    assert_eq!(
        (dead.last_http_status, dead.next_attempt_at),
        (Some(500), next)
    );
    assert!(
        store
            .endpoints_with_due_deliveries()
            .await
            .unwrap()
            .is_empty()
    );

    let replayed = store.replay_dead_letter(&id).await.unwrap();
    assert_eq!(replayed, only_delivery(&store).await);
    assert_eq!(replayed.status, DeliveryStatus::Pending);
    assert_eq!((replayed.attempts, replayed.max_attempts), (0, max));
    assert_eq!(replayed.last_error, None);
    // A failure that may be retried waits until its next attempt is due.
    store.lease_due_deliveries("w", &hook, 1, 30).await.unwrap();
    let later = Utc::now() + chrono::Duration::hours(1);
    store
        .mark_delivery_failed(&id, "w", 1, None, "boom", later, false)
        .await
        .unwrap();
    assert_eq!(only_delivery(&store).await.status, DeliveryStatus::Pending);
    assert!(
        store
            .endpoints_with_due_deliveries()
            .await
            .unwrap()
            .is_empty()
    );
}

async fn disabled_webhooks_keep_their_queue(b: Backend) {
    let Ledger {
        store, alice, bob, ..
    } = setup(b.open().await).await;
    let hook = store
        .register_webhook(&webhook(&[]), false)
        .await
        .unwrap()
        .id;
    let other = webhook(&["hold.expired"]);
    store.register_webhook(&other, false).await.unwrap();
    let post = async |key: &str| {
        let request = transfer(key, &alice, &bob, 1);
        store.post_entry(&request).await.unwrap();
    };
    post("queued").await;
    let disabled = store.set_webhook_active(&hook, false, "ops").await.unwrap();
    assert!(!disabled.active);
    post("while-disabled").await;
    assert!(
        store
            .endpoints_with_due_deliveries()
            .await
            .unwrap()
            .is_empty()
    );
    let leased = store.lease_due_deliveries("w", &hook, 10, 30).await;
    assert!(leased.unwrap().is_empty());
    store.set_webhook_active(&hook, true, "ops").await.unwrap();
    post("after").await;
    let sent: Vec<_> = store
        .lease_due_deliveries("w", &hook, 10, 30)
        .await
        .unwrap()
        .into_iter()
        .map(|d| {
            let entry: JournalEntry = serde_json::from_str(&d.payload_json).unwrap();
            entry.description
        })
        .collect();
    assert_eq!(sent, ["queued", "after"]);
    assert_eq!(
        store
            .set_webhook_active("nope", false, "ops")
            .await
            .unwrap_err(),
        LedgerError::WebhookNotFound("nope".into())
    );
}

async fn concurrent_posts_all_succeed(b: Backend) {
    let Ledger { store, equity, .. } = setup(b.open().await).await;
    let mut accounts = Vec::new();
    for i in 0..8 {
        let code = format!("C{i}");
        accounts.push(open_account(&store, &code, AccountType::Asset, "USD", true).await);
    }
    let mut tasks = JoinSet::new();
    for i in 0..40 {
        // Half the posts share the equity account; the others cross in both directions.
        let (from, to) = match i % 4 {
            0 | 1 => (equity.clone(), accounts[i % 8].clone()),
            2 => (accounts[0].clone(), accounts[1].clone()),
            _ => (accounts[1].clone(), accounts[0].clone()),
        };
        let store = store.clone();
        tasks.spawn(async move {
            store
                .post_entry(&transfer(&format!("p{i}"), &from, &to, 10))
                .await
        });
    }
    let results: Result<Vec<_>, _> = tasks.join_all().await.into_iter().collect();
    assert_eq!(count_posted(&results.unwrap()), (40, 0));
    let audit = store.list_audit_records().await.unwrap();
    assert!(verify_audit_chain(&audit).valid);
    assert_eq!(balances(&store, &equity).await, (10_200, 0, 0));
}

async fn concurrent_requests_under_one_key_act_once(b: Backend) {
    let Ledger {
        store, alice, bob, ..
    } = setup(b.open().await).await;
    let held = store.post_entry(&hold("h", &alice, &bob, 100)).await;
    let held = held.unwrap().entry.id;
    let voided = store.post_entry(&hold("h2", &alice, &bob, 100)).await;
    let voided = voided.unwrap().entry.id;
    let posted = store.post_entry(&transfer("t", &alice, &bob, 100)).await;
    let posted = posted.unwrap().entry.id;
    for operation in 0..4 {
        let mut tasks = JoinSet::new();
        for _ in 0..8 {
            let (store, alice, bob) = (store.clone(), alice.clone(), bob.clone());
            let (held, voided, posted) = (held.clone(), voided.clone(), posted.clone());
            tasks.spawn(async move {
                match operation {
                    0 => store.post_entry(&transfer("same", &alice, &bob, 7)).await,
                    1 => store.capture_hold(&capture("same", &held, None)).await,
                    2 => store.void_hold(&void("same", &voided)).await,
                    _ => store.reverse_entry(&reverse("same", &posted)).await,
                }
            });
        }
        let results: Result<Vec<_>, _> = tasks.join_all().await.into_iter().collect();
        let results = results.unwrap();
        assert_eq!(count_posted(&results), (1, 7), "operation {operation}");
        assert!(results.iter().all(|r| r.entry == results[0].entry));
    }
    assert_eq!(balances(&store, &bob).await, (107, 0, 0));
}

async fn concurrent_spending_never_overdraws(b: Backend) {
    let Ledger {
        store, alice, bob, ..
    } = setup(b.open().await).await;
    let mut tasks = JoinSet::new();
    for i in 0..16 {
        let (store, alice, bob) = (store.clone(), alice.clone(), bob.clone());
        tasks.spawn(async move {
            store
                .post_entry(&transfer(&format!("s{i}"), &alice, &bob, 1_000))
                .await
        });
    }
    let mut posted = 0;
    for result in tasks.join_all().await {
        match result {
            Ok(_) => posted += 1,
            Err(LedgerError::InsufficientFunds { .. }) => {}
            Err(other) => panic!("unexpected error: {other}"),
        }
    }
    assert_eq!(posted, 10);
    assert_eq!(balances(&store, &alice).await, (0, 0, 0));
    assert_eq!(balances(&store, &bob).await, (10_000, 0, 0));
}

async fn capture_and_expiry_settle_a_hold_once(b: Backend) {
    let (clock, secs) = test_clock();
    let Ledger {
        store, alice, bob, ..
    } = setup(b.open_with(Some(clock), None).await).await;
    let mut captured = 0;
    for round in 0..8 {
        secs.store(0, Ordering::SeqCst);
        let request = PostEntryRequest {
            expires_at: Some(at(60)),
            ..hold(&format!("h{round}"), &alice, &bob, 100)
        };
        let id = store.post_entry(&request).await.unwrap().entry.id;
        let mut tasks = JoinSet::new();
        for i in 0..3 {
            let (capturing, hold_id) = (store.clone(), id.clone());
            tasks.spawn(async move {
                let request = capture(&format!("c{round}-{i}"), &hold_id, None);
                match capturing.capture_hold(&request).await {
                    Ok(_) => (1, 0),
                    Err(LedgerError::HoldExpired { .. } | LedgerError::InvalidHoldState { .. }) => {
                        (0, 0)
                    }
                    Err(other) => panic!("unexpected error: {other}"),
                }
            });
            let (expiring, hold_id) = (store.clone(), id.clone());
            tasks.spawn(async move {
                let expired = loop {
                    let expired = expiring.expire_hold(&hold_id).await.unwrap();
                    let status = expiring.get_entry(&hold_id).await.unwrap().status;
                    if expired.is_some() || status != EntryStatus::Pending {
                        break expired;
                    }
                };
                (0, usize::from(expired.is_some()))
            });
        }
        tokio::time::sleep(std::time::Duration::from_millis(round % 4 * 3)).await;
        secs.store(60, Ordering::SeqCst);
        let wins = tasks.join_all().await;
        let captures: usize = wins.iter().map(|w| w.0).sum();
        let expiries: usize = wins.iter().map(|w| w.1).sum();
        assert_eq!(captures + expiries, 1, "round {round}");
        captured += captures as i64;
        assert_eq!(
            balances(&store, &alice).await,
            (10_000 - 100 * captured, 0, 0)
        );
    }
}

async fn faults_never_apply_anything_twice(b: Backend) {
    let injector = Arc::new(FaultInjector::new_seeded(7));
    let Ledger {
        store, alice, bob, ..
    } = setup(b.open_with(None, Some(injector.clone())).await).await;
    let request = transfer("k", &alice, &bob, 1_000);
    let before = state(&store).await;
    injector.inject_once(FaultPoint::BeforeCommit);
    assert!(matches!(
        store.post_entry(&request).await,
        Err(LedgerError::FaultInjected(_))
    ));
    assert_eq!(state(&store).await, before);

    // Contention is retried; the response is then lost after the commit.
    injector.inject_n_times(FaultPoint::SqlBusyContention, 3);
    injector.inject_once(FaultPoint::AfterCommitBeforeResponse);
    assert!(matches!(
        store.post_entry(&request).await,
        Err(LedgerError::FaultInjected(_))
    ));
    assert_eq!(injector.trigger_count(FaultPoint::SqlBusyContention), 3);
    let after = state(&store).await;
    assert_eq!((after.2, after.3), (before.2 + 1, before.3 + 1));
    assert!(store.post_entry(&request).await.unwrap().idempotent_replay);
    assert_eq!(state(&store).await, after);
    assert_eq!(balances(&store, &bob).await, (1_000, 0, 0));

    // Endless contention ends in an error, not in an endless loop.
    injector.inject_with_probability(FaultPoint::SqlBusyContention, 1.0);
    let err = store.post_entry(&transfer("k2", &alice, &bob, 1)).await;
    assert!(matches!(err, Err(LedgerError::SerializationFailure(_))));
    injector.clear();

    injector.inject_once(FaultPoint::OccVersionBump);
    let mut versioned = transfer("k3", &alice, &bob, 1);
    let version = store.get_account(&alice).await.unwrap().version;
    versioned.expected_versions = BTreeMap::from([(alice.clone(), version)]);
    assert!(matches!(
        store.post_entry(&versioned).await,
        Err(LedgerError::VersionConflict { .. })
    ));
    assert!(store.post_entry(&versioned).await.is_ok());
}

async fn history_is_immutable(b: Backend) {
    let Ledger {
        store, alice, bob, ..
    } = setup(b.open().await).await;
    let held = store.post_entry(&hold("h", &alice, &bob, 10)).await;
    store
        .void_hold(&void("v", &held.unwrap().entry.id))
        .await
        .unwrap();
    for sql in [
        "UPDATE postings SET amount = 1;",
        "DELETE FROM postings;",
        "UPDATE audit_log SET actor = 'evil';",
        "DELETE FROM audit_log;",
        "DELETE FROM journal_entries;",
        "UPDATE journal_entries SET void_reason = 'x';",
        "UPDATE journal_entries SET expires_at = 'x';",
    ] {
        assert!(raw_sql(&store, sql).await.is_err(), "{sql}");
    }
}
