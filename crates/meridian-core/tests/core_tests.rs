#![allow(clippy::unwrap_used, clippy::expect_used)]

use chrono::Utc;
use meridian_core::{
    AuditRecord, Direction, GENESIS_HASH, LedgerError, PostingInput, canonical_request_hash,
    check_webhook_target, compute_audit_hash, sign_webhook_payload, validate_postings_balanced,
    validate_webhook_url, verify_audit_chain, verify_webhook_signature,
};
use serde_json::json;

#[test]
fn balanced_single_and_multi_currency() {
    let single = vec![
        PostingInput {
            account_id: "a".into(),
            direction: Direction::Debit,
            amount: 500,
            currency: "usd".into(),
            memo: None,
        },
        PostingInput {
            account_id: "b".into(),
            direction: Direction::Credit,
            amount: 500,
            currency: "USD".into(),
            memo: None,
        },
    ];
    let map = validate_postings_balanced(&single).unwrap();
    assert_eq!(map.get("USD"), Some(&500));

    let multi = vec![
        PostingInput {
            account_id: "a".into(),
            direction: Direction::Credit,
            amount: 1000,
            currency: "USD".into(),
            memo: None,
        },
        PostingInput {
            account_id: "fx_usd".into(),
            direction: Direction::Debit,
            amount: 1000,
            currency: "USD".into(),
            memo: None,
        },
        PostingInput {
            account_id: "fx_eur".into(),
            direction: Direction::Credit,
            amount: 920,
            currency: "EUR".into(),
            memo: None,
        },
        PostingInput {
            account_id: "b".into(),
            direction: Direction::Debit,
            amount: 920,
            currency: "EUR".into(),
            memo: None,
        },
    ];
    let map = validate_postings_balanced(&multi).unwrap();
    assert_eq!(map.get("USD"), Some(&1000));
    assert_eq!(map.get("EUR"), Some(&920));
}

#[test]
fn rejects_unbalanced_and_non_positive_postings() {
    let unbalanced = vec![
        PostingInput {
            account_id: "a".into(),
            direction: Direction::Debit,
            amount: 500,
            currency: "USD".into(),
            memo: None,
        },
        PostingInput {
            account_id: "b".into(),
            direction: Direction::Credit,
            amount: 499,
            currency: "USD".into(),
            memo: None,
        },
    ];
    assert!(matches!(
        validate_postings_balanced(&unbalanced),
        Err(LedgerError::UnbalancedEntry { .. })
    ));

    let zero_amt = vec![
        PostingInput {
            account_id: "a".into(),
            direction: Direction::Debit,
            amount: 0,
            currency: "USD".into(),
            memo: None,
        },
        PostingInput {
            account_id: "b".into(),
            direction: Direction::Credit,
            amount: 0,
            currency: "USD".into(),
            memo: None,
        },
    ];
    assert!(matches!(
        validate_postings_balanced(&zero_amt),
        Err(LedgerError::InvalidInput(_))
    ));
}

#[test]
fn canonical_request_hash_is_key_order_independent() {
    let a = json!({ "b": 1, "a": { "z": true, "y": 2 } });
    let b = json!({ "a": { "y": 2, "z": true }, "b": 1 });
    assert_eq!(
        canonical_request_hash(&a).unwrap(),
        canonical_request_hash(&b).unwrap()
    );
}

#[test]
fn audit_chain_verification_and_tamper_detection() {
    let ts = "2026-12-19T00:00:00.000000000Z";
    let h1 = compute_audit_hash(1, GENESIS_HASH, ts, "ev1", "sys", "acct", "a1", "{}");
    let h2 = compute_audit_hash(2, &h1, ts, "ev2", "sys", "je", "j1", "{\"k\":1}");
    let mut records = vec![
        AuditRecord {
            seq: 1,
            timestamp: ts.into(),
            event_type: "ev1".into(),
            actor: "sys".into(),
            entity_type: "acct".into(),
            entity_id: "a1".into(),
            payload_json: "{}".into(),
            prev_hash: GENESIS_HASH.into(),
            entry_hash: h1,
        },
        AuditRecord {
            seq: 2,
            timestamp: ts.into(),
            event_type: "ev2".into(),
            actor: "sys".into(),
            entity_type: "je".into(),
            entity_id: "j1".into(),
            payload_json: "{\"k\":1}".into(),
            prev_hash: String::new(),
            entry_hash: h2,
        },
    ];
    records[1].prev_hash = records[0].entry_hash.clone();

    let ok = verify_audit_chain(&records);
    assert!(ok.valid);
    assert_eq!(ok.records_checked, 2);

    records[1].payload_json = "{\"k\":999}".into();
    let bad = verify_audit_chain(&records);
    assert!(!bad.valid);
    assert_eq!(bad.first_invalid_seq, Some(2));
}

#[test]
fn webhook_hmac_signing_and_verification() {
    let now = Utc::now().timestamp();
    let body = br#"{"event":"entry.posted"}"#;
    let sig = sign_webhook_payload("whsec_test", now, body).unwrap();
    assert!(verify_webhook_signature("whsec_test", &sig, body, now, 300));
    assert!(!verify_webhook_signature(
        "wrong_secret",
        &sig,
        body,
        now,
        300
    ));
    assert!(!verify_webhook_signature(
        "whsec_test",
        &sig,
        br#"{"event":"tampered"}"#,
        now,
        300
    ));
    assert!(!verify_webhook_signature(
        "whsec_test",
        &sig,
        body,
        now + 600,
        300
    ));
}

#[test]
fn internal_webhook_targets_are_rejected() {
    let check = |url: &str| check_webhook_target(&validate_webhook_url(url).unwrap());
    for internal in [
        "http://127.0.0.1/",
        "http://127.1/",
        "http://2130706433/",
        "http://0x7f.0.0.1/",
        "http://localhost:9000/",
        "http://LOCALHOST./",
        "http://db.localhost/",
        "http://0.0.0.0/",
        "http://10.1.2.3/",
        "http://172.16.0.1/",
        "http://192.168.1.1/",
        "http://169.254.169.254/latest/meta-data",
        "http://100.64.0.1/",
        "http://[::]/",
        "http://[::1]/",
        "http://[::ffff:10.0.0.1]/",
        "http://[64:ff9b::7f00:1]/",
        "http://[2002:7f00:1::]/",
        "http://[fd00::1]/",
        "http://[fe80::1]/",
    ] {
        assert!(check(internal).is_err(), "{internal} should be blocked");
    }
    for public in [
        "https://example.com/hook",
        "https://8.8.8.8/",
        "https://172.32.0.1/",
        "https://[2606:4700::1111]/",
        "https://[::ffff:8.8.8.8]/",
    ] {
        assert!(check(public).is_ok(), "{public} should be allowed");
    }
}
