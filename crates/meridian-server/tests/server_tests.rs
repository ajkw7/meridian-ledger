#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::Arc;
use std::time::Duration;

use meridian_engine::{Reconciler, ReqwestTransport, WebhookDispatcher};
use meridian_server::{AppState, build_router};
use meridian_storage::SqliteLedgerStore;
use serde_json::{Value, json};

#[tokio::test]
async fn http_api_end_to_end() {
    let tmp = tempfile::tempdir().unwrap();
    let store = Arc::new(SqliteLedgerStore::open(tmp.path().join("api.db")).unwrap());
    let reconciler = Arc::new(Reconciler::new(store.clone()));
    let transport = Arc::new(ReqwestTransport::new(Duration::from_secs(5)).unwrap());
    let dispatcher = Arc::new(WebhookDispatcher::new(store.clone(), transport, "api-test"));
    let app = build_router(AppState {
        store,
        reconciler,
        dispatcher,
    });

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let base = format!("http://{addr}");
    let client = reqwest::Client::new();

    let h = client.get(format!("{base}/health")).send().await.unwrap();
    assert_eq!(h.status(), 200);

    let c = client
        .post(format!("{base}/v1/currencies"))
        .json(&json!({ "code": "USD", "exponent": 2, "name": "US Dollar" }))
        .send()
        .await
        .unwrap();
    assert_eq!(c.status(), 201);

    let eq: Value = client
        .post(format!("{base}/v1/accounts"))
        .json(&json!({
            "code": "EQ-USD", "name": "Equity", "account_type": "equity",
            "currency": "USD", "allow_negative": true
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let alice: Value = client
        .post(format!("{base}/v1/accounts"))
        .json(&json!({
            "code": "ALICE-USD", "name": "Alice", "account_type": "asset",
            "currency": "USD", "allow_negative": false
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    let eq_id = eq["id"].as_str().unwrap();
    let alice_id = alice["id"].as_str().unwrap();

    let entry_payload = json!({
        "description": "initial deposit",
        "postings": [
            { "account_id": alice_id, "direction": "debit", "amount": 5000, "currency": "USD" },
            { "account_id": eq_id, "direction": "credit", "amount": 5000, "currency": "USD" }
        ]
    });

    let r1 = client
        .post(format!("{base}/v1/entries"))
        .header("Idempotency-Key", "api-idem-1")
        .json(&entry_payload)
        .send()
        .await
        .unwrap();
    assert_eq!(r1.status(), 201);

    let r2 = client
        .post(format!("{base}/v1/entries"))
        .header("Idempotency-Key", "api-idem-1")
        .json(&entry_payload)
        .send()
        .await
        .unwrap();
    assert_eq!(r2.status(), 200);
    assert_eq!(
        r2.headers()
            .get("X-Idempotent-Replay")
            .and_then(|v| v.to_str().ok()),
        Some("true")
    );

    let audit_verify: Value = client
        .get(format!("{base}/v1/audit/verify"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(audit_verify["valid"], true);

    let recon: Value = client
        .post(format!("{base}/v1/reconcile"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(recon["healthy"], true);

    server.abort();
}
