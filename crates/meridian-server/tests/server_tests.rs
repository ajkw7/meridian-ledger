#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::Arc;
use std::time::Duration;

use meridian_engine::{Reconciler, ReqwestTransport, WebhookDispatcher};
use meridian_server::{AppState, ServerConfig, build_router, build_router_with_config};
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

async fn spawn_server(config: ServerConfig) -> (tempfile::TempDir, Arc<SqliteLedgerStore>, String) {
    let tmp = tempfile::tempdir().unwrap();
    let store = Arc::new(SqliteLedgerStore::open(tmp.path().join("api.db")).unwrap());
    let transport = Arc::new(ReqwestTransport::new(Duration::from_secs(5)).unwrap());
    let app = build_router_with_config(
        AppState {
            store: store.clone(),
            reconciler: Arc::new(Reconciler::new(store.clone())),
            dispatcher: Arc::new(WebhookDispatcher::new(store.clone(), transport, "api-test")),
        },
        config,
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (tmp, store, base)
}

#[tokio::test]
async fn bearer_token_is_enforced_when_configured() {
    let config = ServerConfig {
        auth_token: Some("t0ken".into()),
        ..ServerConfig::default()
    };
    let (_tmp, _store, base) = spawn_server(config).await;
    let client = reqwest::Client::new();
    let status = async |path: &str, auth: Option<&str>| {
        let mut req = client.get(format!("{base}{path}"));
        if let Some(auth) = auth {
            req = req.header("Authorization", auth);
        }
        req.send().await.unwrap().status().as_u16()
    };
    assert_eq!(status("/health", None).await, 200);
    assert_eq!(status("/v1/accounts", None).await, 401);
    assert_eq!(status("/v1/accounts", Some("Bearer nope!")).await, 401);
    assert_eq!(status("/v1/accounts", Some("Bearer t0ken2")).await, 401);
    assert_eq!(status("/v1/accounts", Some("Basic t0ken")).await, 401);
    assert_eq!(status("/v1/accounts", Some("Bearer t0ken")).await, 200);
}

#[test]
fn non_loopback_binds_require_a_token() {
    let open = ServerConfig::default();
    let secured = ServerConfig {
        auth_token: Some("t".into()),
        ..ServerConfig::default()
    };
    let addr = |s: &str| s.parse().unwrap();
    assert!(
        open.check_bind(&[addr("127.0.0.1:80"), addr("[::1]:80")])
            .is_ok()
    );
    for public in ["0.0.0.0:80", "[::]:80", "192.168.1.5:80"] {
        assert!(
            open.check_bind(&[addr("127.0.0.1:80"), addr(public)])
                .is_err()
        );
        assert!(secured.check_bind(&[addr(public)]).is_ok());
    }
}

#[tokio::test]
async fn webhook_secrets_are_not_returned_and_internal_targets_are_rejected() {
    let (_tmp, store, base) = spawn_server(ServerConfig::default()).await;
    let client = reqwest::Client::new();
    let register = async |base: &str, url: &str| {
        client
            .post(format!("{base}/v1/webhooks"))
            .json(&json!({ "url": url, "secret": "whsec_hidden" }))
            .send()
            .await
            .unwrap()
    };
    assert_eq!(
        register(&base, "http://169.254.169.254/").await.status(),
        400
    );
    assert_eq!(register(&base, "http://localhost:1/").await.status(), 400);
    let created = register(&base, "https://example.com/hook").await;
    assert_eq!(created.status(), 201);
    assert!(!created.text().await.unwrap().contains("whsec_hidden"));

    // Create a delivery for the endpoint without dispatching it.
    for (code, kind) in [("A", "asset"), ("E", "equity")] {
        store
            .create_currency(
                &serde_json::from_value(
                    json!({ "code": "USD", "exponent": 2, "name": "US Dollar" }),
                )
                .unwrap(),
            )
            .unwrap();
        store
            .create_account(
                &serde_json::from_value(json!({
                    "code": code, "name": code, "account_type": kind,
                    "currency": "USD", "allow_negative": true
                }))
                .unwrap(),
            )
            .unwrap();
    }
    let ids: Vec<_> = store
        .list_accounts()
        .unwrap()
        .into_iter()
        .map(|a| a.id)
        .collect();
    store
        .post_entry(
            &serde_json::from_value(json!({
                "idempotency_key": "k", "description": "d",
                "postings": [
                    { "account_id": ids[0], "direction": "debit", "amount": 1, "currency": "USD" },
                    { "account_id": ids[1], "direction": "credit", "amount": 1, "currency": "USD" }
                ]
            }))
            .unwrap(),
        )
        .unwrap();
    for path in ["/v1/webhooks", "/v1/webhooks/deliveries"] {
        let body = client
            .get(format!("{base}{path}"))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert!(body.contains("example.com"), "{path}: {body}");
        assert!(!body.contains("whsec_hidden"), "{path} leaked the secret");
    }

    let opted_in = ServerConfig {
        allow_internal_webhooks: true,
        ..ServerConfig::default()
    };
    let (_tmp2, _store2, base2) = spawn_server(opted_in).await;
    assert_eq!(register(&base2, "http://localhost:1/").await.status(), 201);
}

#[tokio::test]
async fn duplicate_codes_holds_pages_and_webhook_switch() {
    let (_tmp, store, base) = spawn_server(ServerConfig::default()).await;
    let client = reqwest::Client::new();
    let post = async |path: &str, body: Value| {
        let resp = client
            .post(format!("{base}{path}"))
            .json(&body)
            .send()
            .await
            .unwrap();
        (resp.status().as_u16(), resp.json::<Value>().await.unwrap())
    };
    let get = async |path: &str| {
        let resp = client.get(format!("{base}{path}")).send().await.unwrap();
        let next = resp
            .headers()
            .get("X-Next-Cursor")
            .map(|v| v.to_str().unwrap().to_string());
        (
            resp.status().as_u16(),
            next,
            resp.json::<Value>().await.unwrap(),
        )
    };

    post(
        "/v1/currencies",
        json!({ "code": "USD", "exponent": 2, "name": "US Dollar" }),
    )
    .await;
    let mut ids = Vec::new();
    for code in ["A", "B"] {
        let account = json!({
            "code": code, "name": code, "account_type": "asset",
            "currency": "USD", "allow_negative": true
        });
        let (status, body) = post("/v1/accounts", account.clone()).await;
        assert_eq!(status, 201);
        ids.push(body["id"].as_str().unwrap().to_string());
        let (status, body) = post("/v1/accounts", account).await;
        assert_eq!(status, 409);
        assert_eq!(body["error"]["code"], "duplicate_account_code");
    }

    // Without parameters a list is still a plain array of everything.
    let (status, next, body) = get("/v1/accounts").await;
    assert_eq!(
        (status, next, body.as_array().unwrap().len()),
        (200, None, 2)
    );
    let (_, next, body) = get("/v1/accounts?limit=1").await;
    assert_eq!(body[0]["code"], "A");
    let next = next.unwrap();
    let (_, next, body) = get(&format!("/v1/accounts?limit=1&after={next}")).await;
    assert_eq!((body[0]["code"].as_str(), next), (Some("B"), None));
    assert_eq!(get("/v1/accounts?limit=0").await.0, 400);

    let mut holds = Vec::new();
    for key in ["h1", "h2"] {
        let (status, body) = post(
            "/v1/entries",
            json!({
                "idempotency_key": key, "description": key, "pending": true,
                "postings": [
                    { "account_id": ids[0], "direction": "debit", "amount": 5, "currency": "USD" },
                    { "account_id": ids[1], "direction": "credit", "amount": 5, "currency": "USD" }
                ]
            }),
        )
        .await;
        assert_eq!(status, 201);
        holds.push(body["entry"]["id"].as_str().unwrap().to_string());
    }
    let (status, body) = post(
        &format!("/v1/holds/{}/void", holds[0]),
        json!({ "idempotency_key": "v", "reason": "cancelled" }),
    )
    .await;
    assert_eq!(
        (status, body["entry"]["void_reason"].as_str()),
        (201, Some("cancelled"))
    );
    let (status, _, body) = get("/v1/holds").await;
    assert_eq!((status, body.as_array().unwrap().len()), (200, 1));
    assert_eq!(body[0]["id"], holds[1].as_str());
    assert_eq!(body[0]["postings"].as_array().unwrap().len(), 2);

    // A hold with an expiry, given in any time zone, is listed with it and cannot outlive it.
    let expiring = |key: &str, pending: bool, expires_at: &str| {
        json!({
            "idempotency_key": key, "description": key, "pending": pending, "expires_at": expires_at,
            "postings": [
                { "account_id": ids[0], "direction": "debit", "amount": 5, "currency": "USD" },
                { "account_id": ids[1], "direction": "credit", "amount": 5, "currency": "USD" }
            ]
        })
    };
    for (pending, when) in [
        (true, "2020-01-01T00:00:00Z"),
        (false, "2999-01-01T00:00:00Z"),
    ] {
        assert_eq!(
            post("/v1/entries", expiring("bad", pending, when)).await.0,
            400
        );
    }
    let (status, body) = post(
        "/v1/entries",
        expiring("h3", true, "2999-01-01T02:00:00+02:00"),
    )
    .await;
    assert_eq!(
        (status, body["entry"]["expires_at"].as_str()),
        (201, Some("2999-01-01T00:00:00Z"))
    );
    let (_, _, body) = get("/v1/holds").await;
    assert!(body[0]["expires_at"].is_null());
    assert_eq!(body[1]["expires_at"], "2999-01-01T00:00:00Z");
    let id = body[1]["id"].as_str().unwrap();
    let after = "2999-01-01T00:00:00Z".parse().unwrap();
    let late = (*store).clone().with_clock(Arc::new(move || after));
    assert!(late.expire_hold(id).unwrap().is_some());
    let (status, body) = post(
        &format!("/v1/holds/{id}/capture"),
        json!({ "idempotency_key": "late" }),
    )
    .await;
    assert_eq!(
        (status, body["error"]["code"].as_str()),
        (409, Some("hold_expired"))
    );

    let (_, hook) = post(
        "/v1/webhooks",
        json!({ "url": "https://example.com/hook", "secret": "whsec_hidden" }),
    )
    .await;
    let hook = hook["id"].as_str().unwrap();
    for (action, active) in [("disable", false), ("enable", true)] {
        let (status, body) = post(&format!("/v1/webhooks/{hook}/{action}"), json!({})).await;
        assert_eq!((status, body["active"].as_bool()), (200, Some(active)));
        assert!(!body.to_string().contains("whsec_hidden"));
        assert_eq!(store.list_webhooks().unwrap()[0].active, active);
    }
    assert_eq!(post("/v1/webhooks/nope/disable", json!({})).await.0, 404);
    let (status, _, _) = get("/v1/webhooks/deliveries?status=pending&limit=5").await;
    assert_eq!(status, 200);
}
