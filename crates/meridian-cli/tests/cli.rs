#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::io::{BufRead, BufReader};
use std::path::Path;
use std::process::{Command, Output, Stdio};
use std::time::Duration;

fn meridian(args: &[&str], db: &Path) -> Output {
    Command::new(env!("CARGO_BIN_EXE_meridian"))
        .args(args)
        .arg("--db")
        .arg(db)
        .env_remove("MERIDIAN_AUTH_TOKEN")
        .output()
        .unwrap()
}

#[test]
fn demo_refuses_to_replace_an_existing_file_without_force() {
    let tmp = tempfile::tempdir().unwrap();
    let db = tmp.path().join("precious.db");
    std::fs::write(&db, b"precious").unwrap();

    let refused = meridian(&["demo"], &db);
    assert!(!refused.status.success());
    assert!(String::from_utf8_lossy(&refused.stderr).contains("--force"));
    assert_eq!(std::fs::read(&db).unwrap(), b"precious");

    assert!(meridian(&["demo", "--force"], &db).status.success());
    assert!(meridian(&["reconcile"], &db).status.success());
    assert!(meridian(&["audit-verify"], &db).status.success());
}

#[test]
fn checks_do_not_create_or_adopt_a_database() {
    let tmp = tempfile::tempdir().unwrap();
    let missing = tmp.path().join("typo.db");
    let empty = tmp.path().join("empty.db");
    std::fs::write(&empty, b"").unwrap();
    for command in ["reconcile", "audit-verify"] {
        assert!(
            !meridian(&[command], &missing).status.success(),
            "{command}"
        );
        assert!(!missing.exists(), "{command} created a database");
        assert!(!meridian(&[command], &empty).status.success(), "{command}");
        assert_eq!(std::fs::metadata(&empty).unwrap().len(), 0);
    }
}

#[test]
fn serve_refuses_a_non_loopback_bind_without_a_token() {
    let tmp = tempfile::tempdir().unwrap();
    let out = meridian(&["serve", "--bind", "0.0.0.0:0"], &tmp.path().join("s.db"));
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("MERIDIAN_AUTH_TOKEN"));
}

fn stderr_of(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

#[test]
fn serve_refuses_a_zero_interval() {
    let tmp = tempfile::tempdir().unwrap();
    for flag in ["--webhook-interval-ms", "--hold-expiry-interval-ms"] {
        // The bind address would be refused too, so that a missing check cannot leave a server.
        let args = ["serve", "--bind", "0.0.0.0:0", flag, "0"];
        let out = meridian(&args, &tmp.path().join("s.db"));
        assert!(!out.status.success());
        assert!(stderr_of(&out).contains(flag), "{}", stderr_of(&out));
    }
}

#[test]
fn logs_go_to_stderr() {
    let tmp = tempfile::tempdir().unwrap();
    let mut server = Command::new(env!("CARGO_BIN_EXE_meridian"))
        .args(["serve", "--bind", "127.0.0.1:0", "--db"])
        .arg(tmp.path().join("s.db"))
        .env("RUST_LOG", "info")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let stderr = server.stderr.take().unwrap();
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        for line in BufReader::new(stderr).lines().map_while(Result::ok) {
            let _ = tx.send(line);
        }
    });
    let first = rx.recv_timeout(Duration::from_secs(30));
    server.kill().unwrap();
    let out = server.wait_with_output().unwrap();
    assert!(first.unwrap().contains("listening"));
    assert_eq!(String::from_utf8_lossy(&out.stdout), "");
}

#[cfg(feature = "postgres")]
mod postgres {
    use std::collections::BTreeMap;

    use meridian_core::{
        AccountType, CreateAccountRequest, CreateCurrencyRequest, Direction, PostEntryRequest,
        PostingInput,
    };
    use meridian_storage::PostgresLedgerStore;

    use super::*;

    fn with_env(url: &str, args: &[&str]) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_meridian"));
        command
            .args(args)
            .env("MERIDIAN_DATABASE_URL", url)
            .env("RUST_LOG", "debug");
        command
    }

    #[test]
    fn an_explicit_db_wins_over_the_environment() {
        let tmp = tempfile::tempdir().unwrap();
        let db = tmp.path().join("demo.db");
        assert!(meridian(&["demo"], &db).status.success());
        let db = db.to_str().unwrap();
        for command in ["reconcile", "audit-verify"] {
            let out = with_env("not-a-url", &[command, "--db", db]).output();
            let out = out.unwrap();
            assert!(out.status.success(), "{}", stderr_of(&out));
            // Without --db the variable counts.
            let out = with_env("not-a-url", &[command]).current_dir(&tmp).output();
            assert!(!out.unwrap().status.success());
            // Two explicit sources contradict each other.
            let both = [command, "--db", db, "--database-url", "x"];
            let out = with_env("not-a-url", &both).output().unwrap();
            assert!(stderr_of(&out).contains("cannot be used with"));
        }
    }

    /// Creates an empty database next to the one `MERIDIAN_TEST_POSTGRES_URL` names.
    async fn create_database(server: &PostgresLedgerStore, name: &str) -> String {
        let sql = format!("DROP DATABASE IF EXISTS {name} WITH (FORCE)");
        server.execute_raw_sql(&sql).await.unwrap();
        let sql = format!("CREATE DATABASE {name}");
        server.execute_raw_sql(&sql).await.unwrap();
        let url = std::env::var("MERIDIAN_TEST_POSTGRES_URL").unwrap();
        let (base, options) = url.split_once('?').unwrap_or((&url, ""));
        let (host, _) = base.rsplit_once('/').unwrap();
        format!("{host}/{name}?{options}")
    }

    fn json_lines(out: &Output) -> Vec<serde_json::Value> {
        String::from_utf8_lossy(&out.stdout)
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect()
    }

    #[tokio::test]
    #[ignore = "requires MERIDIAN_TEST_POSTGRES_URL with wal_level=logical"]
    async fn only_migrate_creates_a_ledger_and_cdc_loses_nothing() {
        let server = std::env::var("MERIDIAN_TEST_POSTGRES_URL").unwrap();
        let server = PostgresLedgerStore::connect(&server).await.unwrap();
        let name = format!("meridian_cli_{}", std::process::id());
        let url = create_database(&server, &name).await;

        let slot = format!("{name}_slot");
        let cdc = ["cdc", "--once", "--slot", &slot];
        for command in [&["reconcile"][..], &["audit-verify"], &cdc] {
            // Had the first run created a ledger, the second would accept it.
            for _ in 0..2 {
                let out = with_env(&url, command).output().unwrap();
                assert!(!out.status.success());
                assert!(stderr_of(&out).contains("not a ledger database"));
            }
        }
        // The second time, there is nothing to do.
        for _ in 0..2 {
            let out = with_env(&url, &["migrate"]).output().unwrap();
            assert!(out.status.success(), "{}", stderr_of(&out));
        }

        let out = with_env(&url, &cdc).output().unwrap();
        assert!(out.status.success(), "{}", stderr_of(&out));
        assert!(json_lines(&out).is_empty());

        let store = PostgresLedgerStore::connect_existing(&url).await.unwrap();
        store
            .create_currency(&CreateCurrencyRequest {
                code: "USD".into(),
                exponent: 2,
                name: "USD".into(),
            })
            .await
            .unwrap();
        let mut postings = Vec::new();
        for (code, direction) in [("A", Direction::Debit), ("B", Direction::Credit)] {
            let account = CreateAccountRequest {
                code: code.into(),
                name: code.into(),
                account_type: AccountType::Asset,
                currency: "USD".into(),
                allow_negative: true,
                min_balance: None,
                max_balance: None,
                metadata: BTreeMap::new(),
            };
            postings.push(PostingInput {
                account_id: store.create_account(&account).await.unwrap().id,
                direction,
                amount: 5,
                currency: "USD".into(),
                memo: None,
            });
        }
        store
            .post_entry(&PostEntryRequest {
                idempotency_key: "k".into(),
                description: "k".into(),
                external_ref: None,
                postings,
                pending: false,
                expires_at: None,
                expected_versions: BTreeMap::new(),
                fx_quote: None,
                metadata: BTreeMap::new(),
                actor: "test".into(),
            })
            .await
            .unwrap();

        // Nobody reads the output: the events must come again.
        let mut unread = with_env(&url, &cdc)
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        drop(unread.stdout.take());
        assert!(!unread.wait().unwrap().success());
        let out = with_env(&url, &cdc).output().unwrap();
        assert!(stderr_of(&out).contains("DEBUG"));
        let events = json_lines(&out);
        assert_eq!(events.len(), 5);
        assert_eq!(events[4]["payload"]["stream"], "outbox");
        let out = with_env(&url, &cdc).output().unwrap();
        assert!(json_lines(&out).is_empty());

        let out = with_env(&url, &["reconcile", "--json"]).output().unwrap();
        assert!(out.status.success());
        let report: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(report["entries_checked"], 1);
        let out = with_env(&url, &["audit-verify"]).output().unwrap();
        assert!(out.status.success());

        store
            .execute_raw_sql(&format!("SELECT pg_drop_replication_slot('{slot}')"))
            .await
            .unwrap();
        let sql = format!("DROP DATABASE {name} WITH (FORCE)");
        server.execute_raw_sql(&sql).await.unwrap();
    }
}
