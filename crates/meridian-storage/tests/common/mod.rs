//! What the tests that run against more than one backend share.
#![allow(dead_code)]

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicI64, Ordering};

use chrono::{DateTime, Utc};
use meridian_core::{
    AccountType, CaptureHoldRequest, CreateAccountRequest, CreateCurrencyRequest, Direction,
    FaultInjector, LedgerError, PostEntryRequest, PostEntryResult, PostingInput,
    RegisterWebhookRequest, ReverseEntryRequest, VoidHoldRequest,
};
use meridian_storage::{Clock, LedgerStore, SqliteLedgerStore};

/// An empty database of its own for one test.
#[derive(Clone)]
pub enum Backend {
    Sqlite(PathBuf),
    #[cfg(feature = "postgres")]
    Postgres(String),
}

impl Backend {
    pub async fn open(&self) -> LedgerStore {
        self.open_with(None, None).await
    }

    pub async fn open_with(
        &self,
        clock: Option<Clock>,
        injector: Option<Arc<FaultInjector>>,
    ) -> LedgerStore {
        let clock = clock.unwrap_or_else(|| Arc::new(Utc::now));
        let injector = injector.unwrap_or_else(|| Arc::new(FaultInjector::new_seeded(1)));
        match self {
            Self::Sqlite(path) => LedgerStore::Sqlite(
                SqliteLedgerStore::open(path)
                    .unwrap()
                    .with_clock(clock)
                    .with_fault_injector(injector),
            ),
            #[cfg(feature = "postgres")]
            Self::Postgres(url) => LedgerStore::Postgres(
                meridian_storage::PostgresLedgerStore::connect(url)
                    .await
                    .unwrap()
                    .with_clock(clock)
                    .with_fault_injector(injector),
            ),
        }
    }
}

pub async fn raw_sql(store: &LedgerStore, sql: &str) -> Result<(), LedgerError> {
    match store {
        LedgerStore::Sqlite(s) => s.execute_raw_sql(sql),
        #[cfg(feature = "postgres")]
        LedgerStore::Postgres(p) => p.execute_raw_sql(sql).await,
    }
}

/// Runs `test` against a new database on the server at `MERIDIAN_TEST_POSTGRES_URL`, and drops the
/// database afterwards even if the test failed.
#[cfg(feature = "postgres")]
pub async fn with_postgres<F: Future<Output = ()>>(
    test: impl FnOnce(String) -> F + Send + 'static,
) {
    use sqlx_core::query::query;
    use sqlx_postgres::PgPool;

    let server = std::env::var("MERIDIAN_TEST_POSTGRES_URL")
        .expect("MERIDIAN_TEST_POSTGRES_URL must be set");
    let admin = PgPool::connect(&server).await.unwrap();
    let name = format!("meridian_test_{}", uuid::Uuid::new_v4().simple());
    // An ICU locale does not sort by byte, so relying on the default order shows up.
    query(&format!(
        "CREATE DATABASE {name} TEMPLATE template0 LOCALE_PROVIDER icu ICU_LOCALE 'en-US'"
    ))
    .execute(&admin)
    .await
    .unwrap();
    let (base, options) = match server.split_once('?') {
        Some((base, options)) => (base, format!("?{options}")),
        None => (server.as_str(), String::new()),
    };
    let (host, _) = base.rsplit_once('/').unwrap();
    let url = format!("{host}/{name}{options}");
    // A thread of its own, so that a failing test still gets here.
    let outcome = tokio::task::spawn_blocking(move || {
        tokio::runtime::Runtime::new().unwrap().block_on(test(url));
    })
    .await;
    query(&format!("DROP DATABASE {name} WITH (FORCE)"))
        .execute(&admin)
        .await
        .unwrap();
    outcome.unwrap();
}

pub struct Ledger {
    pub store: LedgerStore,
    pub equity: String,
    pub alice: String,
    pub bob: String,
}

/// USD and EUR, an equity account that may go negative, and Alice (10,000) and Bob, who may not.
pub async fn setup(store: LedgerStore) -> Ledger {
    for code in ["USD", "EUR"] {
        create_currency(&store, code).await;
    }
    let equity = open_account(&store, "EQ-USD", AccountType::Equity, "USD", true).await;
    let alice = open_account(&store, "ALICE-USD", AccountType::Asset, "USD", false).await;
    let bob = open_account(&store, "BOB-USD", AccountType::Asset, "USD", false).await;
    store
        .post_entry(&transfer("fund-alice", &equity, &alice, 10_000))
        .await
        .unwrap();
    Ledger {
        store,
        equity,
        alice,
        bob,
    }
}

pub async fn create_currency(store: &LedgerStore, code: &str) {
    store
        .create_currency(&CreateCurrencyRequest {
            code: code.into(),
            exponent: 2,
            name: code.into(),
        })
        .await
        .unwrap();
}

pub fn account(code: &str, account_type: AccountType, currency: &str) -> CreateAccountRequest {
    CreateAccountRequest {
        code: code.into(),
        name: code.into(),
        account_type,
        currency: currency.into(),
        allow_negative: false,
        min_balance: None,
        max_balance: None,
        metadata: BTreeMap::new(),
    }
}

pub async fn open_account(
    store: &LedgerStore,
    code: &str,
    account_type: AccountType,
    currency: &str,
    allow_negative: bool,
) -> String {
    store
        .create_account(&CreateAccountRequest {
            allow_negative,
            ..account(code, account_type, currency)
        })
        .await
        .unwrap()
        .id
}

pub fn leg(account_id: &str, direction: Direction, amount: i64, currency: &str) -> PostingInput {
    PostingInput {
        account_id: account_id.into(),
        direction,
        amount,
        currency: currency.into(),
        memo: None,
    }
}

pub fn entry(key: &str, postings: Vec<PostingInput>) -> PostEntryRequest {
    PostEntryRequest {
        idempotency_key: key.into(),
        description: key.into(),
        external_ref: None,
        postings,
        pending: false,
        expires_at: None,
        expected_versions: BTreeMap::new(),
        fx_quote: None,
        metadata: BTreeMap::new(),
        actor: "test".into(),
    }
}

pub fn transfer(key: &str, from: &str, to: &str, amount: i64) -> PostEntryRequest {
    entry(
        key,
        vec![
            leg(from, Direction::Credit, amount, "USD"),
            leg(to, Direction::Debit, amount, "USD"),
        ],
    )
}

pub fn hold(key: &str, from: &str, to: &str, amount: i64) -> PostEntryRequest {
    PostEntryRequest {
        pending: true,
        ..transfer(key, from, to, amount)
    }
}

pub fn capture(key: &str, hold_id: &str, amount: Option<i64>) -> CaptureHoldRequest {
    CaptureHoldRequest {
        idempotency_key: key.into(),
        hold_entry_id: hold_id.into(),
        capture_amount: amount,
        actor: "test".into(),
        expected_versions: BTreeMap::new(),
    }
}

pub fn void(key: &str, hold_id: &str) -> VoidHoldRequest {
    VoidHoldRequest {
        idempotency_key: key.into(),
        hold_entry_id: hold_id.into(),
        reason: "cancelled".into(),
        actor: "test".into(),
        expected_versions: BTreeMap::new(),
    }
}

pub fn reverse(key: &str, entry_id: &str) -> ReverseEntryRequest {
    ReverseEntryRequest {
        idempotency_key: key.into(),
        entry_id: entry_id.into(),
        reason: "refund".into(),
        actor: "test".into(),
        expected_versions: BTreeMap::new(),
    }
}

pub fn webhook(event_types: &[&str]) -> RegisterWebhookRequest {
    RegisterWebhookRequest {
        url: "https://example.com/hook".into(),
        secret: "s".into(),
        event_types: event_types.iter().map(|t| t.to_string()).collect(),
    }
}

/// A moment `secs` after a fixed point far in the future, so that only test clocks reach it.
pub fn at(secs: i64) -> DateTime<Utc> {
    DateTime::from_timestamp(4_000_000_000 + secs, 0).unwrap()
}

/// A clock that stands still at `at(0)` until the returned counter is changed.
pub fn test_clock() -> (Clock, Arc<AtomicI64>) {
    let secs = Arc::new(AtomicI64::new(0));
    let reader = secs.clone();
    (Arc::new(move || at(reader.load(Ordering::SeqCst))), secs)
}

/// (posted, pending increase, pending decrease)
pub async fn balances(store: &LedgerStore, account_id: &str) -> (i64, i64, i64) {
    let a = store.get_account(account_id).await.unwrap();
    (a.posted_balance, a.pending_increase, a.pending_decrease)
}

/// How many of `results` posted something and how many were replays of an earlier result.
pub fn count_posted(results: &[PostEntryResult]) -> (usize, usize) {
    let replays = results.iter().filter(|r| r.idempotent_replay).count();
    (results.len() - replays, replays)
}
