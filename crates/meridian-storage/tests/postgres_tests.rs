//! What only PostgreSQL has: conflicts with other sessions, migrations shared by several processes,
//! and change data capture. Run like `backend_tests.rs`; CDC also needs `wal_level=logical`.
#![cfg(feature = "postgres")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::time::Duration;

use common::*;
use meridian_core::{
    AccountType, EntryStatus, JournalEntry, LedgerError, canonical_request_hash, verify_audit_chain,
};
use meridian_storage::{
    CdcBatch, CdcConfig, CdcPayload, LedgerStore, PageRequest, PgCdcConsumer, PgLsn,
    PostgresLedgerStore,
};
use sqlx_core::executor::Executor;
use sqlx_core::query::query;
use sqlx_core::query_scalar::query_scalar;
use sqlx_postgres::{PgConnection, PgPool};

async fn open(url: &str) -> (PostgresLedgerStore, Ledger) {
    let pg = PostgresLedgerStore::connect(url).await.unwrap();
    (pg.clone(), setup(LedgerStore::Postgres(pg)).await)
}

async fn script(conn: &mut PgConnection, sql: &str) {
    conn.execute(sql).await.unwrap();
}

async fn count(pool: &PgPool, sql: &str) -> i64 {
    query_scalar(sql).fetch_one(pool).await.unwrap()
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires MERIDIAN_TEST_POSTGRES_URL"]
async fn a_conflict_with_another_session_is_retried() {
    with_postgres(|url| async move {
        let (
            pg,
            Ledger {
                store, alice, bob, ..
            },
        ) = open(&url).await;
        // Another session changes Alice after our transaction has taken its snapshot.
        let mut other = pg.pool().begin().await.unwrap();
        query("UPDATE accounts SET posted_balance = 50, version = version + 1 WHERE id = $1")
            .bind(&alice)
            .execute(&mut *other)
            .await
            .unwrap();
        let request = transfer("k", &alice, &bob, 50);
        let posting = tokio::spawn({
            let store = store.clone();
            async move { store.post_entry(&request).await }
        });
        let waiting = "SELECT COUNT(*) FROM pg_stat_activity
                       WHERE datname = current_database() AND wait_event_type = 'Lock'";
        while count(pg.pool(), waiting).await == 0 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        other.commit().await.unwrap();
        posting.await.unwrap().unwrap();
        assert_eq!(balances(&store, &alice).await, (0, 0, 0));
    })
    .await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires MERIDIAN_TEST_POSTGRES_URL"]
async fn conflicts_in_any_statement_or_the_commit_are_retried_a_bounded_number_of_times() {
    with_postgres(|url| async move {
        let (pg, Ledger { store, alice, bob, .. }) = open(&url).await;
        // Sequences are not rolled back, so they count attempts across retries.
        script(&mut pg.pool().acquire().await.unwrap(), "CREATE SEQUENCE attempts;
             CREATE TABLE failures (code TEXT, times INT);
             INSERT INTO failures VALUES ('40001', 0);
             CREATE FUNCTION fail() RETURNS trigger AS $$
             DECLARE f failures;
             BEGIN
                 SELECT * INTO f FROM failures;
                 IF nextval('attempts') <= f.times THEN
                     RAISE EXCEPTION 'conflict' USING ERRCODE = f.code;
                 END IF;
                 RETURN NULL;
             END; $$ LANGUAGE plpgsql;",).await;
        let mut n = 0;
        for trigger in [
            "CREATE TRIGGER t AFTER INSERT ON outbox_events FOR EACH ROW EXECUTE FUNCTION fail()",
            "CREATE CONSTRAINT TRIGGER t AFTER INSERT ON outbox_events
                 DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION fail()",
        ] {
            query(trigger).execute(pg.pool()).await.unwrap();
            for code in ["40001", "40P01"] {
                n += 1;
                script(&mut pg.pool().acquire().await.unwrap(), &format!(
                    "ALTER SEQUENCE attempts RESTART; UPDATE failures SET code = '{code}', times = 3"
                )).await;
                let request = transfer(&format!("k{n}"), &alice, &bob, 10);
                let posted = store.post_entry(&request).await.unwrap();
                assert!(!posted.idempotent_replay);
                assert_eq!(count(pg.pool(), "SELECT last_value FROM attempts").await, 4);
                assert_eq!(balances(&store, &bob).await, (10 * n, 0, 0));
            }
            query("DROP TRIGGER t ON outbox_events")
                .execute(pg.pool())
                .await
                .unwrap();
        }

        script(&mut pg.pool().acquire().await.unwrap(), "CREATE TRIGGER t AFTER INSERT ON outbox_events FOR EACH ROW EXECUTE FUNCTION fail();
             ALTER SEQUENCE attempts RESTART; UPDATE failures SET times = 1000000",).await;
        let err = store.post_entry(&transfer("never", &alice, &bob, 10)).await;
        assert!(matches!(err, Err(LedgerError::SerializationFailure(_))));
        assert_eq!(count(pg.pool(), "SELECT last_value FROM attempts").await, 13);
        assert_eq!(balances(&store, &bob).await, (10 * n, 0, 0));
        assert!(verify_audit_chain(&store.list_audit_records().await.unwrap()).valid);
    })
    .await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires MERIDIAN_TEST_POSTGRES_URL"]
async fn first_starts_at_once_all_succeed() {
    with_postgres(|url| async move {
        let starts: Vec<_> = (0..8)
            .map(|_| {
                let url = url.clone();
                tokio::spawn(async move { PostgresLedgerStore::connect(&url).await.map(|_| ()) })
            })
            .collect();
        for start in starts {
            start.await.unwrap().unwrap();
        }
        setup(Backend::Postgres(url).open().await).await;
    })
    .await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires MERIDIAN_TEST_POSTGRES_URL"]
async fn only_an_existing_ledger_is_opened_without_migrating() {
    with_postgres(|url| async move {
        let pool = PgPool::connect(&url).await.unwrap();
        let tables = "SELECT COUNT(*) FROM pg_tables WHERE schemaname = 'public'";
        let refused = PostgresLedgerStore::connect_existing(&url).await;
        assert!(matches!(refused, Err(LedgerError::InvalidInput(_))));
        assert_eq!(count(&pool, tables).await, 0);
        // Somebody else's table of the same name does not make a ledger.
        query("CREATE TABLE journal_entries (x INT)")
            .execute(&pool)
            .await
            .unwrap();
        assert!(PostgresLedgerStore::connect_existing(&url).await.is_err());
        assert_eq!(count(&pool, tables).await, 1);
        query("DROP TABLE journal_entries")
            .execute(&pool)
            .await
            .unwrap();

        let (_, ledger) = open(&url).await;
        let existing = PostgresLedgerStore::connect_existing(&url).await.unwrap();
        let snapshot = existing.read_snapshot().await.unwrap();
        assert_eq!(
            snapshot.accounts,
            ledger.store.list_accounts().await.unwrap()
        );

        // Neither way opens a database that a newer build has changed.
        query("INSERT INTO meridian_pg_migrations (version) VALUES (999)")
            .execute(&pool)
            .await
            .unwrap();
        for result in [
            PostgresLedgerStore::connect(&url).await,
            PostgresLedgerStore::connect_existing(&url).await,
        ] {
            assert!(matches!(result, Err(LedgerError::InvalidInput(_))));
        }
    })
    .await;
}

/// A database as the first builds of this backend left it: schema version 2, timestamps with
/// microseconds, idempotency keys that hash the whole request and store only the entry.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires MERIDIAN_TEST_POSTGRES_URL"]
async fn a_version_2_database_is_upgraded_and_its_keys_still_match() {
    with_postgres(|url| async move {
        let pool = PgPool::connect(&url).await.unwrap();
        for sql in [
            include_str!("../migrations/postgres/0001_initial_schema.sql"),
            include_str!("../migrations/postgres/0002_logical_replication.sql"),
            "CREATE TABLE meridian_pg_migrations (
                 version INTEGER PRIMARY KEY, applied_at TIMESTAMPTZ NOT NULL DEFAULT NOW());
             INSERT INTO meridian_pg_migrations (version) VALUES (1), (2);
             INSERT INTO currencies VALUES ('USD', 2, 'US Dollar', '2026-12-01T00:00:00.000001Z');
             INSERT INTO accounts (id, code, name, account_type, currency, allow_negative,
                                   pending_increase, pending_decrease, created_at, updated_at)
                 VALUES ('a', 'A', 'A', 'asset', 'USD', TRUE, 0, 5,
                         '2026-12-01T00:00:00.000001Z', '2026-12-01T00:00:00.000001Z'),
                        ('b', 'B', 'B', 'asset', 'USD', TRUE, 5, 0,
                         '2026-12-01T00:00:00.000001Z', '2026-12-01T00:00:00.000001Z');
             INSERT INTO journal_entries (id, status, description, expires_at, created_at, updated_at)
                 VALUES ('h', 'pending', 'k', '2026-12-02T00:00:00.000001Z',
                         '2026-12-01T00:00:00.000001Z', '2026-12-01T00:00:00.000001Z');
             INSERT INTO postings VALUES
                 ('p1', 'h', 0, 'a', 'credit', 5, 'USD', NULL, '2026-12-01T00:00:00.000001Z'),
                 ('p2', 'h', 1, 'b', 'debit', 5, 'USD', NULL, '2026-12-01T00:00:00.000001Z');",
        ] {
            script(&mut pool.acquire().await.unwrap(), sql).await;
        }

        // Reading does not upgrade.
        let old = PostgresLedgerStore::connect_existing(&url).await.unwrap();
        let held: JournalEntry = old.get_entry("h").await.unwrap();
        assert_eq!(old.read_snapshot().await.unwrap().entries.len(), 1);
        let newest = "SELECT MAX(version)::bigint FROM meridian_pg_migrations";
        assert_eq!(count(&pool, newest).await, 2);

        let mut request = hold("k", "a", "b", 5);
        request.expires_at = held.expires_at;
        query("INSERT INTO idempotency_keys VALUES ('post_entry', 'k', $1, $2, 'h', $3)")
            .bind(canonical_request_hash(&request).unwrap())
            .bind(serde_json::to_string(&held).unwrap())
            .bind("2026-12-01T00:00:00.000001Z")
            .execute(&pool)
            .await
            .unwrap();

        let store = PostgresLedgerStore::connect(&url).await.unwrap();
        assert_eq!(count(&pool, newest).await, 3);
        let replay = store.post_entry(&request).await.unwrap();
        assert!(replay.idempotent_replay);
        assert_eq!(replay.entry, held);
        assert_eq!(store.due_hold_ids().await.unwrap(), ["h"]);
        let expired = store.expire_hold("h").await.unwrap().unwrap();
        assert_eq!(expired.status, EntryStatus::Voided);
        store.post_entry(&transfer("new", "a", "b", 3)).await.unwrap();
        let first = PageRequest {
            limit: Some(1),
            after: None,
        };
        let page = store.account_postings_page("a", &first).await.unwrap();
        assert_eq!(page.next.as_deref(), Some("p1"));
    })
    .await;
}

async fn consumer(pg: &PostgresLedgerStore, publication: &str, batch_size: i32) -> PgCdcConsumer {
    // Slots belong to the whole server, so their names must differ between tests.
    let database: String = query_scalar("SELECT current_database()::text")
        .fetch_one(pg.pool())
        .await
        .unwrap();
    let consumer = PgCdcConsumer::new(
        pg.pool().clone(),
        CdcConfig {
            publication: publication.into(),
            slot_name: format!("s_{database}"),
            batch_size,
            poll_interval: Duration::from_millis(1),
        },
    )
    .unwrap();
    consumer.ensure_publication_and_slot().await.unwrap();
    consumer
}

/// The aggregates of the outbox events in `batch`.
fn announced(batch: &CdcBatch) -> Vec<String> {
    batch
        .events
        .iter()
        .filter_map(|e| match &e.payload {
            CdcPayload::Outbox(o) => Some(o.aggregate_id.clone()),
            CdcPayload::Audit(_) => None,
        })
        .collect()
}

async fn confirmed(pg: &PostgresLedgerStore, consumer: &PgCdcConsumer) -> PgLsn {
    let lsn: String = query_scalar(
        "SELECT confirmed_flush_lsn::text FROM pg_replication_slots WHERE slot_name = $1",
    )
    .bind(&consumer.config().slot_name)
    .fetch_one(pg.pool())
    .await
    .unwrap();
    PgLsn::parse(&lsn).unwrap()
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires MERIDIAN_TEST_POSTGRES_URL with wal_level=logical"]
async fn cdc_repeats_only_what_was_not_acknowledged() {
    with_postgres(|url| async move {
        let (
            pg,
            Ledger {
                store, alice, bob, ..
            },
        ) = open(&url).await;
        for batch_size in [256, 1] {
            let mut reader = consumer(&pg, "meridian_cdc_pub", batch_size).await;
            let mut ids = Vec::new();
            for i in 0..3 {
                let request = transfer(&format!("{batch_size}-{i}"), &alice, &bob, 1);
                ids.push(store.post_entry(&request).await.unwrap().entry.id);
            }
            let mut seen = Vec::new();
            while seen.len() < 3 {
                let lost = reader.poll_batch().await.unwrap();
                // The process dies before acknowledging: its successor gets the same events, whole
                // transactions with the audit record as well as the outbox event.
                reader = consumer(&pg, "meridian_cdc_pub", batch_size).await;
                let batch = reader.poll_batch().await.unwrap();
                assert_eq!(announced(&batch), announced(&lost));
                assert_eq!(batch.events.len(), 2 * announced(&batch).len());
                assert!(!batch.events.is_empty());
                reader.acknowledge(&batch).await.unwrap();
                seen.extend(announced(&batch));
            }
            assert_eq!(seen, ids);
            // Nothing is repeated, not even by a new process.
            for _ in 0..2 {
                let batch = reader.poll_batch().await.unwrap();
                assert!(batch.events.is_empty());
                reader.acknowledge(&batch).await.unwrap();
                reader = consumer(&pg, "meridian_cdc_pub", batch_size).await;
            }
            reader.drop_slot().await.unwrap();
        }
    })
    .await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires MERIDIAN_TEST_POSTGRES_URL with wal_level=logical"]
async fn cdc_passes_large_and_eventless_transactions_but_never_an_open_one() {
    with_postgres(|url| async move {
        let (
            pg,
            Ledger {
                store, alice, bob, ..
            },
        ) = open(&url).await;
        let mut reader = consumer(&pg, "meridian_cdc_pub", 2).await;

        // One transaction far larger than a batch.
        script(
            &mut pg.pool().acquire().await.unwrap(),
            "INSERT INTO outbox_events
             SELECT 'big-' || i, 'x', 'big', '{}', '2026-12-01T00:00:00Z'
             FROM generate_series(1, 50) i",
        )
        .await;
        let big = reader.poll_batch().await.unwrap();
        assert_eq!(big.events.len(), 50);
        reader.acknowledge(&big).await.unwrap();

        // A published table changes, but no event results.
        script(
            &mut pg.pool().acquire().await.unwrap(),
            "UPDATE outbox_events SET event_type = 'y' WHERE id = 'big-1'",
        )
        .await;
        let before = confirmed(&pg, &reader).await;
        let none = reader.poll_batch().await.unwrap();
        assert!(none.events.is_empty());
        reader.acknowledge(&none).await.unwrap();
        let after_update = confirmed(&pg, &reader).await;
        assert!(after_update > before);

        // Tables that are not published still fill the log the slot retains. Meanwhile an event is
        // written but not yet committed: moving on must not lose it.
        let mut open = pg.pool().begin().await.unwrap();
        script(
            &mut open,
            "INSERT INTO outbox_events VALUES ('slow', 'x', 'slow', '{}', '2026-12-01T00:00:00Z')",
        )
        .await;
        script(
            &mut pg.pool().acquire().await.unwrap(),
            "CREATE TABLE noise AS SELECT i FROM generate_series(1, 1000) i",
        )
        .await;
        let none = reader.poll_batch().await.unwrap();
        assert!(none.events.is_empty());
        reader.acknowledge(&none).await.unwrap();
        assert!(confirmed(&pg, &reader).await > after_update);
        open.commit().await.unwrap();
        let slow = reader.poll_batch().await.unwrap();
        assert_eq!(announced(&slow), ["slow"]);
        reader.acknowledge(&slow).await.unwrap();

        let posted = store.post_entry(&transfer("t", &alice, &bob, 1)).await;
        let next = reader.poll_batch().await.unwrap();
        assert_eq!(announced(&next), [posted.unwrap().entry.id]);
        reader.drop_slot().await.unwrap();
    })
    .await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires MERIDIAN_TEST_POSTGRES_URL with wal_level=logical"]
async fn cdc_accepts_a_publication_name_with_capitals() {
    with_postgres(|url| async move {
        let (pg, ledger) = open(&url).await;
        let first = consumer(&pg, "MyPub", 10).await;
        // The second start finds both; several at once do not trip over each other either.
        let mut second = consumer(&pg, "MyPub", 10).await;
        let names: Vec<String> = query_scalar("SELECT pubname::text FROM pg_publication")
            .fetch_all(pg.pool())
            .await
            .unwrap();
        assert_eq!(names, ["MyPub"]);
        let account = open_account(&ledger.store, "N", AccountType::Asset, "USD", false).await;
        let batch = second.poll_batch().await.unwrap();
        assert!(matches!(
            &batch.events[0].payload,
            CdcPayload::Audit(a) if a.entity_id == account
        ));
        first.drop_slot().await.unwrap();
        let (a, b, c) = tokio::join!(
            consumer(&pg, "Other", 10),
            consumer(&pg, "Other", 10),
            consumer(&pg, "Other", 10)
        );
        drop((a, b));
        c.drop_slot().await.unwrap();
    })
    .await;
}
