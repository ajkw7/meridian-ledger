use meridian_core::LedgerError;
use rusqlite::{Connection, Transaction};

use crate::sqlite::map_sqlite_err;

/// Schema changes in the order they were released: entry `n` takes a database from
/// `user_version` `n` to `n + 1`. Append new entries; never edit or reorder released ones.
pub const MIGRATIONS: &[&str] = &[
    // Files written before versioning have these tables but `user_version` 0, so this first step
    // must stay a no-op for them.
    SCHEMA_SQL,
    "ALTER TABLE journal_entries ADD COLUMN void_reason TEXT;",
    "CREATE INDEX idx_journal_entries_open_holds
         ON journal_entries(created_at, id)
         WHERE status = 'pending';",
    "ALTER TABLE journal_entries ADD COLUMN expires_at TEXT;
     CREATE INDEX idx_journal_entries_expiring_holds
         ON journal_entries(expires_at, id)
         WHERE status = 'pending' AND expires_at IS NOT NULL;",
];

pub(crate) fn schema_version(conn: &Connection) -> Result<i64, LedgerError> {
    conn.query_row("PRAGMA user_version", [], |r| r.get(0))
        .map_err(map_sqlite_err)
}

/// Applies the migrations `tx`'s database has not seen yet. The version is read and written inside
/// `tx`, so concurrent openers cannot apply a step twice and a failed step leaves nothing behind.
pub(crate) fn migrate_in_tx(tx: &Transaction<'_>, migrations: &[&str]) -> Result<(), LedgerError> {
    let version = schema_version(tx)?;
    let pending = usize::try_from(version)
        .ok()
        .and_then(|v| migrations.get(v..))
        .ok_or_else(|| {
            LedgerError::InvalidInput(format!(
                "database schema version {version} is not supported: this build knows versions up to {}",
                migrations.len()
            ))
        })?;
    for sql in pending {
        tx.execute_batch(sql).map_err(map_sqlite_err)?;
    }
    tx.pragma_update(None, "user_version", migrations.len() as i64)
        .map_err(map_sqlite_err)
}

/// Schema version 1.
pub const SCHEMA_SQL: &str = r#"
CREATE TABLE IF NOT EXISTS currencies (
    code TEXT PRIMARY KEY,
    exponent INTEGER NOT NULL CHECK(exponent BETWEEN 0 AND 8),
    name TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS accounts (
    id TEXT PRIMARY KEY,
    code TEXT NOT NULL UNIQUE,
    name TEXT NOT NULL,
    account_type TEXT NOT NULL CHECK(account_type IN ('asset','liability','equity','revenue','expense')),
    currency TEXT NOT NULL REFERENCES currencies(code),
    allow_negative INTEGER NOT NULL DEFAULT 0,
    min_balance INTEGER,
    max_balance INTEGER,
    frozen INTEGER NOT NULL DEFAULT 0,
    posted_balance INTEGER NOT NULL DEFAULT 0,
    pending_increase INTEGER NOT NULL DEFAULT 0,
    pending_decrease INTEGER NOT NULL DEFAULT 0,
    version INTEGER NOT NULL DEFAULT 1,
    metadata_json TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS journal_entries (
    id TEXT PRIMARY KEY,
    status TEXT NOT NULL CHECK(status IN ('pending','posted','captured','voided')),
    description TEXT NOT NULL,
    external_ref TEXT,
    reverses_entry_id TEXT REFERENCES journal_entries(id),
    settled_entry_id TEXT REFERENCES journal_entries(id),
    fx_quote_json TEXT,
    metadata_json TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_journal_entries_reverses
    ON journal_entries(reverses_entry_id)
    WHERE reverses_entry_id IS NOT NULL;

CREATE TABLE IF NOT EXISTS postings (
    id TEXT PRIMARY KEY,
    entry_id TEXT NOT NULL REFERENCES journal_entries(id),
    ordinal INTEGER NOT NULL,
    account_id TEXT NOT NULL REFERENCES accounts(id),
    direction TEXT NOT NULL CHECK(direction IN ('debit','credit')),
    amount INTEGER NOT NULL CHECK(amount > 0),
    currency TEXT NOT NULL REFERENCES currencies(code),
    memo TEXT,
    created_at TEXT NOT NULL,
    UNIQUE(entry_id, ordinal)
);

CREATE INDEX IF NOT EXISTS idx_postings_account_created ON postings(account_id, created_at);
CREATE INDEX IF NOT EXISTS idx_postings_entry ON postings(entry_id);

CREATE TABLE IF NOT EXISTS idempotency_keys (
    scope TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    request_hash TEXT NOT NULL,
    response_json TEXT NOT NULL,
    journal_entry_id TEXT,
    created_at TEXT NOT NULL,
    PRIMARY KEY(scope, idempotency_key)
);

CREATE TABLE IF NOT EXISTS audit_log (
    seq INTEGER PRIMARY KEY,
    timestamp TEXT NOT NULL,
    event_type TEXT NOT NULL,
    actor TEXT NOT NULL,
    entity_type TEXT NOT NULL,
    entity_id TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    prev_hash TEXT NOT NULL,
    entry_hash TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS outbox_events (
    id TEXT PRIMARY KEY,
    event_type TEXT NOT NULL,
    aggregate_id TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS webhook_endpoints (
    id TEXT PRIMARY KEY,
    url TEXT NOT NULL,
    secret TEXT NOT NULL,
    event_types_json TEXT NOT NULL,
    active INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS webhook_deliveries (
    id TEXT PRIMARY KEY,
    outbox_event_id TEXT NOT NULL REFERENCES outbox_events(id),
    endpoint_id TEXT NOT NULL REFERENCES webhook_endpoints(id),
    status TEXT NOT NULL CHECK(status IN ('pending','in_flight','delivered','dead_letter')),
    attempts INTEGER NOT NULL DEFAULT 0,
    max_attempts INTEGER NOT NULL DEFAULT 5,
    next_attempt_at TEXT NOT NULL,
    last_http_status INTEGER,
    last_error TEXT,
    locked_by TEXT,
    locked_until TEXT,
    delivered_at TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    UNIQUE(outbox_event_id, endpoint_id)
);

CREATE INDEX IF NOT EXISTS idx_webhook_deliveries_due
    ON webhook_deliveries(status, next_attempt_at);
"#;

pub const TRIGGERS_SQL: &str = r#"
CREATE TRIGGER IF NOT EXISTS trg_postings_no_update
BEFORE UPDATE ON postings
BEGIN
    SELECT RAISE(ABORT, 'postings are immutable');
END;

CREATE TRIGGER IF NOT EXISTS trg_postings_no_delete
BEFORE DELETE ON postings
BEGIN
    SELECT RAISE(ABORT, 'postings cannot be deleted');
END;

CREATE TRIGGER IF NOT EXISTS trg_audit_log_no_update
BEFORE UPDATE ON audit_log
BEGIN
    SELECT RAISE(ABORT, 'audit_log is append-only');
END;

CREATE TRIGGER IF NOT EXISTS trg_audit_log_no_delete
BEFORE DELETE ON audit_log
BEGIN
    SELECT RAISE(ABORT, 'audit_log records cannot be deleted');
END;

CREATE TRIGGER IF NOT EXISTS trg_journal_entries_no_delete
BEFORE DELETE ON journal_entries
BEGIN
    SELECT RAISE(ABORT, 'journal_entries cannot be deleted');
END;

CREATE TRIGGER IF NOT EXISTS trg_journal_entries_immutable_after_settled
BEFORE UPDATE ON journal_entries
BEGIN
    SELECT CASE
        WHEN OLD.status != 'pending'
            THEN RAISE(ABORT, 'settled journal entries are immutable')
        WHEN NEW.description != OLD.description
             OR COALESCE(NEW.external_ref, '') != COALESCE(OLD.external_ref, '')
             OR COALESCE(NEW.reverses_entry_id, '') != COALESCE(OLD.reverses_entry_id, '')
             OR NEW.created_at != OLD.created_at
            THEN RAISE(ABORT, 'journal entry core fields are immutable')
    END;
END;

CREATE TRIGGER IF NOT EXISTS trg_journal_entries_expiry_immutable
BEFORE UPDATE OF expires_at ON journal_entries
WHEN NEW.expires_at IS NOT OLD.expires_at
BEGIN
    SELECT RAISE(ABORT, 'hold expiry is immutable');
END;
"#;

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn failed_migration_leaves_the_database_unchanged() {
        let mut conn = Connection::open_in_memory().unwrap();
        let tx = conn.transaction().unwrap();
        migrate_in_tx(&tx, &MIGRATIONS[..1]).unwrap();
        tx.commit().unwrap();

        let tx = conn.transaction().unwrap();
        let steps = [
            MIGRATIONS[0],
            "CREATE TABLE half_done (x);",
            "ALTER TABLE missing ADD y;",
        ];
        assert!(migrate_in_tx(&tx, &steps).is_err());
        drop(tx);

        assert_eq!(schema_version(&conn).unwrap(), 1);
        let leftovers: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM sqlite_master WHERE name = 'half_done'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(leftovers, 0);
    }
}
