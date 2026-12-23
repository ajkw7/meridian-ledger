-- Initial PostgreSQL schema for meridian-ledger.
-- Stores UUIDs, RFC 3339 timestamps, and JSON payloads as TEXT so SHA-256
-- audit hash chains and request hashes match SQLite WAL byte-for-byte.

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
    allow_negative BOOLEAN NOT NULL DEFAULT FALSE,
    min_balance BIGINT,
    max_balance BIGINT,
    frozen BOOLEAN NOT NULL DEFAULT FALSE,
    posted_balance BIGINT NOT NULL DEFAULT 0,
    pending_increase BIGINT NOT NULL DEFAULT 0,
    pending_decrease BIGINT NOT NULL DEFAULT 0,
    version BIGINT NOT NULL DEFAULT 1,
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
    void_reason TEXT,
    expires_at TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_journal_entries_reverses
    ON journal_entries(reverses_entry_id)
    WHERE reverses_entry_id IS NOT NULL;

CREATE INDEX IF NOT EXISTS idx_journal_entries_open_holds
    ON journal_entries(created_at, id)
    WHERE status = 'pending';

CREATE INDEX IF NOT EXISTS idx_journal_entries_expiring_holds
    ON journal_entries(expires_at, id)
    WHERE status = 'pending' AND expires_at IS NOT NULL;

CREATE TABLE IF NOT EXISTS postings (
    id TEXT PRIMARY KEY,
    entry_id TEXT NOT NULL REFERENCES journal_entries(id),
    ordinal INTEGER NOT NULL,
    account_id TEXT NOT NULL REFERENCES accounts(id),
    direction TEXT NOT NULL CHECK(direction IN ('debit','credit')),
    amount BIGINT NOT NULL CHECK(amount > 0),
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
    seq BIGINT PRIMARY KEY,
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
    active BOOLEAN NOT NULL DEFAULT TRUE,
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

-- Immutability triggers mirroring the SQLite WAL schema.

CREATE OR REPLACE FUNCTION meridian_forbid_mutation() RETURNS trigger AS $$
BEGIN
    RAISE EXCEPTION '%', TG_ARGV[0];
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS trg_postings_no_update ON postings;
CREATE TRIGGER trg_postings_no_update
    BEFORE UPDATE ON postings
    FOR EACH ROW EXECUTE FUNCTION meridian_forbid_mutation('postings are immutable');

DROP TRIGGER IF EXISTS trg_postings_no_delete ON postings;
CREATE TRIGGER trg_postings_no_delete
    BEFORE DELETE ON postings
    FOR EACH ROW EXECUTE FUNCTION meridian_forbid_mutation('postings cannot be deleted');

DROP TRIGGER IF EXISTS trg_audit_log_no_update ON audit_log;
CREATE TRIGGER trg_audit_log_no_update
    BEFORE UPDATE ON audit_log
    FOR EACH ROW EXECUTE FUNCTION meridian_forbid_mutation('audit_log is append-only');

DROP TRIGGER IF EXISTS trg_audit_log_no_delete ON audit_log;
CREATE TRIGGER trg_audit_log_no_delete
    BEFORE DELETE ON audit_log
    FOR EACH ROW EXECUTE FUNCTION meridian_forbid_mutation('audit_log records cannot be deleted');

DROP TRIGGER IF EXISTS trg_journal_entries_no_delete ON journal_entries;
CREATE TRIGGER trg_journal_entries_no_delete
    BEFORE DELETE ON journal_entries
    FOR EACH ROW EXECUTE FUNCTION meridian_forbid_mutation('journal_entries cannot be deleted');

CREATE OR REPLACE FUNCTION meridian_guard_journal_entry_update() RETURNS trigger AS $$
BEGIN
    IF OLD.status <> 'pending' THEN
        RAISE EXCEPTION 'settled journal entries are immutable';
    END IF;
    IF NEW.description <> OLD.description
       OR COALESCE(NEW.external_ref, '') <> COALESCE(OLD.external_ref, '')
       OR COALESCE(NEW.reverses_entry_id, '') <> COALESCE(OLD.reverses_entry_id, '')
       OR NEW.created_at <> OLD.created_at THEN
        RAISE EXCEPTION 'journal entry core fields are immutable';
    END IF;
    IF NEW.expires_at IS DISTINCT FROM OLD.expires_at THEN
        RAISE EXCEPTION 'hold expiry is immutable';
    END IF;
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS trg_journal_entries_immutable ON journal_entries;
CREATE TRIGGER trg_journal_entries_immutable
    BEFORE UPDATE ON journal_entries
    FOR EACH ROW EXECUTE FUNCTION meridian_guard_journal_entry_update();

