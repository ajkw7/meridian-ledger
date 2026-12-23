-- Every ledger write locks this empty table first, so that writers queue here instead of failing
-- on the audit head. A table of its own, because vacuum and DDL also lock the real ones.
CREATE TABLE IF NOT EXISTS meridian_write_lock ();

-- Timestamps and account codes are compared and sorted as text. Compare them by byte, as SQLite
-- does, whatever locale the database was created with.
ALTER TABLE accounts ALTER COLUMN code TYPE TEXT COLLATE "C";
ALTER TABLE journal_entries
    ALTER COLUMN created_at TYPE TEXT COLLATE "C",
    ALTER COLUMN expires_at TYPE TEXT COLLATE "C";
ALTER TABLE postings ALTER COLUMN created_at TYPE TEXT COLLATE "C";
ALTER TABLE idempotency_keys ALTER COLUMN created_at TYPE TEXT COLLATE "C";
ALTER TABLE outbox_events ALTER COLUMN created_at TYPE TEXT COLLATE "C";
ALTER TABLE webhook_endpoints ALTER COLUMN created_at TYPE TEXT COLLATE "C";
ALTER TABLE webhook_deliveries
    ALTER COLUMN created_at TYPE TEXT COLLATE "C",
    ALTER COLUMN next_attempt_at TYPE TEXT COLLATE "C",
    ALTER COLUMN locked_until TYPE TEXT COLLATE "C";
