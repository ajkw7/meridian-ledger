-- Enable full row images for logical replication / CDC on outbox and audit streams.
ALTER TABLE outbox_events REPLICA IDENTITY FULL;
ALTER TABLE audit_log REPLICA IDENTITY FULL;

