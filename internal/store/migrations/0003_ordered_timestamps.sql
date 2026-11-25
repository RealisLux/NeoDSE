-- File purpose: Normalizes stored instants for chronological comparison and indexing.
-- Copyright (c) 2026 RealisLux
-- SPDX-License-Identifier: MIT
-- Project: https://github.com/RealisLux/NeoDSE

-- Apply only to database-owned instants. Agent reports carry protocol strings,
-- and schedule checkpoints identify local calendar occurrences.
UPDATE schema_migrations SET applied_at = store_timestamp(applied_at);
UPDATE agent_credentials SET created_at = store_timestamp(created_at), updated_at = store_timestamp(updated_at);
UPDATE desired_states SET updated_at = store_timestamp(updated_at);
UPDATE agent_status SET last_seen = store_timestamp(last_seen);
UPDATE service_accounts SET created_at = store_timestamp(created_at), updated_at = store_timestamp(updated_at),
    expires_at = store_timestamp(expires_at), last_used_at = store_timestamp(last_used_at);
UPDATE command_events SET created_at = store_timestamp(created_at), updated_at = store_timestamp(updated_at);
UPDATE command_receipts SET reported_at = store_timestamp(reported_at);
UPDATE pending_deliveries SET created_at = store_timestamp(created_at), expires_at = store_timestamp(expires_at);

-- For indexed comparisons the original value must equal its canonical UTC form.
-- Normalize whole seconds and format the fraction separately to keep all nine digits.
ALTER TABLE command_events ADD CHECK (
    created_at IS (strftime('%FT%T', substr(created_at,1,19), '+0 seconds') || printf('.%09uZ', substr(created_at,21,9)))
);
ALTER TABLE pending_deliveries ADD CHECK (
    created_at IS (strftime('%FT%T', substr(created_at,1,19), '+0 seconds') || printf('.%09uZ', substr(created_at,21,9))) AND
    expires_at IS (strftime('%FT%T', substr(expires_at,1,19), '+0 seconds') || printf('.%09uZ', substr(expires_at,21,9)))
);
ALTER TABLE service_accounts ADD CHECK (
    last_used_at IS (strftime('%FT%T', substr(last_used_at,1,19), '+0 seconds') || printf('.%09uZ', substr(last_used_at,21,9)))
);
CREATE INDEX pending_deliveries_expiry ON pending_deliveries(expires_at);
