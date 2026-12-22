-- +goose Up
-- Intermind v1.2 Track 1: Add persistent relay tracking columns and pending partial index
-- to cp.outbox_events for transactional FOR UPDATE SKIP LOCKED polling.
-- Note: schema `cp` is pre-created by deploy/compose/init/00_init_schemas_roles.sql.

ALTER TABLE cp.outbox_events
    ADD COLUMN IF NOT EXISTS published_at  TIMESTAMPTZ,
    ADD COLUMN IF NOT EXISTS attempts      INT NOT NULL DEFAULT 0,
    ADD COLUMN IF NOT EXISTS last_error    TEXT,
    ADD COLUMN IF NOT EXISTS next_retry_at TIMESTAMPTZ NOT NULL DEFAULT now();

CREATE INDEX IF NOT EXISTS idx_cp_outbox_pending
    ON cp.outbox_events (next_retry_at, created_at)
    WHERE published_at IS NULL;

-- +goose Down
DROP INDEX IF EXISTS cp.idx_cp_outbox_pending;

ALTER TABLE cp.outbox_events
    DROP COLUMN IF EXISTS next_retry_at,
    DROP COLUMN IF EXISTS last_error,
    DROP COLUMN IF EXISTS attempts,
    DROP COLUMN IF EXISTS published_at;
