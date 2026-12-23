-- +goose Up
-- Intermind v1.4 Track 1 (H2-05): Two-phase outbox relay claim lease columns and
-- RLS-scoped atomic claim function cp.claim_outbox_batch for cp_role (NOBYPASSRLS).
-- Note: schema `cp` is pre-created by deploy/compose/init/00_init_schemas_roles.sql.

ALTER TABLE cp.outbox_events
    ADD COLUMN IF NOT EXISTS claim_owner      TEXT,
    ADD COLUMN IF NOT EXISTS claim_expires_at TIMESTAMPTZ,
    ADD COLUMN IF NOT EXISTS attempt_count    INT NOT NULL DEFAULT 0;

CREATE INDEX IF NOT EXISTS idx_cp_outbox_claimable
    ON cp.outbox_events (workspace_id, next_retry_at, claim_expires_at, created_at)
    WHERE published_at IS NULL;

-- +goose StatementBegin
CREATE OR REPLACE FUNCTION cp.claim_outbox_batch(
    p_workspace_id  UUID,
    p_owner         TEXT,
    p_limit         INT,
    p_lease_seconds INT
)
RETURNS TABLE (
    id               UUID,
    workspace_id     UUID,
    event_type       TEXT,
    subject          TEXT,
    aggregate_urn    TEXT,
    payload          JSONB,
    created_at       TIMESTAMPTZ,
    published_at     TIMESTAMPTZ,
    attempt_count    INT,
    last_error       TEXT,
    next_retry_at    TIMESTAMPTZ,
    claim_owner      TEXT,
    claim_expires_at TIMESTAMPTZ
)
LANGUAGE plpgsql
AS $$
DECLARE
    v_limit INT := GREATEST(1, LEAST(COALESCE(p_limit, 100), 1000));
    v_lease INT := GREATEST(1, LEAST(COALESCE(p_lease_seconds, 30), 600));
BEGIN
    IF p_workspace_id IS NULL THEN
        RAISE EXCEPTION 'p_workspace_id is required';
    END IF;
    IF p_owner IS NULL OR btrim(p_owner) = '' THEN
        RAISE EXCEPTION 'p_owner is required';
    END IF;

    PERFORM set_config('app.current_workspace_id', p_workspace_id::text, true);

    RETURN QUERY
    WITH claimed AS (
        SELECT o.id, o.created_at
        FROM cp.outbox_events o
        WHERE o.workspace_id = p_workspace_id
          AND o.published_at IS NULL
          AND o.next_retry_at <= NOW()
          AND (o.claim_expires_at IS NULL OR o.claim_expires_at <= NOW())
        ORDER BY o.created_at ASC
        LIMIT v_limit
        FOR UPDATE SKIP LOCKED
    )
    UPDATE cp.outbox_events o
    SET claim_owner      = p_owner,
        claim_expires_at = NOW() + make_interval(secs => v_lease),
        attempt_count    = o.attempt_count + 1,
        attempts         = o.attempts + 1
    FROM claimed c
    WHERE o.id = c.id
      AND o.created_at = c.created_at
    RETURNING
        o.id,
        o.workspace_id,
        o.event_type,
        o.subject,
        o.aggregate_urn,
        o.payload,
        o.created_at,
        o.published_at,
        o.attempt_count,
        COALESCE(o.last_error, ''),
        o.next_retry_at,
        o.claim_owner,
        o.claim_expires_at;
END;
$$;
-- +goose StatementEnd

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'cp_role') THEN
        GRANT EXECUTE ON FUNCTION cp.claim_outbox_batch(UUID, TEXT, INT, INT) TO cp_role;
    END IF;
END $$;

-- +goose Down
DROP FUNCTION IF EXISTS cp.claim_outbox_batch(UUID, TEXT, INT, INT);
DROP INDEX IF EXISTS cp.idx_cp_outbox_claimable;

ALTER TABLE cp.outbox_events
    DROP COLUMN IF EXISTS attempt_count,
    DROP COLUMN IF EXISTS claim_expires_at,
    DROP COLUMN IF EXISTS claim_owner;
