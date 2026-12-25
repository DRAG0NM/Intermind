-- +goose Up
-- Intermind v1.7.0 Track 2 (H3-01, H3-04, H3-05):
-- 1. Explicit schema & table grants + default privileges for cp_role.
-- 2. SECURITY DEFINER workspace discovery function cp.list_pending_outbox_workspaces.
-- 3. Transactional failover idempotency ledger cp.failover_executions with FORCE RLS.

-- 1. Failover executions idempotency table with FORCE RLS.
CREATE TABLE IF NOT EXISTS cp.failover_executions (
    workspace_id    UUID NOT NULL,
    idempotency_key TEXT NOT NULL,
    source_region   TEXT NOT NULL,
    target_region   TEXT NOT NULL,
    new_epoch       BIGINT NOT NULL,
    result_json     JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (workspace_id, idempotency_key)
);

CREATE INDEX IF NOT EXISTS idx_cp_failover_executions_ws_created
    ON cp.failover_executions (workspace_id, created_at DESC);

ALTER TABLE cp.failover_executions ENABLE ROW LEVEL SECURITY;
ALTER TABLE cp.failover_executions FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS failover_executions_ws_isolation ON cp.failover_executions;
CREATE POLICY failover_executions_ws_isolation ON cp.failover_executions
    USING (workspace_id = current_setting('app.current_workspace_id', true)::uuid)
    WITH CHECK (workspace_id = current_setting('app.current_workspace_id', true)::uuid);

-- 2. Outbox pending workspace discovery for restarted/multi-replica OutboxRelay under FORCE RLS.
-- +goose StatementBegin
CREATE OR REPLACE FUNCTION cp.list_pending_outbox_workspaces(
    p_limit INT DEFAULT 100
)
RETURNS TABLE (workspace_id UUID)
LANGUAGE sql
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
    SELECT DISTINCT o.workspace_id
    FROM cp.outbox_events o
    WHERE o.published_at IS NULL
    ORDER BY o.workspace_id ASC
    LIMIT GREATEST(1, LEAST(COALESCE(p_limit, 100), 1000));
$$;
-- +goose StatementEnd

REVOKE ALL ON FUNCTION cp.list_pending_outbox_workspaces(INT) FROM PUBLIC;

-- 3. Explicit least-privilege grants & default privileges for cp_role (preserving outbox default partition lock).
-- +goose StatementBegin
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'cp_role') THEN
        GRANT USAGE ON SCHEMA cp TO cp_role;
        GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA cp TO cp_role;
        ALTER DEFAULT PRIVILEGES IN SCHEMA cp
            GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO cp_role;
        IF to_regclass('cp.outbox_events_default') IS NOT NULL THEN
            REVOKE ALL ON cp.outbox_events_default FROM cp_role;
        END IF;
        GRANT EXECUTE ON FUNCTION cp.list_pending_outbox_workspaces(INT) TO cp_role;
    END IF;
END $$;
-- +goose StatementEnd

-- +goose Down
DROP FUNCTION IF EXISTS cp.list_pending_outbox_workspaces(INT);
DROP TABLE IF EXISTS cp.failover_executions;
