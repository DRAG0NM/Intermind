-- +goose Up
-- Intermind v1.9.0 Track 1 (H3-04 residual):
-- Keyset-paginated outbox pending workspace discovery so 100+ stale pointers
-- in cp.outbox_pending_workspaces can never starve newly appended workspaces.

CREATE INDEX IF NOT EXISTS idx_cp_outbox_pending_ws_cursor
    ON cp.outbox_pending_workspaces (updated_at ASC, workspace_id ASC);

-- +goose StatementBegin
CREATE OR REPLACE FUNCTION cp.list_pending_outbox_workspaces_after(
    p_after_updated_at   TIMESTAMPTZ DEFAULT NULL,
    p_after_workspace_id UUID DEFAULT NULL,
    p_limit              INT DEFAULT 100
)
RETURNS TABLE (
    workspace_id UUID,
    updated_at   TIMESTAMPTZ
)
LANGUAGE sql
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
    SELECT p.workspace_id, p.updated_at
    FROM cp.outbox_pending_workspaces p
    WHERE (
        p_after_updated_at IS NULL
        OR p_after_workspace_id IS NULL
        OR (p.updated_at, p.workspace_id) > (p_after_updated_at, p_after_workspace_id)
    )
    ORDER BY p.updated_at ASC, p.workspace_id ASC
    LIMIT GREATEST(1, LEAST(COALESCE(p_limit, 100), 1000));
$$;
-- +goose StatementEnd

REVOKE ALL ON FUNCTION cp.list_pending_outbox_workspaces_after(TIMESTAMPTZ, UUID, INT) FROM PUBLIC;

-- +goose StatementBegin
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'cp_role') THEN
        GRANT EXECUTE ON FUNCTION cp.list_pending_outbox_workspaces_after(TIMESTAMPTZ, UUID, INT) TO cp_role;
    END IF;
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'cp_migrator') THEN
        GRANT EXECUTE ON FUNCTION cp.list_pending_outbox_workspaces_after(TIMESTAMPTZ, UUID, INT) TO cp_migrator;
    END IF;
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'postgres') THEN
        GRANT EXECUTE ON FUNCTION cp.list_pending_outbox_workspaces_after(TIMESTAMPTZ, UUID, INT) TO postgres;
    END IF;
END $$;
-- +goose StatementEnd

-- +goose Down
DROP FUNCTION IF EXISTS cp.list_pending_outbox_workspaces_after(TIMESTAMPTZ, UUID, INT);
DROP INDEX IF EXISTS cp.idx_cp_outbox_pending_ws_cursor;
