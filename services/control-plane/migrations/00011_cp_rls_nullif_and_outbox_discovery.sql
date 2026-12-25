-- +goose Up
-- Intermind v1.8.0 Track 1 (H3-04, H3-01):
-- 1. Harden cp.outbox_events (and cp.outbox_events_default + cp.* workspace RLS policies)
--    with NULLIF(current_setting('app.current_workspace_id', true), '')::uuid so unset/reset
--    session GUCs return 0 rows cleanly instead of throwing 22P02 invalid_text_representation.
-- 2. Create non-tenant-sensitive pointer table cp.outbox_pending_workspaces protected by
--    role-scoped FORCE RLS (cp_role, cp_migrator, postgres) containing opaque workspace UUIDs only.
-- 3. Attach an AFTER INSERT trigger on cp.outbox_events so both PgOutboxStore.Append and
--    direct transactional outbox inserts (e.g. topology) populate cp.outbox_pending_workspaces.
-- 4. Update cp.list_pending_outbox_workspaces to query cp.outbox_pending_workspaces cleanly
--    under cp_role (NOBYPASSRLS + FORCE RLS) without requiring superuser ownership.

-- 1. Update cp.outbox_events & cp.outbox_events_default RLS policies to NULLIF(..., '')::uuid.
ALTER TABLE cp.outbox_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE cp.outbox_events FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS outbox_events_ws_isolation ON cp.outbox_events;
CREATE POLICY outbox_events_ws_isolation ON cp.outbox_events
    USING (workspace_id = NULLIF(current_setting('app.current_workspace_id', true), '')::uuid)
    WITH CHECK (workspace_id = NULLIF(current_setting('app.current_workspace_id', true), '')::uuid);

ALTER TABLE cp.outbox_events_default ENABLE ROW LEVEL SECURITY;
ALTER TABLE cp.outbox_events_default FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS outbox_events_default_ws_isolation ON cp.outbox_events_default;
CREATE POLICY outbox_events_default_ws_isolation ON cp.outbox_events_default
    USING (workspace_id = NULLIF(current_setting('app.current_workspace_id', true), '')::uuid)
    WITH CHECK (workspace_id = NULLIF(current_setting('app.current_workspace_id', true), '')::uuid);

-- Also harden remaining cp.* workspace RLS policies against empty-string GUC 22P02 after SET LOCAL reset.
-- +goose StatementBegin
DO $$
DECLARE
    tbl RECORD;
BEGIN
    IF to_regclass('cp.workspaces') IS NOT NULL THEN
        DROP POLICY IF EXISTS workspaces_ws_isolation ON cp.workspaces;
        CREATE POLICY workspaces_ws_isolation ON cp.workspaces
            USING (id = NULLIF(current_setting('app.current_workspace_id', true), '')::uuid)
            WITH CHECK (id = NULLIF(current_setting('app.current_workspace_id', true), '')::uuid);
    END IF;

    FOR tbl IN
        SELECT * FROM (VALUES
            ('cp.iam_roles',            'iam_roles_ws_isolation'),
            ('cp.managed_hosts',        'managed_hosts_ws_isolation'),
            ('cp.site_tunnels',         'site_tunnels_ws_isolation'),
            ('cp.topology_nodes',       'topology_nodes_ws_isolation'),
            ('cp.topology_edges',       'topology_edges_ws_isolation'),
            ('cp.alert_observations',   'alert_observations_ws_isolation'),
            ('cp.audit_logs',           'audit_logs_ws_isolation'),
            ('cp.legal_holds',          'legal_holds_ws_isolation'),
            ('cp.k8s_deployments',      'k8s_deployments_ws_isolation'),
            ('cp.db_instances',         'db_instances_ws_isolation'),
            ('cp.nginx_upstreams',      'nginx_upstreams_ws_isolation'),
            ('cp.console_sessions',     'console_sessions_ws_isolation'),
            ('cp.plugin_registrations', 'plugin_registrations_ws_isolation'),
            ('cp.health_probes',        'health_probes_ws_isolation'),
            ('cp.federated_clusters',   'federated_clusters_ws_isolation'),
            ('cp.region_leases',        'region_leases_ws_isolation'),
            ('cp.compliance_audits',    'compliance_audits_ws_isolation'),
            ('cp.kubernetes_snapshots', 'kubernetes_snapshots_ws_isolation'),
            ('cp.failover_executions',  'failover_executions_ws_isolation')
        ) AS t(table_name, policy_name)
    LOOP
        IF to_regclass(tbl.table_name) IS NOT NULL THEN
            EXECUTE format('DROP POLICY IF EXISTS %I ON %s', tbl.policy_name, tbl.table_name);
            EXECUTE format(
                'CREATE POLICY %I ON %s USING (workspace_id = NULLIF(current_setting(''app.current_workspace_id'', true), '''')::uuid) WITH CHECK (workspace_id = NULLIF(current_setting(''app.current_workspace_id'', true), '''')::uuid)',
                tbl.policy_name,
                tbl.table_name
            );
        END IF;
    END LOOP;
END $$;
-- +goose StatementEnd

-- 2. Non-tenant-sensitive pointer table for pending outbox workspaces (opaque UUIDs only, ZERO tenant payload).
CREATE TABLE IF NOT EXISTS cp.outbox_pending_workspaces (
    workspace_id UUID PRIMARY KEY,
    updated_at   TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_cp_outbox_pending_workspaces_updated
    ON cp.outbox_pending_workspaces (updated_at ASC, workspace_id ASC);

ALTER TABLE cp.outbox_pending_workspaces ENABLE ROW LEVEL SECURITY;
ALTER TABLE cp.outbox_pending_workspaces FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS outbox_pending_workspaces_cp_roles ON cp.outbox_pending_workspaces;
CREATE POLICY outbox_pending_workspaces_cp_roles ON cp.outbox_pending_workspaces
    USING (current_user IN ('cp_role', 'cp_migrator', 'postgres'))
    WITH CHECK (current_user IN ('cp_role', 'cp_migrator', 'postgres'));

-- Backfill any pre-existing unpublished workspaces into cp.outbox_pending_workspaces.
-- Prefer the postgres-owned SECURITY DEFINER helper cp.backfill_pending_outbox_workspaces()
-- (installed by 00_init_schemas_roles.sql / 01_upgrade_v16_ownership.sql) so real v1.6 -> v1.9
-- upgrades executed as cp_migrator (NOBYPASSRLS) backfill pre-existing unpublished rows
-- cleanly under FORCE RLS; fall back to direct INSERT only when the helper is absent.
-- +goose StatementBegin
DO $$
BEGIN
    IF to_regprocedure('cp.backfill_pending_outbox_workspaces()') IS NOT NULL THEN
        PERFORM cp.backfill_pending_outbox_workspaces();
    ELSE
        INSERT INTO cp.outbox_pending_workspaces (workspace_id, updated_at)
        SELECT DISTINCT o.workspace_id, COALESCE(MAX(o.created_at), NOW())
        FROM cp.outbox_events o
        WHERE o.published_at IS NULL
        GROUP BY o.workspace_id
        ON CONFLICT (workspace_id) DO UPDATE
            SET updated_at = LEAST(cp.outbox_pending_workspaces.updated_at, EXCLUDED.updated_at);
    END IF;
END $$;
-- +goose StatementEnd

-- 3. Trigger keeping cp.outbox_pending_workspaces populated on ALL cp.outbox_events inserts.
-- +goose StatementBegin
CREATE OR REPLACE FUNCTION cp.record_outbox_pending_workspace()
RETURNS TRIGGER
LANGUAGE plpgsql
SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
    IF NEW.published_at IS NULL THEN
        INSERT INTO cp.outbox_pending_workspaces (workspace_id, updated_at)
        VALUES (NEW.workspace_id, NOW())
        ON CONFLICT (workspace_id) DO UPDATE SET updated_at = NOW();
    END IF;
    RETURN NEW;
END;
$$;
-- +goose StatementEnd

DROP TRIGGER IF EXISTS trg_cp_outbox_record_pending_ws ON cp.outbox_events;
CREATE TRIGGER trg_cp_outbox_record_pending_ws
    AFTER INSERT ON cp.outbox_events
    FOR EACH ROW
    EXECUTE FUNCTION cp.record_outbox_pending_workspace();

-- 4. Update cp.list_pending_outbox_workspaces to query cp.outbox_pending_workspaces cleanly under cp_role.
-- +goose StatementBegin
CREATE OR REPLACE FUNCTION cp.list_pending_outbox_workspaces(
    p_limit INT DEFAULT 100
)
RETURNS TABLE (workspace_id UUID)
LANGUAGE sql
SECURITY INVOKER
SET search_path = pg_catalog, pg_temp
AS $$
    SELECT p.workspace_id
    FROM cp.outbox_pending_workspaces p
    ORDER BY p.updated_at ASC, p.workspace_id ASC
    LIMIT GREATEST(1, LEAST(COALESCE(p_limit, 100), 1000));
$$;
-- +goose StatementEnd

REVOKE ALL ON FUNCTION cp.list_pending_outbox_workspaces(INT) FROM PUBLIC;
REVOKE ALL ON FUNCTION cp.record_outbox_pending_workspace() FROM PUBLIC;

-- 5. Least-privilege grants for cp_role & cp_migrator (preserving outbox default partition lock).
-- +goose StatementBegin
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'cp_role') THEN
        GRANT USAGE ON SCHEMA cp TO cp_role;
        GRANT SELECT, INSERT, UPDATE, DELETE ON cp.outbox_pending_workspaces TO cp_role;
        GRANT EXECUTE ON FUNCTION cp.list_pending_outbox_workspaces(INT) TO cp_role;
        GRANT EXECUTE ON FUNCTION cp.record_outbox_pending_workspace() TO cp_role;
        IF to_regclass('cp.outbox_events_default') IS NOT NULL THEN
            REVOKE ALL ON cp.outbox_events_default FROM cp_role;
        END IF;
    END IF;
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'cp_migrator') THEN
        GRANT USAGE ON SCHEMA cp TO cp_migrator;
        GRANT SELECT, INSERT, UPDATE, DELETE ON cp.outbox_pending_workspaces TO cp_migrator;
        GRANT EXECUTE ON FUNCTION cp.list_pending_outbox_workspaces(INT) TO cp_migrator;
        GRANT EXECUTE ON FUNCTION cp.record_outbox_pending_workspace() TO cp_migrator;
    END IF;
END $$;
-- +goose StatementEnd

-- +goose Down
DROP TRIGGER IF EXISTS trg_cp_outbox_record_pending_ws ON cp.outbox_events;
DROP FUNCTION IF EXISTS cp.record_outbox_pending_workspace();
DROP TABLE IF EXISTS cp.outbox_pending_workspaces;
