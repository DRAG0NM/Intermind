-- +goose Up
-- Intermind v1.1 Hardening: Outbox default partition RLS isolation, direct DML revocation,
-- and missing cp.health_probes table with forced workspace RLS.
-- Note: schema `cp` is pre-created by deploy/compose/init/00_init_schemas_roles.sql.

-- Enforce RLS directly on the default catch-all partition so direct queries/inserts
-- cannot bypass parent table workspace isolation.
ALTER TABLE cp.outbox_events_default ENABLE ROW LEVEL SECURITY;
ALTER TABLE cp.outbox_events_default FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS outbox_events_default_ws_isolation ON cp.outbox_events_default;
CREATE POLICY outbox_events_default_ws_isolation ON cp.outbox_events_default
    USING (workspace_id = current_setting('app.current_workspace_id', true)::uuid)
    WITH CHECK (workspace_id = current_setting('app.current_workspace_id', true)::uuid);

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'cp_role') THEN
        REVOKE ALL ON cp.outbox_events_default FROM cp_role;
        GRANT SELECT, INSERT, UPDATE ON cp.outbox_events TO cp_role;
    END IF;
END $$;

-- Missing health probe persistence table referenced by modules/health/internal/repo/model.go.
CREATE TABLE IF NOT EXISTS cp.health_probes (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    workspace_id    UUID NOT NULL,
    component       TEXT NOT NULL,
    status          TEXT NOT NULL,
    latency_ms      BIGINT NOT NULL DEFAULT 0 CHECK (latency_ms >= 0),
    checked_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_cp_health_probes_ws_time ON cp.health_probes (workspace_id, checked_at DESC);

ALTER TABLE cp.health_probes ENABLE ROW LEVEL SECURITY;
ALTER TABLE cp.health_probes FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS health_probes_ws_isolation ON cp.health_probes;
CREATE POLICY health_probes_ws_isolation ON cp.health_probes
    USING (workspace_id = current_setting('app.current_workspace_id', true)::uuid)
    WITH CHECK (workspace_id = current_setting('app.current_workspace_id', true)::uuid);

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'cp_role') THEN
        GRANT SELECT, INSERT, UPDATE, DELETE ON cp.health_probes TO cp_role;
    END IF;
END $$;

-- +goose Down
DROP TABLE IF EXISTS cp.health_probes;
DROP POLICY IF EXISTS outbox_events_default_ws_isolation ON cp.outbox_events_default;
