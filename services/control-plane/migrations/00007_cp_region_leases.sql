-- +goose Up
-- Intermind v1.4 Track 1: Multi-Region Active-Active Failover & Fencing Token Lease Election.
-- Note: schema `cp` is pre-created by deploy/compose/init/00_init_schemas_roles.sql.

CREATE TABLE IF NOT EXISTS cp.region_leases (
    workspace_id       UUID NOT NULL,
    region             TEXT NOT NULL,
    leader_instance_id TEXT NOT NULL,
    lease_token        TEXT NOT NULL,
    epoch              BIGINT NOT NULL DEFAULT 1 CHECK (epoch >= 1),
    health_state       TEXT NOT NULL DEFAULT 'active' CHECK (health_state IN ('active', 'degraded', 'draining', 'fenced')),
    failover_count     BIGINT NOT NULL DEFAULT 0 CHECK (failover_count >= 0),
    acquired_at        TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expires_at         TIMESTAMPTZ NOT NULL,
    updated_at         TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (workspace_id, region)
);

CREATE INDEX IF NOT EXISTS idx_cp_region_leases_ws_health
    ON cp.region_leases (workspace_id, health_state);

CREATE INDEX IF NOT EXISTS idx_cp_region_leases_expires_at
    ON cp.region_leases (expires_at);

ALTER TABLE cp.region_leases ENABLE ROW LEVEL SECURITY;
ALTER TABLE cp.region_leases FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS region_leases_ws_isolation ON cp.region_leases;
CREATE POLICY region_leases_ws_isolation ON cp.region_leases
    USING (workspace_id = current_setting('app.current_workspace_id', true)::uuid)
    WITH CHECK (workspace_id = current_setting('app.current_workspace_id', true)::uuid);

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'cp_role') THEN
        GRANT SELECT, INSERT, UPDATE, DELETE ON cp.region_leases TO cp_role;
    END IF;
END $$;

-- +goose Down
DROP TABLE IF EXISTS cp.region_leases;
