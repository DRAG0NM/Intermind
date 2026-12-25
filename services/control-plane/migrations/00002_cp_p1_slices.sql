-- +goose Up
-- Intermind v2.2 P1 Control-Plane Vertical Slices (strict cp.* schema + forced RLS).

-- IAM role bindings (workspace-scoped).
CREATE TABLE IF NOT EXISTS cp.iam_roles (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    workspace_id    UUID NOT NULL,
    actor_id        TEXT NOT NULL,
    role_name       TEXT NOT NULL CHECK (role_name IN ('viewer', 'operator', 'admin', 'auditor')),
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (workspace_id, actor_id, role_name)
);
CREATE INDEX IF NOT EXISTS idx_cp_iam_roles_ws_actor ON cp.iam_roles (workspace_id, actor_id);
ALTER TABLE cp.iam_roles ENABLE ROW LEVEL SECURITY;
ALTER TABLE cp.iam_roles FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS iam_roles_ws_isolation ON cp.iam_roles;
CREATE POLICY iam_roles_ws_isolation ON cp.iam_roles
    USING (workspace_id = NULLIF(current_setting('app.current_workspace_id', true), '')::uuid)
    WITH CHECK (workspace_id = NULLIF(current_setting('app.current_workspace_id', true), '')::uuid);

-- Asset: ManagedHost aggregate (credential_ref stores encrypted envelope references only).
CREATE TABLE IF NOT EXISTS cp.managed_hosts (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    workspace_id    UUID NOT NULL,
    urn             TEXT NOT NULL,
    hostname        TEXT NOT NULL,
    address         TEXT NOT NULL,
    os              TEXT NOT NULL DEFAULT '',
    arch            TEXT NOT NULL DEFAULT '',
    credential_ref  TEXT NOT NULL,
    labels          JSONB NOT NULL DEFAULT '{}'::jsonb,
    status          TEXT NOT NULL CHECK (status IN ('online', 'offline', 'degraded', 'decommissioned')),
    version         BIGINT NOT NULL DEFAULT 1,
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (workspace_id, urn)
);
CREATE INDEX IF NOT EXISTS idx_cp_managed_hosts_ws_status ON cp.managed_hosts (workspace_id, status);
ALTER TABLE cp.managed_hosts ENABLE ROW LEVEL SECURITY;
ALTER TABLE cp.managed_hosts FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS managed_hosts_ws_isolation ON cp.managed_hosts;
CREATE POLICY managed_hosts_ws_isolation ON cp.managed_hosts
    USING (workspace_id = NULLIF(current_setting('app.current_workspace_id', true), '')::uuid)
    WITH CHECK (workspace_id = NULLIF(current_setting('app.current_workspace_id', true), '')::uuid);

-- Gateway: SiteTunnel aggregate (SPIFFE SVID mTLS required; static tokens forbidden).
CREATE TABLE IF NOT EXISTS cp.site_tunnels (
    id                UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    workspace_id      UUID NOT NULL,
    agent_id          TEXT NOT NULL,
    spiffe_uri        TEXT NOT NULL,
    protocol          TEXT NOT NULL CHECK (protocol IN ('quic', 'yamux')),
    remote_addr       TEXT NOT NULL,
    state             TEXT NOT NULL CHECK (state IN ('connected', 'draining', 'disconnected', 'revoked')),
    cert_expires_at   TIMESTAMPTZ NOT NULL,
    connected_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_heartbeat_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (workspace_id, agent_id)
);
CREATE INDEX IF NOT EXISTS idx_cp_site_tunnels_ws_state ON cp.site_tunnels (workspace_id, state);
ALTER TABLE cp.site_tunnels ENABLE ROW LEVEL SECURITY;
ALTER TABLE cp.site_tunnels FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS site_tunnels_ws_isolation ON cp.site_tunnels;
CREATE POLICY site_tunnels_ws_isolation ON cp.site_tunnels
    USING (workspace_id = NULLIF(current_setting('app.current_workspace_id', true), '')::uuid)
    WITH CHECK (workspace_id = NULLIF(current_setting('app.current_workspace_id', true), '')::uuid);

-- Topology: current-state objective graph SoT.
CREATE TABLE IF NOT EXISTS cp.topology_nodes (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    workspace_id    UUID NOT NULL,
    urn             TEXT NOT NULL,
    entity_kind     TEXT NOT NULL,
    name            TEXT NOT NULL,
    version         BIGINT NOT NULL DEFAULT 1,
    labels          JSONB NOT NULL DEFAULT '{}'::jsonb,
    properties      JSONB NOT NULL DEFAULT '{}'::jsonb,
    observed_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (workspace_id, urn)
);
CREATE INDEX IF NOT EXISTS idx_cp_topology_nodes_ws_kind ON cp.topology_nodes (workspace_id, entity_kind);
ALTER TABLE cp.topology_nodes ENABLE ROW LEVEL SECURITY;
ALTER TABLE cp.topology_nodes FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS topology_nodes_ws_isolation ON cp.topology_nodes;
CREATE POLICY topology_nodes_ws_isolation ON cp.topology_nodes
    USING (workspace_id = NULLIF(current_setting('app.current_workspace_id', true), '')::uuid)
    WITH CHECK (workspace_id = NULLIF(current_setting('app.current_workspace_id', true), '')::uuid);

CREATE TABLE IF NOT EXISTS cp.topology_edges (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    workspace_id    UUID NOT NULL,
    source_urn      TEXT NOT NULL,
    relation_type   TEXT NOT NULL,
    target_urn      TEXT NOT NULL,
    observed_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (workspace_id, source_urn, relation_type, target_urn)
);
CREATE INDEX IF NOT EXISTS idx_cp_topology_edges_ws_src ON cp.topology_edges (workspace_id, source_urn);
CREATE INDEX IF NOT EXISTS idx_cp_topology_edges_ws_dst ON cp.topology_edges (workspace_id, target_urn);
ALTER TABLE cp.topology_edges ENABLE ROW LEVEL SECURITY;
ALTER TABLE cp.topology_edges FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS topology_edges_ws_isolation ON cp.topology_edges;
CREATE POLICY topology_edges_ws_isolation ON cp.topology_edges
    USING (workspace_id = NULLIF(current_setting('app.current_workspace_id', true), '')::uuid)
    WITH CHECK (workspace_id = NULLIF(current_setting('app.current_workspace_id', true), '')::uuid);

-- Telemetry: normalized alert observations.
CREATE TABLE IF NOT EXISTS cp.alert_observations (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    workspace_id    UUID NOT NULL,
    alert_id        TEXT NOT NULL,
    fingerprint     TEXT NOT NULL,
    severity        TEXT NOT NULL CHECK (severity IN ('info', 'warning', 'error', 'critical')),
    title           TEXT NOT NULL,
    summary         TEXT NOT NULL DEFAULT '',
    target_urn      TEXT NOT NULL,
    source_system   TEXT NOT NULL,
    starts_at       TIMESTAMPTZ NOT NULL,
    ends_at         TIMESTAMPTZ,
    labels          JSONB NOT NULL DEFAULT '{}'::jsonb,
    annotations     JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (workspace_id, alert_id)
);
CREATE INDEX IF NOT EXISTS idx_cp_alerts_ws_target ON cp.alert_observations (workspace_id, target_urn, starts_at DESC);
CREATE INDEX IF NOT EXISTS idx_cp_alerts_ws_fp ON cp.alert_observations (workspace_id, fingerprint);
ALTER TABLE cp.alert_observations ENABLE ROW LEVEL SECURITY;
ALTER TABLE cp.alert_observations FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS alert_observations_ws_isolation ON cp.alert_observations;
CREATE POLICY alert_observations_ws_isolation ON cp.alert_observations
    USING (workspace_id = NULLIF(current_setting('app.current_workspace_id', true), '')::uuid)
    WITH CHECK (workspace_id = NULLIF(current_setting('app.current_workspace_id', true), '')::uuid);

-- Compliance: immutable audit trail.
CREATE TABLE IF NOT EXISTS cp.audit_logs (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    workspace_id    UUID NOT NULL,
    actor_id        TEXT NOT NULL,
    action          TEXT NOT NULL,
    resource_urn    TEXT NOT NULL,
    decision        TEXT NOT NULL,
    details         JSONB NOT NULL DEFAULT '{}'::jsonb,
    recorded_at     TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_cp_audit_logs_ws_time ON cp.audit_logs (workspace_id, recorded_at DESC);
ALTER TABLE cp.audit_logs ENABLE ROW LEVEL SECURITY;
ALTER TABLE cp.audit_logs FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS audit_logs_ws_isolation ON cp.audit_logs;
CREATE POLICY audit_logs_ws_isolation ON cp.audit_logs
    USING (workspace_id = NULLIF(current_setting('app.current_workspace_id', true), '')::uuid)
    WITH CHECK (workspace_id = NULLIF(current_setting('app.current_workspace_id', true), '')::uuid);

-- Compliance: legal holds protecting partitions or entities from retention purge.
CREATE TABLE IF NOT EXISTS cp.legal_holds (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    workspace_id    UUID NOT NULL,
    target_ref      TEXT NOT NULL,
    reason          TEXT NOT NULL,
    created_by      TEXT NOT NULL,
    active          BOOLEAN NOT NULL DEFAULT true,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    released_at     TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS idx_cp_legal_holds_ws_active ON cp.legal_holds (workspace_id, target_ref) WHERE active = true;
ALTER TABLE cp.legal_holds ENABLE ROW LEVEL SECURITY;
ALTER TABLE cp.legal_holds FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS legal_holds_ws_isolation ON cp.legal_holds;
CREATE POLICY legal_holds_ws_isolation ON cp.legal_holds
    USING (workspace_id = NULLIF(current_setting('app.current_workspace_id', true), '')::uuid)
    WITH CHECK (workspace_id = NULLIF(current_setting('app.current_workspace_id', true), '')::uuid);

-- +goose Down
DROP TABLE IF EXISTS cp.legal_holds;
DROP TABLE IF EXISTS cp.audit_logs;
DROP TABLE IF EXISTS cp.alert_observations;
DROP TABLE IF EXISTS cp.topology_edges;
DROP TABLE IF EXISTS cp.topology_nodes;
DROP TABLE IF EXISTS cp.site_tunnels;
DROP TABLE IF EXISTS cp.managed_hosts;
DROP TABLE IF EXISTS cp.iam_roles;
