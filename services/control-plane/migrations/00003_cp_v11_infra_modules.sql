-- +goose Up
-- Intermind v1.1 Track A Control-Plane Infrastructure & Plugin Registry Modules.
-- Note: schema `cp` is pre-created by deploy/compose/init/00_init_schemas_roles.sql.

-- Kubernetes: cluster/deployment inventory and rollout state.
CREATE TABLE IF NOT EXISTS cp.k8s_deployments (
    id                  UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    workspace_id        UUID NOT NULL,
    urn                 TEXT NOT NULL,
    cluster             TEXT NOT NULL,
    namespace           TEXT NOT NULL,
    name                TEXT NOT NULL,
    image               TEXT NOT NULL,
    replicas            INTEGER NOT NULL DEFAULT 1 CHECK (replicas >= 0),
    available_replicas  INTEGER NOT NULL DEFAULT 0 CHECK (available_replicas >= 0),
    revision            BIGINT NOT NULL DEFAULT 1 CHECK (revision >= 1),
    status              TEXT NOT NULL CHECK (status IN ('healthy', 'progressing', 'degraded', 'scaled_zero')),
    labels              JSONB NOT NULL DEFAULT '{}'::jsonb,
    rollout_history     JSONB NOT NULL DEFAULT '[]'::jsonb,
    pods                JSONB NOT NULL DEFAULT '[]'::jsonb,
    version             BIGINT NOT NULL DEFAULT 1,
    updated_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (workspace_id, urn)
);
CREATE INDEX IF NOT EXISTS idx_cp_k8s_deployments_ws_cluster ON cp.k8s_deployments (workspace_id, cluster, namespace);
ALTER TABLE cp.k8s_deployments ENABLE ROW LEVEL SECURITY;
ALTER TABLE cp.k8s_deployments FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS k8s_deployments_ws_isolation ON cp.k8s_deployments;
CREATE POLICY k8s_deployments_ws_isolation ON cp.k8s_deployments
    USING (workspace_id = NULLIF(current_setting('app.current_workspace_id', true), '')::uuid)
    WITH CHECK (workspace_id = NULLIF(current_setting('app.current_workspace_id', true), '')::uuid);

-- Database: PostgreSQL / MySQL / Redis read-only diagnostic registry.
CREATE TABLE IF NOT EXISTS cp.db_instances (
    id                UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    workspace_id      UUID NOT NULL,
    urn               TEXT NOT NULL,
    name              TEXT NOT NULL,
    engine            TEXT NOT NULL CHECK (engine IN ('postgres', 'mysql', 'redis')),
    host              TEXT NOT NULL,
    port              INTEGER NOT NULL CHECK (port > 0 AND port <= 65535),
    database_name     TEXT NOT NULL DEFAULT '',
    credential_ref    TEXT NOT NULL,
    pool_max_conns    INTEGER NOT NULL DEFAULT 10 CHECK (pool_max_conns >= 0),
    pool_active_conns INTEGER NOT NULL DEFAULT 0 CHECK (pool_active_conns >= 0),
    pool_idle_conns   INTEGER NOT NULL DEFAULT 0 CHECK (pool_idle_conns >= 0),
    status            TEXT NOT NULL CHECK (status IN ('online', 'degraded', 'offline')),
    metadata          JSONB NOT NULL DEFAULT '{}'::jsonb,
    version           BIGINT NOT NULL DEFAULT 1,
    updated_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (workspace_id, urn)
);
CREATE INDEX IF NOT EXISTS idx_cp_db_instances_ws_engine ON cp.db_instances (workspace_id, engine);
ALTER TABLE cp.db_instances ENABLE ROW LEVEL SECURITY;
ALTER TABLE cp.db_instances FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS db_instances_ws_isolation ON cp.db_instances;
CREATE POLICY db_instances_ws_isolation ON cp.db_instances
    USING (workspace_id = NULLIF(current_setting('app.current_workspace_id', true), '')::uuid)
    WITH CHECK (workspace_id = NULLIF(current_setting('app.current_workspace_id', true), '')::uuid);

-- Nginx: upstream / vhost / TLS certificate inventory and reload tracking.
CREATE TABLE IF NOT EXISTS cp.nginx_upstreams (
    id                UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    workspace_id      UUID NOT NULL,
    urn               TEXT NOT NULL,
    name              TEXT NOT NULL,
    cluster           TEXT NOT NULL DEFAULT '',
    host_urn          TEXT NOT NULL DEFAULT '',
    backends          JSONB NOT NULL DEFAULT '[]'::jsonb,
    vhosts            JSONB NOT NULL DEFAULT '[]'::jsonb,
    config_hash       TEXT NOT NULL DEFAULT '',
    last_test_passed  BOOLEAN NOT NULL DEFAULT false,
    status            TEXT NOT NULL CHECK (status IN ('healthy', 'degraded', 'down')),
    version           BIGINT NOT NULL DEFAULT 1,
    updated_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (workspace_id, urn)
);
CREATE INDEX IF NOT EXISTS idx_cp_nginx_upstreams_ws_status ON cp.nginx_upstreams (workspace_id, status);
ALTER TABLE cp.nginx_upstreams ENABLE ROW LEVEL SECURITY;
ALTER TABLE cp.nginx_upstreams FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS nginx_upstreams_ws_isolation ON cp.nginx_upstreams;
CREATE POLICY nginx_upstreams_ws_isolation ON cp.nginx_upstreams
    USING (workspace_id = NULLIF(current_setting('app.current_workspace_id', true), '')::uuid)
    WITH CHECK (workspace_id = NULLIF(current_setting('app.current_workspace_id', true), '')::uuid);

-- Console: guarded read-only diagnostic sessions with SHA-256 transcript chain.
CREATE TABLE IF NOT EXISTS cp.console_sessions (
    id                UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    workspace_id      UUID NOT NULL,
    target_urn        TEXT NOT NULL,
    actor_id          TEXT NOT NULL,
    kind              TEXT NOT NULL CHECK (kind IN ('ssh_readonly', 'sql_workbench')),
    status            TEXT NOT NULL CHECK (status IN ('active', 'closed', 'terminated')),
    read_only         BOOLEAN NOT NULL DEFAULT true CHECK (read_only = true),
    entries           JSONB NOT NULL DEFAULT '[]'::jsonb,
    transcript_hash   TEXT NOT NULL,
    blocked_attempts  INTEGER NOT NULL DEFAULT 0 CHECK (blocked_attempts >= 0),
    created_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    closed_at         TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS idx_cp_console_sessions_ws_actor ON cp.console_sessions (workspace_id, actor_id, created_at DESC);
ALTER TABLE cp.console_sessions ENABLE ROW LEVEL SECURITY;
ALTER TABLE cp.console_sessions FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS console_sessions_ws_isolation ON cp.console_sessions;
CREATE POLICY console_sessions_ws_isolation ON cp.console_sessions
    USING (workspace_id = NULLIF(current_setting('app.current_workspace_id', true), '')::uuid)
    WITH CHECK (workspace_id = NULLIF(current_setting('app.current_workspace_id', true), '')::uuid);

-- Plugin: Dual-tier L1 WASM & L2 OCI/mTLS MCP plugin registry.
CREATE TABLE IF NOT EXISTS cp.plugin_registrations (
    id                UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    workspace_id      UUID NOT NULL,
    plugin_id         TEXT NOT NULL,
    name              TEXT NOT NULL,
    version           TEXT NOT NULL,
    tier              TEXT NOT NULL CHECK (tier IN ('l1_wasm', 'l2_oci_mcp')),
    manifest          JSONB NOT NULL,
    enabled           BOOLEAN NOT NULL DEFAULT true,
    health_status     TEXT NOT NULL CHECK (health_status IN ('unknown', 'healthy', 'degraded', 'unhealthy')),
    last_health_at    TIMESTAMPTZ,
    last_health_msg   TEXT NOT NULL DEFAULT '',
    registered_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (workspace_id, plugin_id)
);
CREATE INDEX IF NOT EXISTS idx_cp_plugin_registrations_ws_tier ON cp.plugin_registrations (workspace_id, tier);
ALTER TABLE cp.plugin_registrations ENABLE ROW LEVEL SECURITY;
ALTER TABLE cp.plugin_registrations FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS plugin_registrations_ws_isolation ON cp.plugin_registrations;
CREATE POLICY plugin_registrations_ws_isolation ON cp.plugin_registrations
    USING (workspace_id = NULLIF(current_setting('app.current_workspace_id', true), '')::uuid)
    WITH CHECK (workspace_id = NULLIF(current_setting('app.current_workspace_id', true), '')::uuid);

-- +goose Down
DROP TABLE IF EXISTS cp.plugin_registrations;
DROP TABLE IF EXISTS cp.console_sessions;
DROP TABLE IF EXISTS cp.nginx_upstreams;
DROP TABLE IF EXISTS cp.db_instances;
DROP TABLE IF EXISTS cp.k8s_deployments;
