-- +goose Up
-- Intermind v1.6.0 Track 2 (H2-23): Persistent pgx tables with FORCE RLS for
-- compliance audits, console sessions (keyed HMAC transcript chains), and kubernetes snapshots.
-- Note: schema `cp` is pre-created by deploy/compose/init/00_init_schemas_roles.sql.

-- 1. Compliance: immutable workspace-scoped audit trail with entry hash.
CREATE TABLE IF NOT EXISTS cp.compliance_audits (
    workspace_id UUID NOT NULL,
    audit_id     TEXT NOT NULL,
    actor_id     TEXT NOT NULL,
    action       TEXT NOT NULL,
    resource_urn TEXT NOT NULL,
    outcome      TEXT NOT NULL,
    payload      JSONB NOT NULL DEFAULT '{}'::jsonb,
    entry_hash   TEXT NOT NULL,
    recorded_at  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (workspace_id, audit_id)
);

CREATE INDEX IF NOT EXISTS idx_cp_compliance_audits_ws_recorded
    ON cp.compliance_audits (workspace_id, recorded_at DESC);

ALTER TABLE cp.compliance_audits ENABLE ROW LEVEL SECURITY;
ALTER TABLE cp.compliance_audits FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS compliance_audits_ws_isolation ON cp.compliance_audits;
CREATE POLICY compliance_audits_ws_isolation ON cp.compliance_audits
    USING (workspace_id = current_setting('app.current_workspace_id', true)::uuid)
    WITH CHECK (workspace_id = current_setting('app.current_workspace_id', true)::uuid);

-- 2. Console: guarded read-only diagnostic sessions with keyed HMAC transcript chain.
CREATE TABLE IF NOT EXISTS cp.console_sessions (
    workspace_id     UUID NOT NULL,
    session_id       TEXT NOT NULL,
    actor_id         TEXT NOT NULL,
    target_urn       TEXT NOT NULL,
    kind             TEXT NOT NULL DEFAULT 'ssh_readonly',
    status           TEXT NOT NULL,
    read_only        BOOLEAN NOT NULL DEFAULT true,
    chain_head_hmac  TEXT NOT NULL,
    entry_count      INT NOT NULL DEFAULT 0,
    blocked_attempts INTEGER NOT NULL DEFAULT 0,
    transcript       JSONB NOT NULL DEFAULT '[]'::jsonb,
    created_at       TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at       TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    closed_at        TIMESTAMPTZ,
    PRIMARY KEY (workspace_id, session_id)
);

-- Upgrade path when cp.console_sessions was created by migration 00003.
ALTER TABLE cp.console_sessions
    ADD COLUMN IF NOT EXISTS session_id       TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS kind             TEXT NOT NULL DEFAULT 'ssh_readonly',
    ADD COLUMN IF NOT EXISTS read_only        BOOLEAN NOT NULL DEFAULT true,
    ADD COLUMN IF NOT EXISTS chain_head_hmac  TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS entry_count      INT NOT NULL DEFAULT 0,
    ADD COLUMN IF NOT EXISTS blocked_attempts INTEGER NOT NULL DEFAULT 0,
    ADD COLUMN IF NOT EXISTS transcript       JSONB NOT NULL DEFAULT '[]'::jsonb,
    ADD COLUMN IF NOT EXISTS updated_at       TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    ADD COLUMN IF NOT EXISTS closed_at        TIMESTAMPTZ;

-- +goose StatementBegin
DO $$
BEGIN
    IF EXISTS (
        SELECT 1 FROM information_schema.columns
        WHERE table_schema = 'cp' AND table_name = 'console_sessions' AND column_name = 'id'
    ) THEN
        UPDATE cp.console_sessions SET session_id = id::text WHERE session_id = '';
    END IF;
    IF EXISTS (
        SELECT 1 FROM information_schema.columns
        WHERE table_schema = 'cp' AND table_name = 'console_sessions' AND column_name = 'transcript_hash'
    ) THEN
        ALTER TABLE cp.console_sessions ALTER COLUMN transcript_hash SET DEFAULT '';
        UPDATE cp.console_sessions SET chain_head_hmac = transcript_hash WHERE chain_head_hmac = '';
    END IF;
    IF EXISTS (
        SELECT 1 FROM information_schema.columns
        WHERE table_schema = 'cp' AND table_name = 'console_sessions' AND column_name = 'entries'
    ) THEN
        UPDATE cp.console_sessions
        SET transcript  = entries,
            entry_count = CASE WHEN jsonb_typeof(entries) = 'array' THEN jsonb_array_length(entries) ELSE 0 END
        WHERE transcript = '[]'::jsonb AND entries <> '[]'::jsonb;
    END IF;
END $$;
-- +goose StatementEnd

CREATE UNIQUE INDEX IF NOT EXISTS uq_cp_console_sessions_ws_session_id
    ON cp.console_sessions (workspace_id, session_id);

CREATE INDEX IF NOT EXISTS idx_cp_console_sessions_ws_created
    ON cp.console_sessions (workspace_id, created_at DESC);

ALTER TABLE cp.console_sessions ENABLE ROW LEVEL SECURITY;
ALTER TABLE cp.console_sessions FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS console_sessions_ws_isolation ON cp.console_sessions;
CREATE POLICY console_sessions_ws_isolation ON cp.console_sessions
    USING (workspace_id = current_setting('app.current_workspace_id', true)::uuid)
    WITH CHECK (workspace_id = current_setting('app.current_workspace_id', true)::uuid);

-- 3. Kubernetes: pre-mutation deployment snapshots for STRATUS TNR rollback safety.
CREATE TABLE IF NOT EXISTS cp.kubernetes_snapshots (
    workspace_id   UUID NOT NULL,
    snapshot_id    TEXT NOT NULL,
    deployment_urn TEXT NOT NULL,
    namespace      TEXT NOT NULL,
    name           TEXT NOT NULL,
    replicas       INT NOT NULL,
    image          TEXT NOT NULL,
    revision       INT NOT NULL,
    cluster        TEXT NOT NULL DEFAULT '',
    version        BIGINT NOT NULL DEFAULT 1,
    config_hash    TEXT NOT NULL DEFAULT '',
    captured_at    TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (workspace_id, snapshot_id)
);

CREATE INDEX IF NOT EXISTS idx_cp_kubernetes_snapshots_ws_urn
    ON cp.kubernetes_snapshots (workspace_id, deployment_urn, captured_at DESC);

ALTER TABLE cp.kubernetes_snapshots ENABLE ROW LEVEL SECURITY;
ALTER TABLE cp.kubernetes_snapshots FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS kubernetes_snapshots_ws_isolation ON cp.kubernetes_snapshots;
CREATE POLICY kubernetes_snapshots_ws_isolation ON cp.kubernetes_snapshots
    USING (workspace_id = current_setting('app.current_workspace_id', true)::uuid)
    WITH CHECK (workspace_id = current_setting('app.current_workspace_id', true)::uuid);

-- Least-privilege grants for cp_role (NOBYPASSRLS).
-- +goose StatementBegin
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'cp_role') THEN
        GRANT SELECT, INSERT, UPDATE, DELETE ON cp.compliance_audits TO cp_role;
        GRANT SELECT, INSERT, UPDATE, DELETE ON cp.console_sessions TO cp_role;
        GRANT SELECT, INSERT, UPDATE, DELETE ON cp.kubernetes_snapshots TO cp_role;
        IF to_regclass('cp.legal_holds') IS NOT NULL THEN
            GRANT SELECT, INSERT, UPDATE, DELETE ON cp.legal_holds TO cp_role;
        END IF;
    END IF;
END $$;
-- +goose StatementEnd

-- +goose Down
DROP TABLE IF EXISTS cp.kubernetes_snapshots;

-- +goose StatementBegin
DO $$
BEGIN
    IF EXISTS (
        SELECT 1 FROM information_schema.columns
        WHERE table_schema = 'cp' AND table_name = 'console_sessions' AND column_name = 'id'
    ) THEN
        DROP INDEX IF EXISTS cp.idx_cp_console_sessions_ws_created;
        DROP INDEX IF EXISTS cp.uq_cp_console_sessions_ws_session_id;
        ALTER TABLE cp.console_sessions
            DROP COLUMN IF EXISTS updated_at,
            DROP COLUMN IF EXISTS transcript,
            DROP COLUMN IF EXISTS entry_count,
            DROP COLUMN IF EXISTS chain_head_hmac,
            DROP COLUMN IF EXISTS session_id;
    ELSE
        DROP TABLE IF EXISTS cp.console_sessions;
    END IF;
END $$;
-- +goose StatementEnd

DROP TABLE IF EXISTS cp.compliance_audits;
