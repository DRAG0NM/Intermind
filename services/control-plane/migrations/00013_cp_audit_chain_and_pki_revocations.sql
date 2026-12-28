-- +goose Up
-- Intermind v1.37.0 Track 2 (G-01, G-02):
-- 1. Add deterministic sequencing and SHA-256 hash-chain columns (seq, prev_hash, chain_hash)
--    to cp.compliance_audits for live PostgreSQL 17 audit chain verification.
-- 2. Create cp.svid_revocations protected by FORCE ROW LEVEL SECURITY for persistent
--    workspace-scoped SPIFFE SVID revocation across control-plane replicas.

-- 1. Compliance audit hash-chain columns and ordering index.
ALTER TABLE cp.compliance_audits
    ADD COLUMN IF NOT EXISTS seq        BIGSERIAL,
    ADD COLUMN IF NOT EXISTS prev_hash  TEXT NOT NULL DEFAULT 'GENESIS',
    ADD COLUMN IF NOT EXISTS chain_hash TEXT NOT NULL DEFAULT '';

CREATE INDEX IF NOT EXISTS idx_cp_compliance_audits_ws_seq
    ON cp.compliance_audits (workspace_id, seq);

-- 2. Persistent SPIFFE SVID revocations with FORCE RLS.
CREATE TABLE IF NOT EXISTS cp.svid_revocations (
    workspace_id UUID NOT NULL,
    serial       TEXT NOT NULL,
    revoked_at   TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expires_at   TIMESTAMPTZ,
    PRIMARY KEY (workspace_id, serial)
);

CREATE INDEX IF NOT EXISTS idx_cp_svid_revocations_serial
    ON cp.svid_revocations (serial);

ALTER TABLE cp.svid_revocations ENABLE ROW LEVEL SECURITY;
ALTER TABLE cp.svid_revocations FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS svid_revocations_ws_isolation ON cp.svid_revocations;
CREATE POLICY svid_revocations_ws_isolation ON cp.svid_revocations
    USING (workspace_id = NULLIF(current_setting('app.current_workspace_id', true), '')::uuid)
    WITH CHECK (workspace_id = NULLIF(current_setting('app.current_workspace_id', true), '')::uuid);

-- Least-privilege grants for cp_role (NOBYPASSRLS) and cp_migrator.
-- +goose StatementBegin
DO $$
DECLARE
    seq_name TEXT;
BEGIN
    seq_name := pg_get_serial_sequence('cp.compliance_audits', 'seq');
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'cp_role') THEN
        GRANT SELECT, INSERT, UPDATE, DELETE ON cp.compliance_audits TO cp_role;
        IF seq_name IS NOT NULL THEN
            EXECUTE format('GRANT USAGE, SELECT ON SEQUENCE %s TO cp_role', seq_name);
        END IF;
        GRANT SELECT, INSERT, UPDATE, DELETE ON cp.svid_revocations TO cp_role;
    END IF;
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'cp_migrator') THEN
        IF seq_name IS NOT NULL THEN
            EXECUTE format('GRANT USAGE, SELECT ON SEQUENCE %s TO cp_migrator', seq_name);
        END IF;
    END IF;
END $$;
-- +goose StatementEnd

-- +goose Down
DROP TABLE IF EXISTS cp.svid_revocations;
DROP INDEX IF EXISTS cp.idx_cp_compliance_audits_ws_seq;
ALTER TABLE cp.compliance_audits
    DROP COLUMN IF EXISTS chain_hash,
    DROP COLUMN IF EXISTS prev_hash,
    DROP COLUMN IF EXISTS seq;
