-- +goose Up
-- Note: schema `cp` is pre-created by deploy/compose/init/00_init_schemas_roles.sql
-- so least-privilege `cp_role` can run migrations without database-level CREATE privileges.

-- Core workspace registry with forced tenant RLS.
CREATE TABLE IF NOT EXISTS cp.workspaces (
    id          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    slug        TEXT NOT NULL UNIQUE,
    name        TEXT NOT NULL,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

ALTER TABLE cp.workspaces ENABLE ROW LEVEL SECURITY;
ALTER TABLE cp.workspaces FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS workspaces_ws_isolation ON cp.workspaces;
CREATE POLICY workspaces_ws_isolation ON cp.workspaces
    USING (id = NULLIF(current_setting('app.current_workspace_id', true), '')::uuid)
    WITH CHECK (id = NULLIF(current_setting('app.current_workspace_id', true), '')::uuid);

-- Append-only time-partitioned outbox table (implementation_spec.md §2.2).
CREATE TABLE IF NOT EXISTS cp.outbox_events (
    id              UUID NOT NULL DEFAULT gen_random_uuid(),
    workspace_id    UUID NOT NULL,
    event_type      TEXT NOT NULL,            -- e.g. 'topology.entity.upserted.v1'
    subject         TEXT NOT NULL,            -- NATS subject: intermind.v1.<ws>.topology.entity_upserted
    aggregate_urn   TEXT NOT NULL,
    payload         JSONB NOT NULL,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (created_at, id)
) PARTITION BY RANGE (created_at);

-- Default catch-all partition; background maintenance pre-creates daily partitions
-- and drops partitions older than 7 days to eliminate VACUUM bloat.
CREATE TABLE IF NOT EXISTS cp.outbox_events_default PARTITION OF cp.outbox_events DEFAULT;
CREATE INDEX IF NOT EXISTS idx_cp_outbox_created ON cp.outbox_events (created_at, workspace_id);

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

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'cp_role') THEN
        REVOKE ALL ON cp.outbox_events_default FROM cp_role;
    END IF;
END $$;

-- +goose Down
DROP TABLE IF EXISTS cp.outbox_events;
DROP TABLE IF EXISTS cp.workspaces;
