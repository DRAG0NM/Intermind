-- +goose Up
-- Intermind v1.3 Track 1: Multi-Cluster Federated Topology registry and cluster/region
-- columns on cp.topology_nodes and cp.managed_hosts.
-- Note: schema `cp` is pre-created by deploy/compose/init/00_init_schemas_roles.sql.

CREATE TABLE IF NOT EXISTS cp.federated_clusters (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    workspace_id    UUID NOT NULL,
    cluster_id      TEXT NOT NULL,
    region          TEXT NOT NULL,
    provider        TEXT NOT NULL,
    status          TEXT NOT NULL,
    node_count      INT NOT NULL DEFAULT 0,
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (workspace_id, cluster_id)
);
CREATE INDEX IF NOT EXISTS idx_cp_federated_clusters_ws_region
    ON cp.federated_clusters (workspace_id, region);

ALTER TABLE cp.federated_clusters ENABLE ROW LEVEL SECURITY;
ALTER TABLE cp.federated_clusters FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS federated_clusters_ws_isolation ON cp.federated_clusters;
CREATE POLICY federated_clusters_ws_isolation ON cp.federated_clusters
    USING (workspace_id = current_setting('app.current_workspace_id', true)::uuid)
    WITH CHECK (workspace_id = current_setting('app.current_workspace_id', true)::uuid);

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'cp_role') THEN
        GRANT SELECT, INSERT, UPDATE, DELETE ON cp.federated_clusters TO cp_role;
    END IF;
END $$;

ALTER TABLE cp.topology_nodes
    ADD COLUMN IF NOT EXISTS cluster_id TEXT NOT NULL DEFAULT 'default',
    ADD COLUMN IF NOT EXISTS region     TEXT NOT NULL DEFAULT 'us-east-1';

CREATE INDEX IF NOT EXISTS idx_cp_topology_nodes_ws_cluster
    ON cp.topology_nodes (workspace_id, cluster_id);

ALTER TABLE cp.managed_hosts
    ADD COLUMN IF NOT EXISTS cluster_id TEXT NOT NULL DEFAULT 'default',
    ADD COLUMN IF NOT EXISTS region     TEXT NOT NULL DEFAULT 'us-east-1';

CREATE INDEX IF NOT EXISTS idx_cp_managed_hosts_ws_cluster
    ON cp.managed_hosts (workspace_id, cluster_id);

-- +goose Down
DROP INDEX IF EXISTS cp.idx_cp_managed_hosts_ws_cluster;
ALTER TABLE cp.managed_hosts
    DROP COLUMN IF EXISTS region,
    DROP COLUMN IF EXISTS cluster_id;

DROP INDEX IF EXISTS cp.idx_cp_topology_nodes_ws_cluster;
ALTER TABLE cp.topology_nodes
    DROP COLUMN IF EXISTS region,
    DROP COLUMN IF EXISTS cluster_id;

DROP TABLE IF EXISTS cp.federated_clusters;
