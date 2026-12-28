package repo

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/DRAG0NM/Intermind/services/control-plane/kernel"
	"github.com/DRAG0NM/Intermind/services/control-plane/modules/topology/internal/domain"
	"github.com/DRAG0NM/Intermind/services/control-plane/pkg/contracts"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

const (
	sqlSetLocalWorkspace = `SELECT set_config('app.current_workspace_id', $1, true)`

	sqlUpsertTopologyNode = `
INSERT INTO cp.topology_nodes (
	id, workspace_id, urn, entity_kind, name, cluster_id, region, version, labels, properties, observed_at
) VALUES (
	$1::uuid, $2::uuid, $3, $4, $5, $6, $7, $8, $9::jsonb, $10::jsonb, $11
)
ON CONFLICT (workspace_id, urn) DO UPDATE SET
	entity_kind = EXCLUDED.entity_kind,
	name        = EXCLUDED.name,
	cluster_id  = EXCLUDED.cluster_id,
	region      = EXCLUDED.region,
	version     = EXCLUDED.version,
	labels      = EXCLUDED.labels,
	properties  = EXCLUDED.properties,
	observed_at = EXCLUDED.observed_at`

	sqlUpsertTopologyEdge = `
INSERT INTO cp.topology_edges (
	id, workspace_id, source_urn, relation_type, target_urn, observed_at
) VALUES (
	$1::uuid, $2::uuid, $3, $4, $5, $6
)
ON CONFLICT (workspace_id, source_urn, relation_type, target_urn) DO UPDATE SET
	observed_at = EXCLUDED.observed_at`

	sqlInsertTopologyOutbox = `
INSERT INTO cp.outbox_events (
	id, workspace_id, event_type, subject, aggregate_urn, payload, created_at, next_retry_at
) VALUES (
	$1::uuid, $2::uuid, $3, $4, $5, $6::jsonb, $7, $8
)
ON CONFLICT DO NOTHING`

	sqlUpsertTopologyPendingOutboxWorkspace = `
INSERT INTO cp.outbox_pending_workspaces (workspace_id, updated_at)
VALUES ($1::uuid, NOW())
ON CONFLICT (workspace_id) DO UPDATE SET updated_at = NOW()`

	sqlSelectTopologyNodeByURN = `
SELECT
	id::text, workspace_id::text, urn, entity_kind, name, cluster_id, region,
	version, labels, properties, observed_at
FROM cp.topology_nodes
WHERE urn = $1`

	sqlBatchSelectTopologyNodesByURNs = `
SELECT
	id::text, workspace_id::text, urn, entity_kind, name, cluster_id, region,
	version, labels, properties, observed_at
FROM cp.topology_nodes
WHERE urn = ANY($1)`

	sqlListTopologyNodes = `
SELECT
	id::text, workspace_id::text, urn, entity_kind, name, cluster_id, region,
	version, labels, properties, observed_at
FROM cp.topology_nodes
ORDER BY urn ASC`

	sqlListTopologyEdges = `
SELECT
	id::text, workspace_id::text, source_urn, relation_type, target_urn, observed_at
FROM cp.topology_edges
ORDER BY id ASC`

	sqlSelectFrontierEdges = `
SELECT
	id::text, workspace_id::text, source_urn, relation_type, target_urn, observed_at
FROM cp.topology_edges
WHERE source_urn = ANY($1) OR target_urn = ANY($1)`

	sqlUpsertFederatedCluster = `
INSERT INTO cp.federated_clusters (
	workspace_id, cluster_id, region, provider, status, node_count, updated_at
) VALUES (
	$1::uuid, $2, $3, $4, $5, $6, $7
)
ON CONFLICT (workspace_id, cluster_id) DO UPDATE SET
	region     = EXCLUDED.region,
	provider   = EXCLUDED.provider,
	status     = EXCLUDED.status,
	node_count = CASE
		WHEN EXCLUDED.node_count > 0 THEN EXCLUDED.node_count
		ELSE (SELECT COUNT(*)::int FROM cp.topology_nodes WHERE cluster_id = EXCLUDED.cluster_id)
	END,
	updated_at = EXCLUDED.updated_at`

	sqlListTopologyClusters = `
SELECT
	c.cluster_id,
	c.region,
	GREATEST(c.node_count, COALESCE(n.cnt, 0))::int
FROM cp.federated_clusters c
LEFT JOIN (
	SELECT cluster_id, COUNT(*)::int AS cnt
	FROM cp.topology_nodes
	GROUP BY cluster_id
) n ON n.cluster_id = c.cluster_id
ORDER BY c.cluster_id ASC`
)

type pgxTx interface {
	Exec(ctx context.Context, sql string, arguments ...any) error
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
	Commit(ctx context.Context) error
	Rollback(ctx context.Context) error
}

type pgxPool interface {
	Begin(ctx context.Context) (pgxTx, error)
}

type pgxPoolAdapter struct {
	pool *pgxpool.Pool
}

type pgxTxAdapter struct {
	tx pgx.Tx
}

func (a pgxTxAdapter) Exec(ctx context.Context, sql string, arguments ...any) error {
	_, err := a.tx.Exec(ctx, sql, arguments...)
	return err
}

func (a pgxTxAdapter) Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error) {
	return a.tx.Query(ctx, sql, args...)
}

func (a pgxTxAdapter) QueryRow(ctx context.Context, sql string, args ...any) pgx.Row {
	return a.tx.QueryRow(ctx, sql, args...)
}

func (a pgxTxAdapter) Commit(ctx context.Context) error   { return a.tx.Commit(ctx) }
func (a pgxTxAdapter) Rollback(ctx context.Context) error { return a.tx.Rollback(ctx) }

func (a pgxPoolAdapter) Begin(ctx context.Context) (pgxTx, error) {
	tx, err := a.pool.Begin(ctx)
	if err != nil {
		return nil, err
	}
	return pgxTxAdapter{tx: tx}, nil
}

// PGXTopologyRepository persists topology nodes, edges, and outbox records directly
// via pgxpool.Pool while enforcing transaction-local PostgreSQL RLS isolation.
type PGXTopologyRepository struct {
	db pgxPool
}

// NewPGXRepository constructs a PGXTopologyRepository backed by pool.
func NewPGXRepository(pool *pgxpool.Pool) *PGXTopologyRepository {
	var db pgxPool
	if pool != nil {
		db = pgxPoolAdapter{pool: pool}
	}
	return &PGXTopologyRepository{db: db}
}

// PersistsOutboxAtomically reports that UpsertNodeWithOutbox and UpsertEdgeWithOutbox
// persist entity, outbox event, and pending-workspace pointer in one DB transaction.
func (*PGXTopologyRepository) PersistsOutboxAtomically() bool { return true }

func (r *PGXTopologyRepository) withWorkspaceTx(ctx context.Context, ws contracts.WorkspaceID, fn func(tx pgxTx) error) error {
	if r == nil || r.db == nil {
		return errors.New("pgx topology repository pool is nil")
	}
	if err := ws.ValidateUUID(); err != nil {
		return err
	}
	tx, err := r.db.Begin(ctx)
	if err != nil {
		return fmt.Errorf("begin topology tx: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	if err := tx.Exec(ctx, sqlSetLocalWorkspace, ws.String()); err != nil {
		return fmt.Errorf("set local workspace_id: %w", err)
	}
	if err := fn(tx); err != nil {
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("commit topology tx: %w", err)
	}
	return nil
}

func (r *PGXTopologyRepository) UpsertNodeWithOutbox(ctx context.Context, node domain.TopologyNode, rec kernel.OutboxRecord) error {
	m, err := NodeFromDomain(node)
	if err != nil {
		return err
	}
	payload := rec.Payload
	if len(payload) == 0 {
		payload = json.RawMessage(`{}`)
	}
	createdAt := rec.CreatedAt.UTC()
	if createdAt.IsZero() {
		createdAt = time.Now().UTC()
	}
	nextRetryAt := rec.NextRetryAt.UTC()
	if nextRetryAt.IsZero() {
		nextRetryAt = createdAt
	}
	return r.withWorkspaceTx(ctx, node.WorkspaceID, func(tx pgxTx) error {
		if err := tx.Exec(
			ctx,
			sqlUpsertTopologyNode,
			m.ID,
			m.WorkspaceID,
			m.URN,
			m.EntityKind,
			m.Name,
			m.ClusterID,
			m.Region,
			m.Version,
			[]byte(m.LabelsJSON),
			[]byte(m.PropertiesJSON),
			m.ObservedAt,
		); err != nil {
			return fmt.Errorf("upsert topology node %q: %w", m.URN, err)
		}
		if err := tx.Exec(
			ctx,
			sqlUpsertFederatedCluster,
			m.WorkspaceID,
			m.ClusterID,
			m.Region,
			"kubernetes",
			"healthy",
			0,
			m.ObservedAt,
		); err != nil {
			return fmt.Errorf("upsert federated cluster %q: %w", m.ClusterID, err)
		}
		if err := tx.Exec(
			ctx,
			sqlInsertTopologyOutbox,
			rec.ID,
			rec.WorkspaceID.String(),
			rec.EventType,
			rec.Subject,
			rec.AggregateURN,
			[]byte(payload),
			createdAt,
			nextRetryAt,
		); err != nil {
			return fmt.Errorf("insert topology node outbox %q: %w", rec.ID, err)
		}
		if err := tx.Exec(ctx, sqlUpsertTopologyPendingOutboxWorkspace, rec.WorkspaceID.String()); err != nil {
			return fmt.Errorf("upsert pending outbox workspace %q: %w", rec.WorkspaceID, err)
		}
		return nil
	})
}

// UpsertCluster persists or updates a cluster entry in cp.federated_clusters under RLS.
func (r *PGXTopologyRepository) UpsertCluster(ctx context.Context, ws contracts.WorkspaceID, cluster domain.FederatedClusterRecord) error {
	cid, reg := domain.NormalizeCluster(cluster.ClusterID, cluster.Region)
	provider := cluster.Provider
	if provider == "" {
		provider = "kubernetes"
	}
	status := cluster.Status
	if status == "" {
		status = "healthy"
	}
	updatedAt := cluster.UpdatedAt.UTC()
	if updatedAt.IsZero() {
		updatedAt = time.Now().UTC()
	}
	nodeCount := cluster.NodeCount
	if nodeCount < 0 {
		nodeCount = 0
	}
	return r.withWorkspaceTx(ctx, ws, func(tx pgxTx) error {
		if err := tx.Exec(
			ctx,
			sqlUpsertFederatedCluster,
			ws.String(),
			cid,
			reg,
			provider,
			status,
			nodeCount,
			updatedAt,
		); err != nil {
			return fmt.Errorf("upsert federated cluster %q: %w", cid, err)
		}
		return nil
	})
}

func (r *PGXTopologyRepository) UpsertEdgeWithOutbox(ctx context.Context, edge domain.TopologyEdge, rec kernel.OutboxRecord) error {
	m := EdgeFromDomain(edge)
	payload := rec.Payload
	if len(payload) == 0 {
		payload = json.RawMessage(`{}`)
	}
	createdAt := rec.CreatedAt.UTC()
	if createdAt.IsZero() {
		createdAt = time.Now().UTC()
	}
	nextRetryAt := rec.NextRetryAt.UTC()
	if nextRetryAt.IsZero() {
		nextRetryAt = createdAt
	}
	return r.withWorkspaceTx(ctx, edge.WorkspaceID, func(tx pgxTx) error {
		if err := tx.Exec(
			ctx,
			sqlUpsertTopologyEdge,
			m.ID,
			m.WorkspaceID,
			m.SourceURN,
			m.RelationType,
			m.TargetURN,
			m.ObservedAt,
		); err != nil {
			return fmt.Errorf("upsert topology edge %q->%q: %w", m.SourceURN, m.TargetURN, err)
		}
		if err := tx.Exec(
			ctx,
			sqlInsertTopologyOutbox,
			rec.ID,
			rec.WorkspaceID.String(),
			rec.EventType,
			rec.Subject,
			rec.AggregateURN,
			[]byte(payload),
			createdAt,
			nextRetryAt,
		); err != nil {
			return fmt.Errorf("insert topology edge outbox %q: %w", rec.ID, err)
		}
		if err := tx.Exec(ctx, sqlUpsertTopologyPendingOutboxWorkspace, rec.WorkspaceID.String()); err != nil {
			return fmt.Errorf("upsert pending outbox workspace %q: %w", rec.WorkspaceID, err)
		}
		return nil
	})
}

func scanTopologyNode(row pgx.Row) (domain.TopologyNode, error) {
	var (
		m      TopologyNodeModel
		labels []byte
		props  []byte
	)
	if err := row.Scan(
		&m.ID,
		&m.WorkspaceID,
		&m.URN,
		&m.EntityKind,
		&m.Name,
		&m.ClusterID,
		&m.Region,
		&m.Version,
		&labels,
		&props,
		&m.ObservedAt,
	); err != nil {
		return domain.TopologyNode{}, err
	}
	m.LabelsJSON = append(json.RawMessage(nil), labels...)
	m.PropertiesJSON = append(json.RawMessage(nil), props...)
	return m.ToDomain()
}

func scanTopologyEdge(row pgx.Row) (domain.TopologyEdge, error) {
	var m TopologyEdgeModel
	if err := row.Scan(
		&m.ID,
		&m.WorkspaceID,
		&m.SourceURN,
		&m.RelationType,
		&m.TargetURN,
		&m.ObservedAt,
	); err != nil {
		return domain.TopologyEdge{}, err
	}
	return m.ToDomain()
}

func (r *PGXTopologyRepository) GetNodeByURN(ctx context.Context, ws contracts.WorkspaceID, urn string) (domain.TopologyNode, error) {
	var node domain.TopologyNode
	err := r.withWorkspaceTx(ctx, ws, func(tx pgxTx) error {
		n, err := scanTopologyNode(tx.QueryRow(ctx, sqlSelectTopologyNodeByURN, urn))
		if err != nil {
			return err
		}
		node = n
		return nil
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return domain.TopologyNode{}, domain.ErrNodeNotFound
	}
	if err != nil {
		return domain.TopologyNode{}, err
	}
	return node, nil
}

func (r *PGXTopologyRepository) BatchGetNodesByURNs(ctx context.Context, ws contracts.WorkspaceID, urns []string) ([]domain.TopologyNode, error) {
	if r == nil || r.db == nil {
		return nil, errors.New("pgx topology repository pool is nil")
	}
	if err := ws.ValidateUUID(); err != nil {
		return nil, err
	}
	if len(urns) == 0 {
		return []domain.TopologyNode{}, nil
	}
	nodes := make([]domain.TopologyNode, 0, len(urns))
	err := r.withWorkspaceTx(ctx, ws, func(tx pgxTx) error {
		rows, err := tx.Query(ctx, sqlBatchSelectTopologyNodesByURNs, urns)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			n, err := scanTopologyNode(rows)
			if err != nil {
				return err
			}
			nodes = append(nodes, n)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, err
	}
	return nodes, nil
}

func (r *PGXTopologyRepository) ListGraph(ctx context.Context, ws contracts.WorkspaceID) ([]domain.TopologyNode, []domain.TopologyEdge, error) {
	nodes := make([]domain.TopologyNode, 0)
	edges := make([]domain.TopologyEdge, 0)
	err := r.withWorkspaceTx(ctx, ws, func(tx pgxTx) error {
		nodeRows, err := tx.Query(ctx, sqlListTopologyNodes)
		if err != nil {
			return err
		}
		for nodeRows.Next() {
			n, err := scanTopologyNode(nodeRows)
			if err != nil {
				nodeRows.Close()
				return err
			}
			nodes = append(nodes, n)
		}
		if err := nodeRows.Err(); err != nil {
			nodeRows.Close()
			return err
		}
		nodeRows.Close()

		edgeRows, err := tx.Query(ctx, sqlListTopologyEdges)
		if err != nil {
			return err
		}
		defer edgeRows.Close()
		for edgeRows.Next() {
			e, err := scanTopologyEdge(edgeRows)
			if err != nil {
				return err
			}
			edges = append(edges, e)
		}
		return edgeRows.Err()
	})
	if err != nil {
		return nil, nil, err
	}
	return nodes, edges, nil
}

func (r *PGXTopologyRepository) loadSubgraph(
	ctx context.Context,
	ws contracts.WorkspaceID,
	rootURN string,
	hops int,
) (map[string]domain.TopologyNode, map[string][]domain.TopologyEdge, error) {
	hops = domain.ClampMaxHops(hops)
	visitedNodes := map[string]struct{}{rootURN: {}}
	visitedEdges := make(map[string]domain.TopologyEdge)
	frontier := []string{rootURN}
	nodeByURN := make(map[string]domain.TopologyNode)

	err := r.withWorkspaceTx(ctx, ws, func(tx pgxTx) error {
		for depth := 0; depth < hops && len(frontier) > 0 && len(visitedNodes) < domain.MaxReturnedNodes; depth++ {
			edgeRows, err := tx.Query(ctx, sqlSelectFrontierEdges, frontier)
			if err != nil {
				return err
			}
			nextFrontier := make([]string, 0)
			for edgeRows.Next() {
				e, err := scanTopologyEdge(edgeRows)
				if err != nil {
					edgeRows.Close()
					return err
				}
				if _, seen := visitedNodes[e.SourceURN]; !seen {
					if len(visitedNodes) >= domain.MaxReturnedNodes {
						continue
					}
					visitedNodes[e.SourceURN] = struct{}{}
					nextFrontier = append(nextFrontier, e.SourceURN)
				}
				if _, seen := visitedNodes[e.TargetURN]; !seen {
					if len(visitedNodes) >= domain.MaxReturnedNodes {
						continue
					}
					visitedNodes[e.TargetURN] = struct{}{}
					nextFrontier = append(nextFrontier, e.TargetURN)
				}
				visitedEdges[e.ID] = e
			}
			if err := edgeRows.Err(); err != nil {
				edgeRows.Close()
				return err
			}
			edgeRows.Close()
			frontier = nextFrontier
		}

		urns := make([]string, 0, len(visitedNodes))
		for u := range visitedNodes {
			urns = append(urns, u)
		}
		nodeRows, err := tx.Query(ctx, sqlBatchSelectTopologyNodesByURNs, urns)
		if err != nil {
			return err
		}
		defer nodeRows.Close()
		for nodeRows.Next() {
			n, err := scanTopologyNode(nodeRows)
			if err != nil {
				return err
			}
			nodeByURN[n.URN] = n
		}
		return nodeRows.Err()
	})
	if err != nil {
		return nil, nil, err
	}

	adj := make(map[string][]domain.TopologyEdge)
	for _, e := range visitedEdges {
		adj[e.SourceURN] = append(adj[e.SourceURN], e)
		if e.TargetURN != e.SourceURN {
			adj[e.TargetURN] = append(adj[e.TargetURN], e)
		}
	}
	return nodeByURN, adj, nil
}

// GetNeighbors executes indexed k-hop frontier expansion in PostgreSQL under RLS.
func (r *PGXTopologyRepository) GetNeighbors(ctx context.Context, ws contracts.WorkspaceID, rootURN string, hops int) (domain.BlastRadiusResult, error) {
	hops = domain.ClampMaxHops(hops)
	nodeByURN, adj, err := r.loadSubgraph(ctx, ws, rootURN, hops)
	if err != nil {
		return domain.BlastRadiusResult{}, err
	}
	return domain.ComputeKHopNeighborsIndexed(
		rootURN,
		hops,
		func(urn string) (domain.TopologyNode, bool) {
			n, ok := nodeByURN[urn]
			return n, ok
		},
		func(urn string) []domain.TopologyEdge {
			return adj[urn]
		},
	), nil
}

// GetFederatedBlastRadius computes cross-cluster impact propagation from PostgreSQL under RLS.
func (r *PGXTopologyRepository) GetFederatedBlastRadius(ctx context.Context, ws contracts.WorkspaceID, seedURN string, maxHops int) (domain.FederatedBlastRadius, error) {
	maxHops = domain.ClampMaxHops(maxHops)
	nodeByURN, adj, err := r.loadSubgraph(ctx, ws, seedURN, maxHops)
	if err != nil {
		return domain.FederatedBlastRadius{}, err
	}
	return domain.ComputeFederatedBlastRadius(
		seedURN,
		maxHops,
		func(urn string) (domain.TopologyNode, bool) {
			n, ok := nodeByURN[urn]
			return n, ok
		},
		func(urn string) []domain.TopologyEdge {
			return adj[urn]
		},
	), nil
}

// ListClusters returns cluster summaries aggregated in PostgreSQL under RLS.
func (r *PGXTopologyRepository) ListClusters(ctx context.Context, ws contracts.WorkspaceID) ([]domain.FederatedClusterSummary, error) {
	out := make([]domain.FederatedClusterSummary, 0)
	err := r.withWorkspaceTx(ctx, ws, func(tx pgxTx) error {
		rows, err := tx.Query(ctx, sqlListTopologyClusters)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var s domain.FederatedClusterSummary
			if err := rows.Scan(&s.ClusterID, &s.Region, &s.NodeCount); err != nil {
				return err
			}
			s.ClusterID, s.Region = domain.NormalizeCluster(s.ClusterID, s.Region)
			out = append(out, s)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}
