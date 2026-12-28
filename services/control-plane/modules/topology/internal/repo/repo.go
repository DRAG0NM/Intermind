package repo

import (
	"context"
	"errors"
	"fmt"

	"github.com/DRAG0NM/Intermind/services/control-plane/kernel"
	"github.com/DRAG0NM/Intermind/services/control-plane/modules/topology/internal/domain"
	"github.com/DRAG0NM/Intermind/services/control-plane/pkg/contracts"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

type Repository struct {
	db *gorm.DB
}

func NewRepository(db *gorm.DB) *Repository { return &Repository{db: db} }

// PersistsOutboxAtomically reports that UpsertNodeWithOutbox and UpsertEdgeWithOutbox
// persist entity, outbox event, and pending-workspace pointer in one DB transaction.
func (*Repository) PersistsOutboxAtomically() bool { return true }

func withWorkspaceTx(ctx context.Context, db *gorm.DB, ws contracts.WorkspaceID, fn func(tx *gorm.DB) error) error {
	if err := ws.ValidateUUID(); err != nil {
		return err
	}
	return db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		if err := tx.Exec("SELECT set_config('app.current_workspace_id', ?, true)", ws.String()).Error; err != nil {
			return fmt.Errorf("set local workspace_id: %w", err)
		}
		return fn(tx)
	})
}

func (r *Repository) UpsertNodeWithOutbox(ctx context.Context, node domain.TopologyNode, rec kernel.OutboxRecord) error {
	m, err := NodeFromDomain(node)
	if err != nil {
		return err
	}
	ob := OutboxFromRecord(rec)
	return withWorkspaceTx(ctx, r.db, node.WorkspaceID, func(tx *gorm.DB) error {
		if err := tx.Clauses(clause.OnConflict{
			Columns:   []clause.Column{{Name: "workspace_id"}, {Name: "urn"}},
			DoUpdates: clause.AssignmentColumns([]string{"entity_kind", "name", "cluster_id", "region", "version", "labels", "properties", "observed_at"}),
		}).Create(&m).Error; err != nil {
			return err
		}
		if err := tx.Create(&ob).Error; err != nil {
			return err
		}
		if err := tx.Exec(
			"INSERT INTO cp.outbox_pending_workspaces (workspace_id, updated_at) VALUES (?::uuid, NOW()) ON CONFLICT (workspace_id) DO UPDATE SET updated_at = NOW()",
			rec.WorkspaceID.String(),
		).Error; err != nil {
			return fmt.Errorf("upsert pending outbox workspace: %w", err)
		}
		return nil
	})
}

func (r *Repository) UpsertEdgeWithOutbox(ctx context.Context, edge domain.TopologyEdge, rec kernel.OutboxRecord) error {
	m := EdgeFromDomain(edge)
	ob := OutboxFromRecord(rec)
	return withWorkspaceTx(ctx, r.db, edge.WorkspaceID, func(tx *gorm.DB) error {
		if err := tx.Clauses(clause.OnConflict{
			Columns:   []clause.Column{{Name: "workspace_id"}, {Name: "source_urn"}, {Name: "relation_type"}, {Name: "target_urn"}},
			DoUpdates: clause.AssignmentColumns([]string{"observed_at"}),
		}).Create(&m).Error; err != nil {
			return err
		}
		if err := tx.Create(&ob).Error; err != nil {
			return err
		}
		if err := tx.Exec(
			"INSERT INTO cp.outbox_pending_workspaces (workspace_id, updated_at) VALUES (?::uuid, NOW()) ON CONFLICT (workspace_id) DO UPDATE SET updated_at = NOW()",
			rec.WorkspaceID.String(),
		).Error; err != nil {
			return fmt.Errorf("upsert pending outbox workspace: %w", err)
		}
		return nil
	})
}

func (r *Repository) GetNodeByURN(ctx context.Context, ws contracts.WorkspaceID, urn string) (domain.TopologyNode, error) {
	var m TopologyNodeModel
	err := withWorkspaceTx(ctx, r.db, ws, func(tx *gorm.DB) error {
		return tx.Where("urn = ?", urn).First(&m).Error
	})
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return domain.TopologyNode{}, domain.ErrNodeNotFound
	}
	if err != nil {
		return domain.TopologyNode{}, err
	}
	return m.ToDomain()
}

func (r *Repository) BatchGetNodesByURNs(ctx context.Context, ws contracts.WorkspaceID, urns []string) ([]domain.TopologyNode, error) {
	var models []TopologyNodeModel
	err := withWorkspaceTx(ctx, r.db, ws, func(tx *gorm.DB) error {
		return tx.Where("urn IN ?", urns).Find(&models).Error
	})
	if err != nil {
		return nil, err
	}
	out := make([]domain.TopologyNode, 0, len(models))
	for _, m := range models {
		n, err := m.ToDomain()
		if err != nil {
			return nil, err
		}
		out = append(out, n)
	}
	return out, nil
}

func (r *Repository) ListGraph(ctx context.Context, ws contracts.WorkspaceID) ([]domain.TopologyNode, []domain.TopologyEdge, error) {
	var nodeModels []TopologyNodeModel
	var edgeModels []TopologyEdgeModel
	err := withWorkspaceTx(ctx, r.db, ws, func(tx *gorm.DB) error {
		if err := tx.Find(&nodeModels).Error; err != nil {
			return err
		}
		return tx.Find(&edgeModels).Error
	})
	if err != nil {
		return nil, nil, err
	}
	nodes := make([]domain.TopologyNode, 0, len(nodeModels))
	for _, m := range nodeModels {
		n, err := m.ToDomain()
		if err != nil {
			return nil, nil, err
		}
		nodes = append(nodes, n)
	}
	edges := make([]domain.TopologyEdge, 0, len(edgeModels))
	for _, m := range edgeModels {
		e, err := m.ToDomain()
		if err != nil {
			return nil, nil, err
		}
		edges = append(edges, e)
	}
	return nodes, edges, nil
}

// GetNeighbors executes indexed k-hop frontier expansion in PostgreSQL instead of
// loading the full workspace graph on every query, bounded by MaxAllowedHops and MaxReturnedNodes.
func (r *Repository) GetNeighbors(ctx context.Context, ws contracts.WorkspaceID, rootURN string, hops int) (domain.BlastRadiusResult, error) {
	hops = domain.ClampMaxHops(hops)
	visitedNodes := map[string]struct{}{rootURN: {}}
	visitedEdges := make(map[string]domain.TopologyEdge)
	frontier := []string{rootURN}
	nodeByURN := make(map[string]domain.TopologyNode)

	err := withWorkspaceTx(ctx, r.db, ws, func(tx *gorm.DB) error {
		for depth := 0; depth < hops && len(frontier) > 0 && len(visitedNodes) < domain.MaxReturnedNodes; depth++ {
			var edgeModels []TopologyEdgeModel
			if err := tx.Where("source_urn IN ? OR target_urn IN ?", frontier, frontier).Find(&edgeModels).Error; err != nil {
				return err
			}
			nextFrontier := make([]string, 0)
			for _, m := range edgeModels {
				e, err := m.ToDomain()
				if err != nil {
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
			frontier = nextFrontier
		}

		urns := make([]string, 0, len(visitedNodes))
		for u := range visitedNodes {
			urns = append(urns, u)
		}
		var nodeModels []TopologyNodeModel
		if err := tx.Where("urn IN ?", urns).Find(&nodeModels).Error; err != nil {
			return err
		}
		for _, m := range nodeModels {
			n, err := m.ToDomain()
			if err != nil {
				return err
			}
			nodeByURN[n.URN] = n
		}
		return nil
	})
	if err != nil {
		return domain.BlastRadiusResult{}, err
	}

	outAdj := make(map[string][]domain.TopologyEdge)
	for _, e := range visitedEdges {
		outAdj[e.SourceURN] = append(outAdj[e.SourceURN], e)
		if e.TargetURN != e.SourceURN {
			outAdj[e.TargetURN] = append(outAdj[e.TargetURN], e)
		}
	}
	return domain.ComputeKHopNeighborsIndexed(
		rootURN,
		hops,
		func(urn string) (domain.TopologyNode, bool) {
			n, ok := nodeByURN[urn]
			return n, ok
		},
		func(urn string) []domain.TopologyEdge {
			return outAdj[urn]
		},
	), nil
}
