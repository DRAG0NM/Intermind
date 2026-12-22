package repo

import (
	"context"
	"errors"
	"fmt"

	"github.com/intermind-ai/intermind/v2/services/control-plane/kernel"
	"github.com/intermind-ai/intermind/v2/services/control-plane/modules/topology/internal/domain"
	"github.com/intermind-ai/intermind/v2/services/control-plane/pkg/contracts"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

type Repository struct {
	db *gorm.DB
}

func NewRepository(db *gorm.DB) *Repository { return &Repository{db: db} }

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
			DoUpdates: clause.AssignmentColumns([]string{"entity_kind", "name", "version", "labels", "properties", "observed_at"}),
		}).Create(&m).Error; err != nil {
			return err
		}
		return tx.Create(&ob).Error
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
		return tx.Create(&ob).Error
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
