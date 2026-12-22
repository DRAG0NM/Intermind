package repo

import (
	"context"
	"errors"
	"fmt"

	"github.com/DRAG0NM/Intermind/services/control-plane/modules/kubernetes/internal/domain"
	"github.com/DRAG0NM/Intermind/services/control-plane/pkg/contracts"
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

func (r *Repository) Upsert(ctx context.Context, dep domain.Deployment) error {
	m, err := FromDomain(dep)
	if err != nil {
		return err
	}
	return withWorkspaceTx(ctx, r.db, dep.WorkspaceID, func(tx *gorm.DB) error {
		return tx.Clauses(clause.OnConflict{
			Columns: []clause.Column{{Name: "workspace_id"}, {Name: "urn"}},
			DoUpdates: clause.AssignmentColumns([]string{
				"cluster", "namespace", "name", "image", "replicas", "available_replicas",
				"revision", "status", "labels", "rollout_history", "pods", "version", "updated_at",
			}),
		}).Create(&m).Error
	})
}

func (r *Repository) GetByURN(ctx context.Context, ws contracts.WorkspaceID, urn string) (domain.Deployment, error) {
	var m K8sDeploymentModel
	err := withWorkspaceTx(ctx, r.db, ws, func(tx *gorm.DB) error {
		return tx.Where("urn = ?", urn).First(&m).Error
	})
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return domain.Deployment{}, domain.ErrDeploymentNotFound
	}
	if err != nil {
		return domain.Deployment{}, err
	}
	return m.ToDomain()
}

func (r *Repository) ListByWorkspace(ctx context.Context, ws contracts.WorkspaceID) ([]domain.Deployment, error) {
	var models []K8sDeploymentModel
	err := withWorkspaceTx(ctx, r.db, ws, func(tx *gorm.DB) error {
		return tx.Order("updated_at DESC").Find(&models).Error
	})
	if err != nil {
		return nil, err
	}
	out := make([]domain.Deployment, 0, len(models))
	for _, m := range models {
		d, err := m.ToDomain()
		if err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, nil
}
