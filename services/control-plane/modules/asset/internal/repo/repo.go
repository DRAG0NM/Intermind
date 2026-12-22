package repo

import (
	"context"
	"errors"
	"fmt"

	"github.com/DRAG0NM/Intermind/services/control-plane/modules/asset/internal/domain"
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

func (r *Repository) Upsert(ctx context.Context, host domain.ManagedHost) error {
	m, err := FromDomain(host)
	if err != nil {
		return err
	}
	return withWorkspaceTx(ctx, r.db, host.WorkspaceID, func(tx *gorm.DB) error {
		return tx.Clauses(clause.OnConflict{
			Columns:   []clause.Column{{Name: "workspace_id"}, {Name: "urn"}},
			DoUpdates: clause.AssignmentColumns([]string{"hostname", "address", "os", "arch", "credential_ref", "labels", "cluster_id", "region", "status", "version", "updated_at"}),
		}).Create(&m).Error
	})
}

func (r *Repository) GetByURN(ctx context.Context, ws contracts.WorkspaceID, urn string) (domain.ManagedHost, error) {
	var m ManagedHostModel
	err := withWorkspaceTx(ctx, r.db, ws, func(tx *gorm.DB) error {
		return tx.Where("urn = ?", urn).First(&m).Error
	})
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return domain.ManagedHost{}, domain.ErrHostNotFound
	}
	if err != nil {
		return domain.ManagedHost{}, err
	}
	return m.ToDomain()
}

func (r *Repository) BatchGetByURNs(ctx context.Context, ws contracts.WorkspaceID, urns []string) ([]domain.ManagedHost, error) {
	if len(urns) == 0 {
		return []domain.ManagedHost{}, nil
	}
	var models []ManagedHostModel
	err := withWorkspaceTx(ctx, r.db, ws, func(tx *gorm.DB) error {
		return tx.Where("urn IN ?", urns).Find(&models).Error
	})
	if err != nil {
		return nil, err
	}
	return mapModels(models)
}

func (r *Repository) ListByWorkspace(ctx context.Context, ws contracts.WorkspaceID) ([]domain.ManagedHost, error) {
	var models []ManagedHostModel
	err := withWorkspaceTx(ctx, r.db, ws, func(tx *gorm.DB) error {
		return tx.Order("updated_at DESC").Find(&models).Error
	})
	if err != nil {
		return nil, err
	}
	return mapModels(models)
}

func mapModels(models []ManagedHostModel) ([]domain.ManagedHost, error) {
	out := make([]domain.ManagedHost, 0, len(models))
	for _, m := range models {
		h, err := m.ToDomain()
		if err != nil {
			return nil, err
		}
		out = append(out, h)
	}
	return out, nil
}
