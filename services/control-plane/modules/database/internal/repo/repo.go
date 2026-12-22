package repo

import (
	"context"
	"errors"
	"fmt"

	"github.com/DRAG0NM/Intermind/services/control-plane/modules/database/internal/domain"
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

func (r *Repository) Upsert(ctx context.Context, inst domain.DBInstance) error {
	m, err := FromDomain(inst)
	if err != nil {
		return err
	}
	return withWorkspaceTx(ctx, r.db, inst.WorkspaceID, func(tx *gorm.DB) error {
		return tx.Clauses(clause.OnConflict{
			Columns: []clause.Column{{Name: "workspace_id"}, {Name: "urn"}},
			DoUpdates: clause.AssignmentColumns([]string{
				"name", "engine", "host", "port", "database_name", "credential_ref",
				"pool_max_conns", "pool_active_conns", "pool_idle_conns", "status",
				"metadata", "version", "updated_at",
			}),
		}).Create(&m).Error
	})
}

func (r *Repository) GetByURN(ctx context.Context, ws contracts.WorkspaceID, urn string) (domain.DBInstance, error) {
	var m DBInstanceModel
	err := withWorkspaceTx(ctx, r.db, ws, func(tx *gorm.DB) error {
		return tx.Where("urn = ?", urn).First(&m).Error
	})
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return domain.DBInstance{}, domain.ErrInstanceNotFound
	}
	if err != nil {
		return domain.DBInstance{}, err
	}
	return m.ToDomain()
}

func (r *Repository) ListByWorkspace(ctx context.Context, ws contracts.WorkspaceID) ([]domain.DBInstance, error) {
	var models []DBInstanceModel
	err := withWorkspaceTx(ctx, r.db, ws, func(tx *gorm.DB) error {
		return tx.Order("updated_at DESC").Find(&models).Error
	})
	if err != nil {
		return nil, err
	}
	out := make([]domain.DBInstance, 0, len(models))
	for _, m := range models {
		inst, err := m.ToDomain()
		if err != nil {
			return nil, err
		}
		out = append(out, inst)
	}
	return out, nil
}
