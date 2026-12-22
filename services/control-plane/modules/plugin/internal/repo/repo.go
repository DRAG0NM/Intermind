package repo

import (
	"context"
	"errors"
	"fmt"

	"github.com/DRAG0NM/Intermind/services/control-plane/modules/plugin/internal/domain"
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

func (r *Repository) Upsert(ctx context.Context, reg domain.PluginRegistration) error {
	m, err := FromDomain(reg)
	if err != nil {
		return err
	}
	return withWorkspaceTx(ctx, r.db, reg.WorkspaceID, func(tx *gorm.DB) error {
		return tx.Clauses(clause.OnConflict{
			Columns: []clause.Column{{Name: "workspace_id"}, {Name: "plugin_id"}},
			DoUpdates: clause.AssignmentColumns([]string{
				"name", "version", "tier", "manifest", "enabled",
				"health_status", "last_health_at", "last_health_msg", "updated_at",
			}),
		}).Create(&m).Error
	})
}

func (r *Repository) GetByPluginID(ctx context.Context, ws contracts.WorkspaceID, pluginID string) (domain.PluginRegistration, error) {
	var m PluginRegistrationModel
	err := withWorkspaceTx(ctx, r.db, ws, func(tx *gorm.DB) error {
		return tx.Where("plugin_id = ?", pluginID).First(&m).Error
	})
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return domain.PluginRegistration{}, domain.ErrPluginNotFound
	}
	if err != nil {
		return domain.PluginRegistration{}, err
	}
	return m.ToDomain()
}

func (r *Repository) ListByWorkspace(ctx context.Context, ws contracts.WorkspaceID) ([]domain.PluginRegistration, error) {
	var models []PluginRegistrationModel
	err := withWorkspaceTx(ctx, r.db, ws, func(tx *gorm.DB) error {
		return tx.Order("plugin_id ASC").Find(&models).Error
	})
	if err != nil {
		return nil, err
	}
	out := make([]domain.PluginRegistration, 0, len(models))
	for _, m := range models {
		reg, err := m.ToDomain()
		if err != nil {
			return nil, err
		}
		out = append(out, reg)
	}
	return out, nil
}

func (r *Repository) Delete(ctx context.Context, ws contracts.WorkspaceID, pluginID string) error {
	return withWorkspaceTx(ctx, r.db, ws, func(tx *gorm.DB) error {
		res := tx.Where("plugin_id = ?", pluginID).Delete(&PluginRegistrationModel{})
		if res.Error != nil {
			return res.Error
		}
		if res.RowsAffected == 0 {
			return domain.ErrPluginNotFound
		}
		return nil
	})
}
