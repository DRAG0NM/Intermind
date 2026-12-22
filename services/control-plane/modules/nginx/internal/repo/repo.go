package repo

import (
	"context"
	"errors"
	"fmt"

	"github.com/DRAG0NM/Intermind/services/control-plane/modules/nginx/internal/domain"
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

func (r *Repository) Upsert(ctx context.Context, u domain.NginxUpstream) error {
	m, err := FromDomain(u)
	if err != nil {
		return err
	}
	return withWorkspaceTx(ctx, r.db, u.WorkspaceID, func(tx *gorm.DB) error {
		return tx.Clauses(clause.OnConflict{
			Columns: []clause.Column{{Name: "workspace_id"}, {Name: "urn"}},
			DoUpdates: clause.AssignmentColumns([]string{
				"name", "cluster", "host_urn", "backends", "vhosts",
				"config_hash", "last_test_passed", "status", "version", "updated_at",
			}),
		}).Create(&m).Error
	})
}

func (r *Repository) GetByURN(ctx context.Context, ws contracts.WorkspaceID, urn string) (domain.NginxUpstream, error) {
	var m NginxUpstreamModel
	err := withWorkspaceTx(ctx, r.db, ws, func(tx *gorm.DB) error {
		return tx.Where("urn = ?", urn).First(&m).Error
	})
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return domain.NginxUpstream{}, domain.ErrUpstreamNotFound
	}
	if err != nil {
		return domain.NginxUpstream{}, err
	}
	return m.ToDomain()
}

func (r *Repository) ListByWorkspace(ctx context.Context, ws contracts.WorkspaceID) ([]domain.NginxUpstream, error) {
	var models []NginxUpstreamModel
	err := withWorkspaceTx(ctx, r.db, ws, func(tx *gorm.DB) error {
		return tx.Order("updated_at DESC").Find(&models).Error
	})
	if err != nil {
		return nil, err
	}
	out := make([]domain.NginxUpstream, 0, len(models))
	for _, m := range models {
		u, err := m.ToDomain()
		if err != nil {
			return nil, err
		}
		out = append(out, u)
	}
	return out, nil
}
