package repo

import (
	"context"
	"errors"
	"fmt"

	"github.com/intermind-ai/intermind/v2/services/control-plane/modules/gateway/internal/domain"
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

func (r *Repository) Save(ctx context.Context, t domain.SiteTunnel) error {
	m := FromDomain(t)
	return withWorkspaceTx(ctx, r.db, t.WorkspaceID, func(tx *gorm.DB) error {
		return tx.Clauses(clause.OnConflict{
			Columns:   []clause.Column{{Name: "workspace_id"}, {Name: "agent_id"}},
			DoUpdates: clause.AssignmentColumns([]string{"spiffe_uri", "protocol", "remote_addr", "state", "cert_expires_at", "last_heartbeat_at"}),
		}).Create(&m).Error
	})
}

func (r *Repository) GetByID(ctx context.Context, ws contracts.WorkspaceID, id string) (domain.SiteTunnel, error) {
	var m SiteTunnelModel
	err := withWorkspaceTx(ctx, r.db, ws, func(tx *gorm.DB) error {
		return tx.Where("id = ?", id).First(&m).Error
	})
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return domain.SiteTunnel{}, domain.ErrTunnelNotFound
	}
	if err != nil {
		return domain.SiteTunnel{}, err
	}
	return m.ToDomain()
}

func (r *Repository) ListByWorkspace(ctx context.Context, ws contracts.WorkspaceID) ([]domain.SiteTunnel, error) {
	var models []SiteTunnelModel
	err := withWorkspaceTx(ctx, r.db, ws, func(tx *gorm.DB) error {
		return tx.Order("connected_at DESC").Find(&models).Error
	})
	if err != nil {
		return nil, err
	}
	out := make([]domain.SiteTunnel, 0, len(models))
	for _, m := range models {
		t, err := m.ToDomain()
		if err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, nil
}
