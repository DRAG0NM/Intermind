package repo

import (
	"context"
	"errors"
	"fmt"

	"github.com/DRAG0NM/Intermind/services/control-plane/modules/console/internal/domain"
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

func (r *Repository) Save(ctx context.Context, s domain.ConsoleSession) error {
	m, err := FromDomain(s)
	if err != nil {
		return err
	}
	return withWorkspaceTx(ctx, r.db, s.WorkspaceID, func(tx *gorm.DB) error {
		return tx.Clauses(clause.OnConflict{
			Columns: []clause.Column{{Name: "id"}},
			DoUpdates: clause.AssignmentColumns([]string{
				"status", "entries", "transcript_hash", "blocked_attempts", "closed_at",
			}),
		}).Create(&m).Error
	})
}

func (r *Repository) GetByID(ctx context.Context, ws contracts.WorkspaceID, id string) (domain.ConsoleSession, error) {
	var m ConsoleSessionModel
	err := withWorkspaceTx(ctx, r.db, ws, func(tx *gorm.DB) error {
		return tx.Where("id = ?", id).First(&m).Error
	})
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return domain.ConsoleSession{}, domain.ErrSessionNotFound
	}
	if err != nil {
		return domain.ConsoleSession{}, err
	}
	return m.ToDomain()
}

func (r *Repository) ListByWorkspace(ctx context.Context, ws contracts.WorkspaceID) ([]domain.ConsoleSession, error) {
	var models []ConsoleSessionModel
	err := withWorkspaceTx(ctx, r.db, ws, func(tx *gorm.DB) error {
		return tx.Order("created_at DESC").Find(&models).Error
	})
	if err != nil {
		return nil, err
	}
	out := make([]domain.ConsoleSession, 0, len(models))
	for _, m := range models {
		s, err := m.ToDomain()
		if err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, nil
}
