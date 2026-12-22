package repo

import (
	"context"
	"fmt"

	"github.com/intermind-ai/intermind/v2/services/control-plane/modules/compliance/internal/domain"
	"github.com/intermind-ai/intermind/v2/services/control-plane/pkg/contracts"
	"gorm.io/gorm"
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

func (r *Repository) AppendAudit(ctx context.Context, entry domain.AuditEntry) error {
	m, err := AuditFromDomain(entry)
	if err != nil {
		return err
	}
	return withWorkspaceTx(ctx, r.db, entry.WorkspaceID, func(tx *gorm.DB) error {
		return tx.Create(&m).Error
	})
}

func (r *Repository) ListAudit(ctx context.Context, ws contracts.WorkspaceID, limit int) ([]domain.AuditEntry, error) {
	var models []AuditLogModel
	err := withWorkspaceTx(ctx, r.db, ws, func(tx *gorm.DB) error {
		return tx.Order("recorded_at DESC").Limit(limit).Find(&models).Error
	})
	if err != nil {
		return nil, err
	}
	out := make([]domain.AuditEntry, 0, len(models))
	for _, m := range models {
		e, err := m.ToDomain()
		if err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, nil
}

func (r *Repository) SaveLegalHold(ctx context.Context, hold domain.LegalHold) error {
	m := LegalHoldFromDomain(hold)
	return withWorkspaceTx(ctx, r.db, hold.WorkspaceID, func(tx *gorm.DB) error {
		return tx.Save(&m).Error
	})
}

func (r *Repository) ListLegalHolds(ctx context.Context, ws contracts.WorkspaceID) ([]domain.LegalHold, error) {
	var models []LegalHoldModel
	err := withWorkspaceTx(ctx, r.db, ws, func(tx *gorm.DB) error {
		return tx.Order("created_at DESC").Find(&models).Error
	})
	if err != nil {
		return nil, err
	}
	out := make([]domain.LegalHold, 0, len(models))
	for _, m := range models {
		h, err := m.ToDomain()
		if err != nil {
			return nil, err
		}
		out = append(out, h)
	}
	return out, nil
}
