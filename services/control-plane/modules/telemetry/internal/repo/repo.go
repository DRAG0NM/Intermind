package repo

import (
	"context"
	"fmt"

	"github.com/DRAG0NM/Intermind/services/control-plane/kernel"
	"github.com/DRAG0NM/Intermind/services/control-plane/modules/telemetry/internal/domain"
	"github.com/DRAG0NM/Intermind/services/control-plane/pkg/contracts"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

type Repository struct {
	db *gorm.DB
}

func NewRepository(db *gorm.DB) *Repository { return &Repository{db: db} }

// PersistsOutboxAtomically reports that SaveWithOutbox persists alert, outbox event,
// and pending-workspace pointer in one DB transaction.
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

func (r *Repository) SaveWithOutbox(ctx context.Context, alert domain.AlertObservation, rec kernel.OutboxRecord) error {
	m, err := FromDomain(alert)
	if err != nil {
		return err
	}
	ob := OutboxFromRecord(rec)
	return withWorkspaceTx(ctx, r.db, alert.WorkspaceID, func(tx *gorm.DB) error {
		if err := tx.Clauses(clause.OnConflict{
			Columns:   []clause.Column{{Name: "workspace_id"}, {Name: "alert_id"}},
			DoUpdates: clause.AssignmentColumns([]string{"severity", "title", "summary", "ends_at", "labels", "annotations"}),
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

func (r *Repository) Query(ctx context.Context, q domain.AlertQuery) ([]domain.AlertObservation, error) {
	var models []AlertObservationModel
	err := withWorkspaceTx(ctx, r.db, q.WorkspaceID, func(tx *gorm.DB) error {
		stmt := tx.Order("starts_at DESC").Limit(q.Limit)
		if q.TargetURN != "" {
			stmt = stmt.Where("target_urn = ?", q.TargetURN)
		}
		if q.Severity != "" {
			stmt = stmt.Where("severity = ?", string(q.Severity))
		}
		return stmt.Find(&models).Error
	})
	if err != nil {
		return nil, err
	}
	out := make([]domain.AlertObservation, 0, len(models))
	for _, m := range models {
		a, err := m.ToDomain()
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, nil
}
