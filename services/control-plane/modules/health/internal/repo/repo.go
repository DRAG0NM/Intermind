package repo

import (
	"context"
	"fmt"
	"time"

	"github.com/intermind-ai/intermind/v2/services/control-plane/modules/health/internal/domain"
	"github.com/intermind-ai/intermind/v2/services/control-plane/pkg/contracts"
	"github.com/jackc/pgx/v5"
	"gorm.io/gorm"
)

// PgxBeginner is satisfied by *pgx.Conn and *pgxpool.Pool.
type PgxBeginner interface {
	Begin(ctx context.Context) (pgx.Tx, error)
}

// WithWorkspaceTx opens an explicit GORM transaction and applies transaction-local
// tenant isolation via set_config('app.current_workspace_id', ..., true), which is
// identical to SET LOCAL app.current_workspace_id and safe under PgBouncer pooling.
func WithWorkspaceTx(ctx context.Context, db *gorm.DB, ws contracts.WorkspaceID, fn func(tx *gorm.DB) error) error {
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

// WithWorkspacePgxTx opens an explicit pgx transaction and applies transaction-local
// tenant isolation equivalent to SET LOCAL app.current_workspace_id.
func WithWorkspacePgxTx(ctx context.Context, beginner PgxBeginner, ws contracts.WorkspaceID, fn func(tx pgx.Tx) error) error {
	if err := ws.ValidateUUID(); err != nil {
		return err
	}
	tx, err := beginner.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	if _, err := tx.Exec(ctx, "SELECT set_config('app.current_workspace_id', $1, true)", ws.String()); err != nil {
		return fmt.Errorf("set local workspace_id: %w", err)
	}
	if err := fn(tx); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// Repository persists and queries health probes in PostgreSQL under tenant RLS.
type Repository struct {
	db *gorm.DB
}

// NewRepository constructs a PostgreSQL-backed health repository.
func NewRepository(db *gorm.DB) *Repository {
	return &Repository{db: db}
}

// Ping runs a lightweight SELECT 1 inside a workspace-scoped transaction.
func (r *Repository) Ping(ctx context.Context, ws contracts.WorkspaceID) (domain.Probe, error) {
	start := time.Now()
	err := WithWorkspaceTx(ctx, r.db, ws, func(tx *gorm.DB) error {
		var one int
		return tx.Raw("SELECT 1").Scan(&one).Error
	})
	latency := time.Since(start).Milliseconds()
	if err != nil {
		return domain.Probe{}, err
	}
	return domain.NewProbe("pg-ping", ws, "postgres", domain.ProbeHealthy, latency, time.Now().UTC())
}

// BatchGet loads multiple probes by ID in a single SQL query under tenant RLS.
func (r *Repository) BatchGet(ctx context.Context, ws contracts.WorkspaceID, ids []string) ([]domain.Probe, error) {
	if len(ids) == 0 {
		return []domain.Probe{}, nil
	}
	var models []ProbeModel
	err := WithWorkspaceTx(ctx, r.db, ws, func(tx *gorm.DB) error {
		return tx.Where("id IN ?", ids).Find(&models).Error
	})
	if err != nil {
		return nil, err
	}
	probes := make([]domain.Probe, 0, len(models))
	for _, m := range models {
		p, err := m.ToDomain()
		if err != nil {
			return nil, err
		}
		probes = append(probes, p)
	}
	return probes, nil
}
