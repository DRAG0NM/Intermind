package repo

import (
	"context"
	"fmt"

	"github.com/intermind-ai/intermind/v2/services/control-plane/modules/iam/internal/domain"
	"github.com/intermind-ai/intermind/v2/services/control-plane/pkg/contracts"
	"gorm.io/gorm"
)

// Repository persists IAM entities under forced PostgreSQL RLS.
type Repository struct {
	db *gorm.DB
}

func NewRepository(db *gorm.DB) *Repository {
	return &Repository{db: db}
}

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

func (r *Repository) ListWorkspaces(ctx context.Context, ws contracts.WorkspaceID) ([]domain.Workspace, error) {
	var models []WorkspaceModel
	err := withWorkspaceTx(ctx, r.db, ws, func(tx *gorm.DB) error {
		return tx.Find(&models).Error
	})
	if err != nil {
		return nil, err
	}
	out := make([]domain.Workspace, 0, len(models))
	for _, m := range models {
		w, err := m.ToDomain()
		if err != nil {
			return nil, err
		}
		out = append(out, w)
	}
	return out, nil
}

func (r *Repository) GetWorkspace(ctx context.Context, ws contracts.WorkspaceID) (domain.Workspace, error) {
	var m WorkspaceModel
	err := withWorkspaceTx(ctx, r.db, ws, func(tx *gorm.DB) error {
		return tx.Where("id = ?", ws.String()).First(&m).Error
	})
	if err != nil {
		return domain.Workspace{}, err
	}
	return m.ToDomain()
}

func (r *Repository) CreateWorkspace(ctx context.Context, w domain.Workspace) error {
	m := WorkspaceFromDomain(w)
	return withWorkspaceTx(ctx, r.db, w.ID, func(tx *gorm.DB) error {
		return tx.Create(&m).Error
	})
}

func (r *Repository) ListRoleBindings(ctx context.Context, ws contracts.WorkspaceID) ([]domain.RoleBinding, error) {
	var models []RoleBindingModel
	err := withWorkspaceTx(ctx, r.db, ws, func(tx *gorm.DB) error {
		return tx.Find(&models).Error
	})
	if err != nil {
		return nil, err
	}
	out := make([]domain.RoleBinding, 0, len(models))
	for _, m := range models {
		b, err := m.ToDomain()
		if err != nil {
			return nil, err
		}
		out = append(out, b)
	}
	return out, nil
}

func (r *Repository) SaveRoleBinding(ctx context.Context, b domain.RoleBinding) error {
	m := RoleBindingFromDomain(b)
	return withWorkspaceTx(ctx, r.db, b.WorkspaceID, func(tx *gorm.DB) error {
		return tx.Create(&m).Error
	})
}
