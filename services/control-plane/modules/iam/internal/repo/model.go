// Package repo implements PostgreSQL persistence for IAM with explicit PO <-> Domain mapping.
package repo

import (
	"time"

	"github.com/intermind-ai/intermind/v2/services/control-plane/modules/iam/internal/domain"
	"github.com/intermind-ai/intermind/v2/services/control-plane/pkg/contracts"
)

// WorkspaceModel is the GORM PO for cp.workspaces.
type WorkspaceModel struct {
	ID        string    `gorm:"column:id;type:uuid;primaryKey"`
	Slug      string    `gorm:"column:slug;not null;uniqueIndex"`
	Name      string    `gorm:"column:name;not null"`
	CreatedAt time.Time `gorm:"column:created_at;not null"`
}

func (WorkspaceModel) TableName() string { return "cp.workspaces" }

func (m WorkspaceModel) ToDomain() (domain.Workspace, error) {
	return domain.NewWorkspace(contracts.WorkspaceID(m.ID), m.Slug, m.Name, m.CreatedAt)
}

func WorkspaceFromDomain(w domain.Workspace) WorkspaceModel {
	return WorkspaceModel{
		ID:        w.ID.String(),
		Slug:      w.Slug,
		Name:      w.Name,
		CreatedAt: w.CreatedAt.UTC(),
	}
}

// RoleBindingModel is the GORM PO for cp.iam_roles.
type RoleBindingModel struct {
	ID          string    `gorm:"column:id;type:uuid;primaryKey"`
	WorkspaceID string    `gorm:"column:workspace_id;type:uuid;not null;index"`
	ActorID     string    `gorm:"column:actor_id;not null"`
	RoleName    string    `gorm:"column:role_name;not null"`
	CreatedAt   time.Time `gorm:"column:created_at;not null"`
}

func (RoleBindingModel) TableName() string { return "cp.iam_roles" }

func (m RoleBindingModel) ToDomain() (domain.RoleBinding, error) {
	return domain.NewRoleBinding(m.ID, contracts.WorkspaceID(m.WorkspaceID), m.ActorID, domain.Role(m.RoleName), m.CreatedAt)
}

func RoleBindingFromDomain(b domain.RoleBinding) RoleBindingModel {
	return RoleBindingModel{
		ID:          b.ID,
		WorkspaceID: b.WorkspaceID.String(),
		ActorID:     b.ActorID,
		RoleName:    string(b.Role),
		CreatedAt:   b.CreatedAt.UTC(),
	}
}
