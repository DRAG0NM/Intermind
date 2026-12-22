// Package domain holds pure IAM entities, RBAC role definitions, and policy evaluation.
package domain

import (
	"errors"
	"fmt"
	"regexp"
	"time"

	"github.com/intermind-ai/intermind/v2/services/control-plane/pkg/contracts"
)

var slugPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{1,62}$`)

// Role identifies a workspace-scoped RBAC role.
type Role string

const (
	RoleViewer   Role = "viewer"
	RoleOperator Role = "operator"
	RoleAdmin    Role = "admin"
	RoleAuditor  Role = "auditor"
)

// Permission identifies a control-plane authorization capability.
type Permission string

const (
	PermWorkspaceRead  Permission = "workspace:read"
	PermWorkspaceWrite Permission = "workspace:write"
	PermAssetRead      Permission = "asset:read"
	PermAssetWrite     Permission = "asset:write"
	PermGatewayRead    Permission = "gateway:read"
	PermGatewayWrite   Permission = "gateway:write"
	PermTopologyRead   Permission = "topology:read"
	PermTopologyWrite  Permission = "topology:write"
	PermTelemetryRead  Permission = "telemetry:read"
	PermTelemetryWrite Permission = "telemetry:write"
	PermComplianceRead Permission = "compliance:read"
	PermComplianceHold Permission = "compliance:hold"
	PermPKIIssue       Permission = "pki:issue"
)

var rolePermissions = map[Role]map[Permission]struct{}{
	RoleViewer: {
		PermWorkspaceRead: {},
		PermAssetRead:     {},
		PermGatewayRead:   {},
		PermTopologyRead:  {},
		PermTelemetryRead: {},
	},
	RoleAuditor: {
		PermWorkspaceRead:  {},
		PermAssetRead:      {},
		PermGatewayRead:    {},
		PermTopologyRead:   {},
		PermTelemetryRead:  {},
		PermComplianceRead: {},
	},
	RoleOperator: {
		PermWorkspaceRead:  {},
		PermAssetRead:      {},
		PermAssetWrite:     {},
		PermGatewayRead:    {},
		PermGatewayWrite:   {},
		PermTopologyRead:   {},
		PermTopologyWrite:  {},
		PermTelemetryRead:  {},
		PermTelemetryWrite: {},
		PermComplianceRead: {},
		PermPKIIssue:       {},
	},
	RoleAdmin: {
		PermWorkspaceRead:  {},
		PermWorkspaceWrite: {},
		PermAssetRead:      {},
		PermAssetWrite:     {},
		PermGatewayRead:    {},
		PermGatewayWrite:   {},
		PermTopologyRead:   {},
		PermTopologyWrite:  {},
		PermTelemetryRead:  {},
		PermTelemetryWrite: {},
		PermComplianceRead: {},
		PermComplianceHold: {},
		PermPKIIssue:       {},
	},
}

// ErrAccessDenied is returned when an actor lacks the required RBAC permission.
var ErrAccessDenied = errors.New("access denied")

// Valid reports whether r is a supported RBAC role.
func (r Role) Valid() bool {
	_, ok := rolePermissions[r]
	return ok
}

// Allows reports whether r grants perm.
func (r Role) Allows(perm Permission) bool {
	perms, ok := rolePermissions[r]
	if !ok {
		return false
	}
	_, allowed := perms[perm]
	return allowed
}

// Workspace is the top-level multi-tenant boundary aggregate.
type Workspace struct {
	ID        contracts.WorkspaceID
	Slug      string
	Name      string
	CreatedAt time.Time
}

// NewWorkspace constructs a validated Workspace entity.
func NewWorkspace(id contracts.WorkspaceID, slug, name string, createdAt time.Time) (Workspace, error) {
	if err := id.ValidateUUID(); err != nil {
		return Workspace{}, fmt.Errorf("invalid workspace id: %w", err)
	}
	if !slugPattern.MatchString(slug) {
		return Workspace{}, fmt.Errorf("workspace slug %q must match ^[a-z0-9][a-z0-9_-]{1,62}$", slug)
	}
	if name == "" {
		return Workspace{}, errors.New("workspace name is required")
	}
	if createdAt.IsZero() {
		createdAt = time.Now().UTC()
	}
	return Workspace{
		ID:        id,
		Slug:      slug,
		Name:      name,
		CreatedAt: createdAt.UTC(),
	}, nil
}

// RoleBinding associates an actor with a role inside a single workspace.
type RoleBinding struct {
	ID          string
	WorkspaceID contracts.WorkspaceID
	ActorID     string
	Role        Role
	CreatedAt   time.Time
}

// NewRoleBinding constructs a validated workspace-scoped RoleBinding.
func NewRoleBinding(id string, ws contracts.WorkspaceID, actorID string, role Role, createdAt time.Time) (RoleBinding, error) {
	if id == "" {
		return RoleBinding{}, errors.New("role binding id is required")
	}
	if err := ws.ValidateUUID(); err != nil {
		return RoleBinding{}, fmt.Errorf("invalid role binding workspace_id: %w", err)
	}
	if actorID == "" {
		return RoleBinding{}, errors.New("actor_id is required")
	}
	if !role.Valid() {
		return RoleBinding{}, fmt.Errorf("unknown role %q", role)
	}
	if createdAt.IsZero() {
		createdAt = time.Now().UTC()
	}
	return RoleBinding{
		ID:          id,
		WorkspaceID: ws,
		ActorID:     actorID,
		Role:        role,
		CreatedAt:   createdAt.UTC(),
	}, nil
}

// EvaluateActorPolicy enforces workspace isolation and RBAC permissions.
func EvaluateActorPolicy(actor contracts.ActorContext, targetWS contracts.WorkspaceID, required Permission) error {
	if actor.ActorID == "" {
		return fmt.Errorf("%w: missing actor_id", ErrAccessDenied)
	}
	if targetWS != "" && actor.WorkspaceID != targetWS {
		return fmt.Errorf("%w: cross-workspace access from %q to %q forbidden", ErrAccessDenied, actor.WorkspaceID, targetWS)
	}
	for _, rawRole := range actor.Roles {
		if Role(rawRole).Allows(required) {
			return nil
		}
	}
	return fmt.Errorf("%w: actor %q lacks permission %q", ErrAccessDenied, actor.ActorID, required)
}

// ListBuiltInRoles returns all supported RBAC role names.
func ListBuiltInRoles() []Role {
	return []Role{RoleViewer, RoleAuditor, RoleOperator, RoleAdmin}
}
