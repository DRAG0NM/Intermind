// Package domain holds pure IAM entities, RBAC role definitions, and policy evaluation.
package domain

import (
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/DRAG0NM/Intermind/services/control-plane/pkg/contracts"
)

const (
	// MaxRolesPerBinding caps the number of roles evaluated or bound for an actor.
	MaxRolesPerBinding = 16
	// MaxActorIDLength bounds actor identifiers.
	MaxActorIDLength = 256
	// MaxWorkspaceNameLength bounds workspace display names.
	MaxWorkspaceNameLength = 128
	// MaxRoleNameLength bounds canonical role names.
	MaxRoleNameLength = 32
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

func hasASCIIControl(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] == 0x7f {
			return true
		}
	}
	return false
}

// ValidateActorID rejects empty, whitespace-only, surrounding-whitespace,
// overlong, or ASCII-control-char actor identifiers.
func ValidateActorID(actorID string) error {
	trimmed := strings.TrimSpace(actorID)
	if trimmed == "" {
		return errors.New("actor_id is required")
	}
	if trimmed != actorID {
		return errors.New("actor_id must not have leading or trailing whitespace")
	}
	if len(actorID) > MaxActorIDLength {
		return fmt.Errorf("actor_id exceeds max length %d", MaxActorIDLength)
	}
	if hasASCIIControl(actorID) {
		return errors.New("actor_id must not contain ASCII control characters")
	}
	return nil
}

// ValidateRole rejects empty, whitespace, control-char, non-canonical, or unknown role names.
func ValidateRole(role Role) error {
	raw := string(role)
	if hasASCIIControl(raw) {
		return errors.New("role name must not contain ASCII control characters")
	}
	if strings.TrimSpace(raw) == "" {
		return errors.New("role name must not be empty or whitespace-only")
	}
	if len(raw) > MaxRoleNameLength {
		return fmt.Errorf("role name exceeds max length %d", MaxRoleNameLength)
	}
	if raw != strings.ToLower(strings.TrimSpace(raw)) {
		return fmt.Errorf("role name %q must be canonical lowercase without surrounding whitespace", role)
	}
	if !role.Valid() {
		return fmt.Errorf("unknown role %q", role)
	}
	return nil
}

// NormalizeRoles canonicalizes, validates against the built-in RBAC allowlist,
// deduplicates (preserving order), and enforces MaxRolesPerBinding.
func NormalizeRoles(rawRoles []string) ([]Role, error) {
	if len(rawRoles) > MaxRolesPerBinding {
		return nil, fmt.Errorf("role count %d exceeds maximum %d", len(rawRoles), MaxRolesPerBinding)
	}
	if len(rawRoles) == 0 {
		return nil, nil
	}
	seen := make(map[Role]struct{}, len(rawRoles))
	out := make([]Role, 0, len(rawRoles))
	for _, raw := range rawRoles {
		if hasASCIIControl(raw) {
			return nil, errors.New("role name must not contain ASCII control characters")
		}
		canonical := strings.ToLower(strings.TrimSpace(raw))
		if canonical == "" {
			return nil, errors.New("role name must not be empty or whitespace-only")
		}
		if len(canonical) > MaxRoleNameLength {
			return nil, fmt.Errorf("role name exceeds max length %d", MaxRoleNameLength)
		}
		role := Role(canonical)
		if !role.Valid() {
			return nil, fmt.Errorf("unknown role %q", raw)
		}
		if _, dup := seen[role]; dup {
			continue
		}
		seen[role] = struct{}{}
		out = append(out, role)
	}
	return out, nil
}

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
	if strings.TrimSpace(name) == "" {
		return Workspace{}, errors.New("workspace name is required")
	}
	if len(name) > MaxWorkspaceNameLength {
		return Workspace{}, fmt.Errorf("workspace name exceeds max length %d", MaxWorkspaceNameLength)
	}
	if hasASCIIControl(name) {
		return Workspace{}, errors.New("workspace name must not contain ASCII control characters")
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
	if strings.TrimSpace(id) == "" || hasASCIIControl(id) {
		return RoleBinding{}, errors.New("role binding id is required and must not contain control characters")
	}
	if err := ws.ValidateUUID(); err != nil {
		return RoleBinding{}, fmt.Errorf("invalid role binding workspace_id: %w", err)
	}
	if err := ValidateActorID(actorID); err != nil {
		return RoleBinding{}, err
	}
	if err := ValidateRole(role); err != nil {
		return RoleBinding{}, err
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
	if err := ValidateActorID(actor.ActorID); err != nil {
		return fmt.Errorf("%w: %v", ErrAccessDenied, err)
	}
	if targetWS != "" && actor.WorkspaceID != targetWS {
		return fmt.Errorf("%w: cross-workspace access from %q to %q forbidden", ErrAccessDenied, actor.WorkspaceID, targetWS)
	}
	roles, err := NormalizeRoles(actor.Roles)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrAccessDenied, err)
	}
	for _, role := range roles {
		if role.Allows(required) {
			return nil
		}
	}
	return fmt.Errorf("%w: actor %q lacks permission %q", ErrAccessDenied, actor.ActorID, required)
}

// ListBuiltInRoles returns all supported RBAC role names.
func ListBuiltInRoles() []Role {
	return []Role{RoleViewer, RoleAuditor, RoleOperator, RoleAdmin}
}
