// Package app implements IAM use cases and persistence ports.
package app

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/DRAG0NM/Intermind/services/control-plane/modules/iam/internal/domain"
	"github.com/DRAG0NM/Intermind/services/control-plane/pkg/contracts"
)

// WorkspaceRepository defines persistence ports for workspaces and RBAC bindings.
type WorkspaceRepository interface {
	ListWorkspaces(ctx context.Context, ws contracts.WorkspaceID) ([]domain.Workspace, error)
	GetWorkspace(ctx context.Context, ws contracts.WorkspaceID) (domain.Workspace, error)
	CreateWorkspace(ctx context.Context, w domain.Workspace) error
	ListRoleBindings(ctx context.Context, ws contracts.WorkspaceID) ([]domain.RoleBinding, error)
	SaveRoleBinding(ctx context.Context, b domain.RoleBinding) error
}

// Service coordinates IAM workspace and policy use cases.
type Service struct {
	repo WorkspaceRepository
}

// NewService constructs an IAM Service. If repo is nil, an in-memory store is used.
func NewService(repo WorkspaceRepository) *Service {
	if repo == nil {
		repo = newMemoryRepo()
	}
	return &Service{repo: repo}
}

// ListWorkspaces returns workspaces visible to the caller's workspace scope.
func (s *Service) ListWorkspaces(ctx context.Context, ws contracts.WorkspaceID) ([]domain.Workspace, error) {
	return s.repo.ListWorkspaces(ctx, ws)
}

// CreateWorkspace validates and persists a new workspace.
func (s *Service) CreateWorkspace(ctx context.Context, slug, name string) (domain.Workspace, error) {
	id, err := newUUID()
	if err != nil {
		return domain.Workspace{}, err
	}
	w, err := domain.NewWorkspace(contracts.WorkspaceID(id), slug, name, time.Now().UTC())
	if err != nil {
		return domain.Workspace{}, err
	}
	if err := s.repo.CreateWorkspace(ctx, w); err != nil {
		return domain.Workspace{}, err
	}
	return w, nil
}

// AssignRole validates and persists an actor role binding inside a workspace.
func (s *Service) AssignRole(ctx context.Context, ws contracts.WorkspaceID, actorID string, role domain.Role) (domain.RoleBinding, error) {
	id, err := newUUID()
	if err != nil {
		return domain.RoleBinding{}, err
	}
	binding, err := domain.NewRoleBinding(id, ws, actorID, role, time.Now().UTC())
	if err != nil {
		return domain.RoleBinding{}, err
	}
	if err := s.repo.SaveRoleBinding(ctx, binding); err != nil {
		return domain.RoleBinding{}, err
	}
	return binding, nil
}

// ListRoleBindings returns workspace-scoped role bindings.
func (s *Service) ListRoleBindings(ctx context.Context, ws contracts.WorkspaceID) ([]domain.RoleBinding, error) {
	if err := ws.ValidateUUID(); err != nil {
		return nil, err
	}
	return s.repo.ListRoleBindings(ctx, ws)
}

// EvaluateAccess checks whether actor can perform perm inside targetWS.
func (s *Service) EvaluateAccess(actor contracts.ActorContext, targetWS contracts.WorkspaceID, perm domain.Permission) error {
	return domain.EvaluateActorPolicy(actor, targetWS, perm)
}

// BuiltInRoles returns all built-in RBAC roles.
func (s *Service) BuiltInRoles() []domain.Role {
	return domain.ListBuiltInRoles()
}

type memoryRepo struct {
	mu         sync.RWMutex
	workspaces map[contracts.WorkspaceID]domain.Workspace
	bindings   map[contracts.WorkspaceID][]domain.RoleBinding
}

func newMemoryRepo() *memoryRepo {
	return &memoryRepo{
		workspaces: make(map[contracts.WorkspaceID]domain.Workspace),
		bindings:   make(map[contracts.WorkspaceID][]domain.RoleBinding),
	}
}

func (m *memoryRepo) ListWorkspaces(_ context.Context, ws contracts.WorkspaceID) ([]domain.Workspace, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if ws != "" {
		if w, ok := m.workspaces[ws]; ok {
			return []domain.Workspace{w}, nil
		}
		return []domain.Workspace{}, nil
	}
	out := make([]domain.Workspace, 0, len(m.workspaces))
	for _, w := range m.workspaces {
		out = append(out, w)
	}
	return out, nil
}

func (m *memoryRepo) GetWorkspace(_ context.Context, ws contracts.WorkspaceID) (domain.Workspace, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	w, ok := m.workspaces[ws]
	if !ok {
		return domain.Workspace{}, errors.New("workspace not found")
	}
	return w, nil
}

func (m *memoryRepo) CreateWorkspace(_ context.Context, w domain.Workspace) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, existing := range m.workspaces {
		if existing.Slug == w.Slug {
			return fmt.Errorf("workspace slug %q already exists", w.Slug)
		}
	}
	m.workspaces[w.ID] = w
	return nil
}

func (m *memoryRepo) ListRoleBindings(_ context.Context, ws contracts.WorkspaceID) ([]domain.RoleBinding, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	src := m.bindings[ws]
	out := make([]domain.RoleBinding, len(src))
	copy(out, src)
	return out, nil
}

func (m *memoryRepo) SaveRoleBinding(_ context.Context, b domain.RoleBinding) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	existing := m.bindings[b.WorkspaceID]
	actorCount := 0
	for _, cur := range existing {
		if cur.ActorID == b.ActorID {
			if cur.Role == b.Role {
				return nil // idempotent binding for (workspace, actor, role)
			}
			actorCount++
		}
	}
	if actorCount >= domain.MaxRolesPerBinding {
		return fmt.Errorf("actor %q exceeds maximum %d roles in workspace", b.ActorID, domain.MaxRolesPerBinding)
	}
	m.bindings[b.WorkspaceID] = append(existing, b)
	return nil
}

func newUUID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("generate uuid: %w", err)
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	h := hex.EncodeToString(b[:])
	return fmt.Sprintf("%s-%s-%s-%s-%s", h[0:8], h[8:12], h[12:16], h[16:20], h[20:32]), nil
}
