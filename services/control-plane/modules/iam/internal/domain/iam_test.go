package domain_test

import (
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/DRAG0NM/Intermind/services/control-plane/modules/iam/internal/domain"
	"github.com/DRAG0NM/Intermind/services/control-plane/pkg/contracts"
)

func TestEvaluateActorPolicy(t *testing.T) {
	wsA := contracts.WorkspaceID("11111111-1111-1111-1111-111111111111")
	wsB := contracts.WorkspaceID("22222222-2222-2222-2222-222222222222")

	actor := contracts.ActorContext{
		ActorID:     "alice",
		WorkspaceID: wsA,
		Roles:       []string{string(domain.RoleOperator)},
	}
	if err := domain.EvaluateActorPolicy(actor, wsA, domain.PermTopologyWrite); err != nil {
		t.Fatalf("expected operator to have topology:write: %v", err)
	}
	if err := domain.EvaluateActorPolicy(actor, wsA, domain.PermComplianceHold); !errors.Is(err, domain.ErrAccessDenied) {
		t.Fatalf("expected operator to be denied compliance:hold, got %v", err)
	}
	if err := domain.EvaluateActorPolicy(actor, wsB, domain.PermAssetRead); !errors.Is(err, domain.ErrAccessDenied) {
		t.Fatalf("expected cross-workspace access to be denied, got %v", err)
	}
}

func TestValidateActorIDAndRoleBindingHardening(t *testing.T) {
	wsA := contracts.WorkspaceID("11111111-1111-1111-1111-111111111111")
	now := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)

	badActors := []string{
		"",
		"   ",
		"\t\n",
		" alice",
		"alice ",
		"alice\nbob",
		"alice\x00",
		"alice\x7f",
		strings.Repeat("a", domain.MaxActorIDLength+1),
	}
	for _, actorID := range badActors {
		if err := domain.ValidateActorID(actorID); err == nil {
			t.Fatalf("expected ValidateActorID(%q) to fail", actorID)
		}
		if _, err := domain.NewRoleBinding("rb-1", wsA, actorID, domain.RoleViewer, now); err == nil {
			t.Fatalf("expected NewRoleBinding with actorID=%q to fail", actorID)
		}
		actor := contracts.ActorContext{ActorID: actorID, WorkspaceID: wsA, Roles: []string{"admin"}}
		if err := domain.EvaluateActorPolicy(actor, wsA, domain.PermAssetRead); !errors.Is(err, domain.ErrAccessDenied) {
			t.Fatalf("expected EvaluateActorPolicy to deny actorID=%q, got %v", actorID, err)
		}
	}

	badBindingRoles := []domain.Role{
		"",
		"   ",
		"ADMIN",
		" admin",
		"admin\n",
		"viewer\x00",
		"superadmin",
		domain.Role(strings.Repeat("r", domain.MaxRoleNameLength+1)),
	}
	for _, role := range badBindingRoles {
		if _, err := domain.NewRoleBinding("rb-1", wsA, "alice", role, now); err == nil {
			t.Fatalf("expected NewRoleBinding with role=%q to fail", role)
		}
	}
	if _, err := domain.NewRoleBinding("   ", wsA, "alice", domain.RoleViewer, now); err == nil {
		t.Fatal("expected whitespace-only binding id to fail")
	}
	if _, err := domain.NewRoleBinding("rb\n1", wsA, "alice", domain.RoleViewer, now); err == nil {
		t.Fatal("expected control-char binding id to fail")
	}
	if _, err := domain.NewRoleBinding("rb-1", wsA, "alice", domain.RoleOperator, now); err != nil {
		t.Fatalf("expected valid binding to succeed, got %v", err)
	}
}

func TestNormalizeRolesBoundsDeduplicationAndAllowlist(t *testing.T) {
	wsA := contracts.WorkspaceID("11111111-1111-1111-1111-111111111111")

	got, err := domain.NormalizeRoles([]string{"ADMIN", " admin ", "viewer", "VIEWER", "operator"})
	if err != nil {
		t.Fatalf("NormalizeRoles valid input failed: %v", err)
	}
	want := []domain.Role{domain.RoleAdmin, domain.RoleViewer, domain.RoleOperator}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("NormalizeRoles = %v, want %v", got, want)
	}

	// Exceeding MaxRolesPerBinding (even with duplicates) is rejected.
	tooMany := make([]string, domain.MaxRolesPerBinding+1)
	for i := range tooMany {
		tooMany[i] = "viewer"
	}
	if _, err := domain.NormalizeRoles(tooMany); err == nil {
		t.Fatalf("expected NormalizeRoles to reject %d roles (> %d)", len(tooMany), domain.MaxRolesPerBinding)
	}
	actorTooMany := contracts.ActorContext{ActorID: "alice", WorkspaceID: wsA, Roles: tooMany}
	if err := domain.EvaluateActorPolicy(actorTooMany, wsA, domain.PermAssetRead); !errors.Is(err, domain.ErrAccessDenied) {
		t.Fatalf("expected EvaluateActorPolicy to deny > MaxRolesPerBinding, got %v", err)
	}

	badLists := [][]string{
		{""},
		{"   "},
		{"admin", "unknown"},
		{"admin\r\n"},
		{"viewer\x00"},
	}
	for _, list := range badLists {
		if _, err := domain.NormalizeRoles(list); err == nil {
			t.Fatalf("expected NormalizeRoles(%v) to fail", list)
		}
		actor := contracts.ActorContext{ActorID: "alice", WorkspaceID: wsA, Roles: list}
		if err := domain.EvaluateActorPolicy(actor, wsA, domain.PermAssetRead); !errors.Is(err, domain.ErrAccessDenied) {
			t.Fatalf("expected EvaluateActorPolicy to deny roles=%v, got %v", list, err)
		}
	}

	// Canonicalized duplicate valid roles still succeed.
	dupActor := contracts.ActorContext{ActorID: "alice", WorkspaceID: wsA, Roles: []string{"OPERATOR", "operator"}}
	if err := domain.EvaluateActorPolicy(dupActor, wsA, domain.PermTopologyWrite); err != nil {
		t.Fatalf("expected canonicalized duplicate operator role to succeed: %v", err)
	}
}

func TestNewWorkspaceNameValidation(t *testing.T) {
	wsA := contracts.WorkspaceID("11111111-1111-1111-1111-111111111111")
	now := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)

	for _, badName := range []string{
		"",
		"   ",
		"ws\nprod",
		"ws\x7fprod",
		strings.Repeat("n", domain.MaxWorkspaceNameLength+1),
	} {
		if _, err := domain.NewWorkspace(wsA, "prod-ws", badName, now); err == nil {
			t.Fatalf("expected NewWorkspace with name=%q to fail", badName)
		}
	}
	if _, err := domain.NewWorkspace(wsA, "prod-ws", "Production Workspace", now); err != nil {
		t.Fatalf("expected valid workspace to succeed, got %v", err)
	}
}
