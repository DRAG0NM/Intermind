package app_test

import (
	"context"
	"testing"

	"github.com/DRAG0NM/Intermind/services/control-plane/modules/iam/internal/app"
	"github.com/DRAG0NM/Intermind/services/control-plane/modules/iam/internal/domain"
	"github.com/DRAG0NM/Intermind/services/control-plane/pkg/contracts"
)

func TestAssignRoleDeduplicatesAndValidates(t *testing.T) {
	ctx := context.Background()
	svc := app.NewService(nil)
	ws := contracts.WorkspaceID("11111111-1111-1111-1111-111111111111")

	if _, err := svc.AssignRole(ctx, ws, "alice", domain.RoleOperator); err != nil {
		t.Fatalf("first AssignRole failed: %v", err)
	}
	if _, err := svc.AssignRole(ctx, ws, "alice", domain.RoleOperator); err != nil {
		t.Fatalf("duplicate AssignRole failed: %v", err)
	}
	bindings, err := svc.ListRoleBindings(ctx, ws)
	if err != nil {
		t.Fatalf("ListRoleBindings failed: %v", err)
	}
	if len(bindings) != 1 {
		t.Fatalf("expected 1 deduplicated role binding, got %d", len(bindings))
	}

	if _, err := svc.AssignRole(ctx, ws, "alice\n", domain.RoleViewer); err == nil {
		t.Fatal("expected control-char actor_id to fail")
	}
	if _, err := svc.AssignRole(ctx, ws, "bob", domain.Role("ADMIN")); err == nil {
		t.Fatal("expected non-canonical role to fail")
	}
}
