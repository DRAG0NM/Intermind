package repo_test

import (
	"context"
	"testing"
	"time"

	"github.com/DRAG0NM/Intermind/services/control-plane/modules/iam/internal/domain"
	"github.com/DRAG0NM/Intermind/services/control-plane/modules/iam/internal/repo"
	"github.com/DRAG0NM/Intermind/services/control-plane/pkg/contracts"
)

func TestWorkspaceModelDomainRoundTrip(t *testing.T) {
	loc := time.FixedZone("UTC+8", 8*3600)
	now := time.Date(2026, 12, 25, 18, 0, 0, 0, loc)
	wsID := contracts.WorkspaceID("01944b5e-1111-7000-8000-000000000001")

	orig, err := domain.NewWorkspace(wsID, "prod-core", "Production Core", now)
	if err != nil {
		t.Fatalf("NewWorkspace failed: %v", err)
	}

	po := repo.WorkspaceFromDomain(orig)
	if po.TableName() != "cp.workspaces" {
		t.Fatalf("unexpected table name: %s", po.TableName())
	}
	if po.CreatedAt.Location() != time.UTC {
		t.Fatalf("expected UTC CreatedAt, got %v", po.CreatedAt.Location())
	}

	got, err := po.ToDomain()
	if err != nil {
		t.Fatalf("ToDomain failed: %v", err)
	}
	if got != orig {
		t.Fatalf("round-trip mismatch: got=%+v orig=%+v", got, orig)
	}

	// Corrupt fields fail domain validation.
	badID := po
	badID.ID = "not-a-uuid"
	if _, err := badID.ToDomain(); err == nil {
		t.Fatal("expected ToDomain to reject non-UUID workspace ID")
	}
	badSlug := po
	badSlug.Slug = "INVALID SLUG!"
	if _, err := badSlug.ToDomain(); err == nil {
		t.Fatal("expected ToDomain to reject invalid slug")
	}
}

func TestRoleBindingModelDomainRoundTrip(t *testing.T) {
	now := time.Date(2026, 12, 25, 10, 0, 0, 0, time.UTC)
	wsID := contracts.WorkspaceID("01944b5e-1111-7000-8000-000000000002")

	orig, err := domain.NewRoleBinding("01944b5e-2222-7000-8000-000000000001", wsID, "alice@intermind.local", domain.RoleOperator, now)
	if err != nil {
		t.Fatalf("NewRoleBinding failed: %v", err)
	}

	po := repo.RoleBindingFromDomain(orig)
	if po.TableName() != "cp.iam_roles" {
		t.Fatalf("unexpected table name: %s", po.TableName())
	}
	got, err := po.ToDomain()
	if err != nil {
		t.Fatalf("ToDomain failed: %v", err)
	}
	if got != orig {
		t.Fatalf("round-trip mismatch: got=%+v orig=%+v", got, orig)
	}

	// Corrupt role fails domain validation.
	badRole := po
	badRole.RoleName = "super-root"
	if _, err := badRole.ToDomain(); err == nil {
		t.Fatal("expected ToDomain to reject unknown role")
	}
}

func TestIAMRepositoryRejectsNonUUIDWorkspaceBeforeDB(t *testing.T) {
	r := repo.NewRepository(nil)
	if r == nil {
		t.Fatal("expected non-nil repository")
	}
	ctx := context.Background()
	badWS := contracts.WorkspaceID("ws_not_a_uuid")

	if _, err := r.ListWorkspaces(ctx, badWS); err == nil {
		t.Fatal("expected ListWorkspaces to reject non-UUID workspace")
	}
	if _, err := r.GetWorkspace(ctx, badWS); err == nil {
		t.Fatal("expected GetWorkspace to reject non-UUID workspace")
	}
	if err := r.CreateWorkspace(ctx, domain.Workspace{ID: badWS, Slug: "s1", Name: "n1"}); err == nil {
		t.Fatal("expected CreateWorkspace to reject non-UUID workspace")
	}
	if _, err := r.ListRoleBindings(ctx, badWS); err == nil {
		t.Fatal("expected ListRoleBindings to reject non-UUID workspace")
	}
	if err := r.SaveRoleBinding(ctx, domain.RoleBinding{ID: "id1", WorkspaceID: badWS, ActorID: "alice", Role: domain.RoleViewer}); err == nil {
		t.Fatal("expected SaveRoleBinding to reject non-UUID workspace")
	}
}
