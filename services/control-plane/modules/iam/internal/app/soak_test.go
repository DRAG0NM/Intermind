package app_test

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/DRAG0NM/Intermind/services/control-plane/kernel"
	"github.com/DRAG0NM/Intermind/services/control-plane/modules/iam/internal/app"
	"github.com/DRAG0NM/Intermind/services/control-plane/modules/iam/internal/domain"
	"github.com/DRAG0NM/Intermind/services/control-plane/pkg/contracts"
)

func TestIAMConcurrentSoak(t *testing.T) {
	ctx := context.Background()
	svc := app.NewService(nil)
	secret := []byte("iam-soak-hmac-signing-secret-32b")
	wrongSecret := []byte("iam-soak-wrong-secret-0000000000")

	workspaces := make([]domain.Workspace, 4)
	for i := range workspaces {
		w, err := svc.CreateWorkspace(ctx, fmt.Sprintf("iam-soak-ws-%d", i), fmt.Sprintf("IAM Soak Workspace %d", i))
		if err != nil {
			t.Fatalf("CreateWorkspace %d failed: %v", i, err)
		}
		workspaces[i] = w
	}
	emptyWS, err := svc.CreateWorkspace(ctx, "iam-soak-empty", "IAM Soak Empty Sentinel")
	if err != nil {
		t.Fatalf("CreateWorkspace empty failed: %v", err)
	}

	const totalWorkers = 16
	builtIn := svc.BuiltInRoles()
	if len(builtIn) == 0 {
		t.Fatal("expected non-empty built-in roles")
	}

	var (
		mu              sync.Mutex
		bindingsCreated int
		tokensVerified  int
		capRejected     int
		badRejected     int
		crossWSDenied   int
		wg              sync.WaitGroup
	)
	errCh := make(chan error, totalWorkers)

	for w := 0; w < totalWorkers; w++ {
		wg.Add(1)
		go func(workerID int) {
			defer wg.Done()
			ws := workspaces[workerID%len(workspaces)].ID
			otherWS := workspaces[(workerID+1)%len(workspaces)].ID
			actorID := fmt.Sprintf("actor-soak-%02d", workerID)

			// Reject control-char actor IDs and workspace names.
			for _, badActor := range []string{"", "   ", " actor", "actor\x00evil", "actor\r\n"} {
				if _, err := svc.AssignRole(ctx, ws, badActor, domain.RoleViewer); err == nil {
					errCh <- fmt.Errorf("worker %d expected bad actor rejection for %q", workerID, badActor)
					return
				}
				mu.Lock()
				badRejected++
				mu.Unlock()
			}
			if _, err := svc.CreateWorkspace(ctx, fmt.Sprintf("bad-ctrl-%d", workerID), "bad\x07name"); err == nil {
				errCh <- fmt.Errorf("worker %d expected control-char workspace name rejection", workerID)
				return
			}
			mu.Lock()
			badRejected++
			mu.Unlock()

			// Reject unknown, non-canonical, and control-char roles.
			for _, badRole := range []domain.Role{"", "superadmin", "ADMIN", " viewer ", "admin\n"} {
				if _, err := svc.AssignRole(ctx, ws, actorID, badRole); err == nil {
					errCh <- fmt.Errorf("worker %d expected role allowlist rejection for %q", workerID, badRole)
					return
				}
				mu.Lock()
				badRejected++
				mu.Unlock()
			}

			// Enforce 16-role cap (MaxRolesPerBinding).
			atCap := make([]string, domain.MaxRolesPerBinding)
			for i := range atCap {
				atCap[i] = string(builtIn[i%len(builtIn)])
			}
			if _, err := domain.NormalizeRoles(atCap); err != nil {
				errCh <- fmt.Errorf("worker %d expected exactly %d roles to pass NormalizeRoles: %w", workerID, domain.MaxRolesPerBinding, err)
				return
			}
			overCap := append(append([]string(nil), atCap...), string(domain.RoleAdmin))
			if _, err := domain.NormalizeRoles(overCap); err == nil {
				errCh <- fmt.Errorf("worker %d expected NormalizeRoles to reject %d roles", workerID, len(overCap))
				return
			}
			if err := svc.EvaluateAccess(contracts.ActorContext{
				WorkspaceID: ws,
				ActorID:     actorID,
				Roles:       overCap,
			}, ws, domain.PermAssetRead); !errors.Is(err, domain.ErrAccessDenied) {
				errCh <- fmt.Errorf("worker %d expected ErrAccessDenied for over-cap roles, got %v", workerID, err)
				return
			}
			mu.Lock()
			capRejected++
			mu.Unlock()

			// Assign valid built-in roles (idempotent repeat included).
			for _, role := range builtIn {
				b, err := svc.AssignRole(ctx, ws, actorID, role)
				if err != nil {
					errCh <- fmt.Errorf("worker %d AssignRole(%s) failed: %w", workerID, role, err)
					return
				}
				if b.WorkspaceID != ws || b.ActorID != actorID || b.Role != role {
					errCh <- fmt.Errorf("worker %d unexpected role binding: %+v", workerID, b)
					return
				}
				// Repeat assignment must be idempotent.
				if _, err := svc.AssignRole(ctx, ws, actorID, role); err != nil {
					errCh <- fmt.Errorf("worker %d idempotent AssignRole(%s) failed: %w", workerID, role, err)
					return
				}
				mu.Lock()
				bindingsCreated++
				mu.Unlock()
			}

			// Mint & verify workspace-scoped HMAC token and evaluate access.
			tok, err := kernel.MintSignedToken(secret, kernel.SignedTokenClaims{
				WorkspaceID: ws,
				ActorID:     actorID,
				Roles:       []string{string(domain.RoleViewer)},
				Exp:         time.Now().UTC().Add(5 * time.Minute).Unix(),
			})
			if err != nil {
				errCh <- fmt.Errorf("worker %d MintSignedToken failed: %w", workerID, err)
				return
			}
			claims, err := kernel.VerifySignedToken(secret, tok, time.Now().UTC())
			if err != nil {
				errCh <- fmt.Errorf("worker %d VerifySignedToken failed: %w", workerID, err)
				return
			}
			if _, err := kernel.VerifySignedToken(wrongSecret, tok, time.Now().UTC()); err == nil {
				errCh <- fmt.Errorf("worker %d wrong secret unexpectedly verified token", workerID)
				return
			}
			actor := contracts.ActorContext{
				WorkspaceID: claims.WorkspaceID,
				ActorID:     claims.ActorID,
				Roles:       claims.Roles,
			}
			if err := svc.EvaluateAccess(actor, ws, domain.PermAssetRead); err != nil {
				errCh <- fmt.Errorf("worker %d viewer expected asset:read allowed: %w", workerID, err)
				return
			}
			if err := svc.EvaluateAccess(actor, ws, domain.PermComplianceHold); !errors.Is(err, domain.ErrAccessDenied) {
				errCh <- fmt.Errorf("worker %d viewer expected compliance:hold denied, got %v", workerID, err)
				return
			}
			if err := svc.EvaluateAccess(actor, otherWS, domain.PermAssetRead); !errors.Is(err, domain.ErrAccessDenied) {
				errCh <- fmt.Errorf("worker %d expected cross-workspace EvaluateAccess denied, got %v", workerID, err)
				return
			}

			mu.Lock()
			tokensVerified++
			crossWSDenied++
			mu.Unlock()
		}(w)
	}

	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatal(err)
	}

	if bindingsCreated != totalWorkers*len(builtIn) || tokensVerified != totalWorkers || capRejected != totalWorkers || crossWSDenied != totalWorkers {
		t.Fatalf("unexpected IAM soak metrics: bindings=%d tokens=%d capRejected=%d crossWSDenied=%d",
			bindingsCreated, tokensVerified, capRejected, crossWSDenied)
	}
	if badRejected != totalWorkers*11 {
		t.Fatalf("bad input rejections mismatch: got %d, want %d", badRejected, totalWorkers*11)
	}

	expectedPerWS := (totalWorkers / len(workspaces)) * len(builtIn)
	for _, w := range workspaces {
		wsList, err := svc.ListWorkspaces(ctx, w.ID)
		if err != nil || len(wsList) != 1 || wsList[0].ID != w.ID {
			t.Fatalf("ListWorkspaces %s mismatch: %+v err=%v", w.ID, wsList, err)
		}
		bindings, err := svc.ListRoleBindings(ctx, w.ID)
		if err != nil {
			t.Fatalf("ListRoleBindings %s failed: %v", w.ID, err)
		}
		if len(bindings) != expectedPerWS {
			t.Fatalf("workspace %s binding count mismatch: got %d, want %d", w.ID, len(bindings), expectedPerWS)
		}
		for _, b := range bindings {
			if b.WorkspaceID != w.ID {
				t.Fatalf("ListRoleBindings %s leaked binding from %s", w.ID, b.WorkspaceID)
			}
		}
	}
	emptyBindings, err := svc.ListRoleBindings(ctx, emptyWS.ID)
	if err != nil || len(emptyBindings) != 0 {
		t.Fatalf("empty sentinel workspace leaked %d bindings (err=%v)", len(emptyBindings), err)
	}
}
