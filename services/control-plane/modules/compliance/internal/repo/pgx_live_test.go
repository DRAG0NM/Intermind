package repo

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/DRAG0NM/Intermind/services/control-plane/kernel"
	"github.com/DRAG0NM/Intermind/services/control-plane/modules/compliance/internal/domain"
	"github.com/DRAG0NM/Intermind/services/control-plane/pkg/contracts"
	"github.com/jackc/pgx/v5/pgxpool"
)

const envTestCPPGURL = "INTERMIND_TEST_CP_PG_URL"

func liveTestUUID(t *testing.T) string {
	t.Helper()
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		t.Fatalf("rand.Read: %v", err)
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	h := hex.EncodeToString(b[:])
	return fmt.Sprintf("%s-%s-%s-%s-%s", h[0:8], h[8:12], h[12:16], h[16:20], h[20:32])
}

func openLiveCPPool(t *testing.T) *pgxpool.Pool {
	t.Helper()
	dsn := strings.TrimSpace(os.Getenv(envTestCPPGURL))
	if dsn == "" {
		t.Skipf("skipping live PostgreSQL 17 integration test (%s is unset)", envTestCPPGURL)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	pool, err := kernel.OpenPGPool(ctx, dsn)
	if err != nil {
		t.Fatalf("connect live control-plane PG17 (%s): %v", envTestCPPGURL, err)
	}
	t.Cleanup(pool.Close)
	return pool
}

func cleanupComplianceWorkspaceRows(t *testing.T, pool *pgxpool.Pool, ws contracts.WorkspaceID) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	tx, err := pool.Begin(ctx)
	if err != nil {
		return
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, sqlSetLocalWorkspace, ws.String()); err != nil {
		return
	}
	_, _ = tx.Exec(ctx, `DELETE FROM cp.compliance_audits WHERE workspace_id = $1::uuid`, ws.String())
	_, _ = tx.Exec(ctx, `DELETE FROM cp.legal_holds WHERE workspace_id = $1::uuid`, ws.String())
	_ = tx.Commit(ctx)
}

func TestPgxAuditRepoLivePersistenceAndRLSIsolation(t *testing.T) {
	pool := openLiveCPPool(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	wsA := contracts.WorkspaceID(liveTestUUID(t))
	wsB := contracts.WorkspaceID(liveTestUUID(t))
	t.Cleanup(func() {
		cleanupComplianceWorkspaceRows(t, pool, wsA)
		cleanupComplianceWorkspaceRows(t, pool, wsB)
	})

	repo1 := NewPgxAuditRepo(pool)
	now := time.Now().UTC()

	entryA, err := domain.NewAuditEntry(
		"audit-"+liveTestUUID(t),
		wsA,
		"auditor-a",
		"compliance.export_evidence_bundle",
		"urn:evidence:ws-a-1",
		"allow",
		map[string]any{"manifest_hash": "abc123", "file_count": 3},
		now,
	)
	if err != nil {
		t.Fatal(err)
	}
	if err := repo1.AppendAudit(ctx, entryA); err != nil {
		t.Fatalf("AppendAudit(wsA) failed: %v", err)
	}

	entryB, err := domain.NewAuditEntry(
		"audit-"+liveTestUUID(t),
		wsB,
		"auditor-b",
		"k8s.scale_deployment",
		"urn:k8s:ws-b/prod/api",
		"deny",
		map[string]any{"reason": "policy"},
		now.Add(time.Second),
	)
	if err != nil {
		t.Fatal(err)
	}
	if err := repo1.AppendAudit(ctx, entryB); err != nil {
		t.Fatalf("AppendAudit(wsB) failed: %v", err)
	}

	// Re-instantiate repository to prove durability across restarts.
	repo2 := NewPgxAuditRepo(pool)

	listA, err := repo2.ListAudit(ctx, wsA, 50)
	if err != nil {
		t.Fatalf("ListAudit(wsA) failed: %v", err)
	}
	if len(listA) != 1 || listA[0].ID != entryA.ID || listA[0].ActorID != "auditor-a" {
		t.Fatalf("expected 1 persisted audit for wsA, got %+v", listA)
	}

	// Verify FORCE RLS cross-workspace isolation: wsB must NOT see wsA's audit record.
	listB, err := repo2.ListAudit(ctx, wsB, 50)
	if err != nil {
		t.Fatalf("ListAudit(wsB) failed: %v", err)
	}
	if len(listB) != 1 || listB[0].ID != entryB.ID || listB[0].WorkspaceID != wsB {
		t.Fatalf("RLS leak or persistence mismatch in wsB: %+v", listB)
	}
}

func TestPgxAuditRepoLiveAuditChainVerification(t *testing.T) {
	pool := openLiveCPPool(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	ws := contracts.WorkspaceID(liveTestUUID(t))
	t.Cleanup(func() {
		cleanupComplianceWorkspaceRows(t, pool, ws)
	})

	repo := NewPgxAuditRepo(pool)
	now := time.Now().UTC()
	for i := 0; i < 4; i++ {
		entry, err := domain.NewAuditEntry(
			fmt.Sprintf("chain-%d-%s", i, liveTestUUID(t)),
			ws,
			"auditor-chain",
			"compliance.chain_check",
			fmt.Sprintf("urn:evidence:chain-%d", i),
			"allow",
			map[string]any{"seq": i, "ok": true},
			now.Add(time.Duration(i)*time.Millisecond),
		)
		if err != nil {
			t.Fatal(err)
		}
		chained, err := repo.AppendAuditChained(ctx, entry)
		if err != nil {
			t.Fatalf("AppendAuditChained(%d) failed: %v", i, err)
		}
		if i == 0 && chained.PrevHash != domain.AuditGenesisPrevHash {
			t.Fatalf("expected GENESIS prev_hash on first entry, got %q", chained.PrevHash)
		}
	}

	chrono, err := repo.ListAuditChronological(ctx, ws)
	if err != nil {
		t.Fatalf("ListAuditChronological failed: %v", err)
	}
	if len(chrono) != 4 {
		t.Fatalf("expected 4 chronological entries, got %d", len(chrono))
	}
	if n, err := domain.VerifyAuditChain(ws, chrono); err != nil || n != 4 {
		t.Fatalf("VerifyAuditChain failed on live PG17: n=%d err=%v", n, err)
	}

	// Tamper one row directly in Postgres and confirm VerifyAuditChain detects it.
	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, sqlSetLocalWorkspace, ws.String()); err != nil {
		_ = tx.Rollback(ctx)
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, `UPDATE cp.compliance_audits SET action = 'tampered.action' WHERE workspace_id = $1::uuid AND audit_id = $2`, ws.String(), chrono[1].ID); err != nil {
		_ = tx.Rollback(ctx)
		t.Fatal(err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}

	tampered, err := repo.ListAuditChronological(ctx, ws)
	if err != nil {
		t.Fatalf("ListAuditChronological after tamper failed: %v", err)
	}
	if _, err := domain.VerifyAuditChain(ws, tampered); err == nil {
		t.Fatal("expected VerifyAuditChain to reject tampered PostgreSQL row")
	}
}
