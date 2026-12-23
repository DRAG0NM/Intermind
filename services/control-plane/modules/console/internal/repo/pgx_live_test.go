package repo

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/DRAG0NM/Intermind/services/control-plane/kernel"
	"github.com/DRAG0NM/Intermind/services/control-plane/modules/console/internal/domain"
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

func cleanupConsoleWorkspaceRows(t *testing.T, pool *pgxpool.Pool, ws contracts.WorkspaceID) {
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
	_, _ = tx.Exec(ctx, `DELETE FROM cp.console_sessions WHERE workspace_id = $1::uuid`, ws.String())
	_ = tx.Commit(ctx)
}

func TestPgxSessionRepoLiveKeyedChainPersistenceAndRLSIsolation(t *testing.T) {
	pool := openLiveCPPool(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	wsA := contracts.WorkspaceID(liveTestUUID(t))
	wsB := contracts.WorkspaceID(liveTestUUID(t))
	t.Cleanup(func() {
		cleanupConsoleWorkspaceRows(t, pool, wsA)
		cleanupConsoleWorkspaceRows(t, pool, wsB)
	})

	chainKey := []byte("live-console-hmac-chain-secret!!")
	repo1 := NewPgxSessionRepo(pool)
	now := time.Now().UTC()

	sessID := liveTestUUID(t)
	genesis := domain.KeyedGenesisHash(chainKey, sessID, wsA, "urn:host:prod/node/web-01", domain.KindSSHReadOnly)
	sessA, err := domain.NewConsoleSession(
		sessID,
		wsA,
		"urn:host:prod/node/web-01",
		"operator-a",
		domain.KindSSHReadOnly,
		domain.StatusActive,
		true,
		nil,
		genesis,
		0,
		now,
		nil,
	)
	if err != nil {
		t.Fatal(err)
	}
	sessA.AppendKeyedEntry(chainKey, "input", "systemctl status nginx", now.Add(time.Second))
	sessA.AppendKeyedEntry(chainKey, "output", "[simulated:readonly:ssh_readonly] ok", now.Add(2*time.Second))

	if err := repo1.Save(ctx, sessA); err != nil {
		t.Fatalf("Save(wsA) failed: %v", err)
	}

	// Update session (upsert path) with a blocked attempt and close it.
	sessA.BlockedAttempts++
	sessA.AppendKeyedEntry(chainKey, "blocked", "rm -rf / [reason=blocked]", now.Add(3*time.Second))
	closedAt := now.Add(4 * time.Second)
	sessA.Status = domain.StatusClosed
	sessA.ClosedAt = &closedAt
	if err := repo1.Save(ctx, sessA); err != nil {
		t.Fatalf("Save(update wsA) failed: %v", err)
	}

	// Re-instantiate repository to prove persistence across control-plane restarts.
	repo2 := NewPgxSessionRepo(pool)
	loadedA, err := repo2.GetByID(ctx, wsA, sessID)
	if err != nil {
		t.Fatalf("GetByID(wsA) after re-instantiation failed: %v", err)
	}
	if loadedA.Status != domain.StatusClosed || len(loadedA.Entries) != 3 || loadedA.BlockedAttempts != 1 {
		t.Fatalf("unexpected persisted session state: %+v", loadedA)
	}
	if ok, reason := loadedA.VerifyKeyedTranscriptChain(chainKey); !ok {
		t.Fatalf("persisted keyed HMAC transcript chain failed verification: %s", reason)
	}

	// Verify FORCE RLS cross-workspace isolation: wsB cannot read or list wsA's session.
	if _, err := repo2.GetByID(ctx, wsB, sessID); !errors.Is(err, domain.ErrSessionNotFound) {
		t.Fatalf("RLS leak! expected ErrSessionNotFound reading wsA session from wsB, got %v", err)
	}
	listB, err := repo2.ListByWorkspace(ctx, wsB)
	if err != nil {
		t.Fatalf("ListByWorkspace(wsB) failed: %v", err)
	}
	if len(listB) != 0 {
		t.Fatalf("RLS leak! wsB observed wsA sessions: %+v", listB)
	}
}
