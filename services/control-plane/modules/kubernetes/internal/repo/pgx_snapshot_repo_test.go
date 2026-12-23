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
	"github.com/DRAG0NM/Intermind/services/control-plane/modules/kubernetes/internal/domain"
	"github.com/DRAG0NM/Intermind/services/control-plane/pkg/contracts"
	"github.com/jackc/pgx/v5"
)

const envTestCPPGURL = "INTERMIND_TEST_CP_PG_URL"

type recordedCall struct {
	sql  string
	args []any
}

type stubPgRow struct {
	scanFn func(dest ...any) error
}

func (r stubPgRow) Scan(dest ...any) error { return r.scanFn(dest...) }

type stubTx struct {
	execCalls  []recordedCall
	queryCalls []recordedCall
	rowFn      func(sql string, args ...any) pgx.Row
	committed  bool
	rolledBack bool
}

func (t *stubTx) Exec(_ context.Context, sql string, args ...any) error {
	t.execCalls = append(t.execCalls, recordedCall{sql: sql, args: args})
	return nil
}
func (t *stubTx) QueryRow(_ context.Context, sql string, args ...any) pgx.Row {
	t.queryCalls = append(t.queryCalls, recordedCall{sql: sql, args: args})
	if t.rowFn != nil {
		return t.rowFn(sql, args...)
	}
	return stubPgRow{scanFn: func(dest ...any) error { return pgx.ErrNoRows }}
}
func (t *stubTx) Commit(_ context.Context) error   { t.committed = true; return nil }
func (t *stubTx) Rollback(_ context.Context) error { t.rolledBack = true; return nil }

type stubPool struct {
	tx *stubTx
}

func (p *stubPool) Begin(_ context.Context) (pgxTx, error) { return p.tx, nil }

func TestPgxSnapshotRepoEnforcesRLSAndSQLContracts(t *testing.T) {
	ctx := context.Background()
	ws := contracts.WorkspaceID("11111111-1111-1111-1111-111111111111")
	now := time.Date(2026, 12, 23, 3, 0, 0, 0, time.UTC)

	nilRepo := NewPgxSnapshotRepo(nil)
	if _, err := nilRepo.GetSnapshot(ctx, ws, "snap-1"); err == nil {
		t.Fatal("expected error on nil pool GetSnapshot")
	}

	tx := &stubTx{}
	r := &PgxSnapshotRepo{db: &stubPool{tx: tx}}
	if _, err := r.GetSnapshot(ctx, contracts.WorkspaceID("invalid-ws"), "snap-1"); err == nil {
		t.Fatal("expected UUID validation error")
	}
	if len(tx.execCalls) != 0 {
		t.Fatalf("expected 0 DB calls on invalid UUID, got %d", len(tx.execCalls))
	}

	snap := domain.PreSnapshot{
		SnapshotID:    "snap-001",
		WorkspaceID:   ws,
		DeploymentURN: "urn:k8s:prod/default/api",
		Cluster:       "prod-us-east",
		Namespace:     "default",
		Name:          "api",
		Image:         "ghcr.io/intermind/api:v1.6.0",
		Replicas:      3,
		Revision:      2,
		Version:       4,
		ConfigHash:    "deadbeef",
		CapturedAt:    now,
	}
	if err := r.SaveSnapshot(ctx, snap); err != nil {
		t.Fatalf("SaveSnapshot failed: %v", err)
	}
	if !tx.committed || len(tx.execCalls) != 2 {
		t.Fatalf("expected committed tx with 2 exec calls, committed=%v calls=%d", tx.committed, len(tx.execCalls))
	}
	if !strings.Contains(tx.execCalls[0].sql, "app.current_workspace_id") || tx.execCalls[0].args[0] != ws.String() {
		t.Fatalf("expected set_config first, got %+v", tx.execCalls[0])
	}
	if !strings.Contains(tx.execCalls[1].sql, "cp.kubernetes_snapshots") {
		t.Fatalf("expected insert targeting cp.kubernetes_snapshots, got:\n%s", tx.execCalls[1].sql)
	}

	// Missing snapshot maps pgx.ErrNoRows to domain.ErrSnapshotInvalid.
	r.db = &stubPool{tx: &stubTx{}}
	if _, err := r.GetSnapshot(ctx, ws, "missing"); !errors.Is(err, domain.ErrSnapshotInvalid) {
		t.Fatalf("expected ErrSnapshotInvalid, got %v", err)
	}
}

func liveSnapUUID(t *testing.T) string {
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

func TestPgxSnapshotRepoLivePersistenceAndRLSIsolation(t *testing.T) {
	dsn := strings.TrimSpace(os.Getenv(envTestCPPGURL))
	if dsn == "" {
		t.Skipf("skipping live PostgreSQL 17 integration test (%s is unset)", envTestCPPGURL)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	pool, err := kernel.OpenPGPool(ctx, dsn)
	if err != nil {
		t.Fatalf("connect live PG17: %v", err)
	}
	defer pool.Close()

	wsA := contracts.WorkspaceID(liveSnapUUID(t))
	wsB := contracts.WorkspaceID(liveSnapUUID(t))
	cleanup := func(ws contracts.WorkspaceID) {
		tx, err := pool.Begin(context.Background())
		if err != nil {
			return
		}
		defer func() { _ = tx.Rollback(context.Background()) }()
		_, _ = tx.Exec(context.Background(), sqlSetLocalWorkspace, ws.String())
		_, _ = tx.Exec(context.Background(), `DELETE FROM cp.kubernetes_snapshots WHERE workspace_id = $1::uuid`, ws.String())
		_ = tx.Commit(context.Background())
	}
	t.Cleanup(func() {
		cleanup(wsA)
		cleanup(wsB)
	})

	repo1 := NewPgxSnapshotRepo(pool)
	snapID := "snap-" + liveSnapUUID(t)
	snap := domain.PreSnapshot{
		SnapshotID:    snapID,
		WorkspaceID:   wsA,
		DeploymentURN: "urn:k8s:prod/default/api",
		Cluster:       "prod-us-east",
		Namespace:     "default",
		Name:          "api",
		Image:         "ghcr.io/intermind/api:v1.6.0",
		Replicas:      3,
		Revision:      2,
		Version:       4,
		ConfigHash:    "abc123",
		CapturedAt:    time.Now().UTC(),
	}
	if err := repo1.SaveSnapshot(ctx, snap); err != nil {
		t.Fatalf("SaveSnapshot(wsA) failed: %v", err)
	}

	// Re-instantiate repo to verify persistence.
	repo2 := NewPgxSnapshotRepo(pool)
	loaded, err := repo2.GetSnapshot(ctx, wsA, snapID)
	if err != nil {
		t.Fatalf("GetSnapshot(wsA) failed: %v", err)
	}
	if loaded.SnapshotID != snapID || loaded.Replicas != 3 || loaded.Image != snap.Image || loaded.ConfigHash != snap.ConfigHash {
		t.Fatalf("unexpected persisted snapshot: %+v", loaded)
	}

	// Verify FORCE RLS cross-workspace isolation.
	if _, err := repo2.GetSnapshot(ctx, wsB, snapID); !errors.Is(err, domain.ErrSnapshotInvalid) {
		t.Fatalf("RLS leak! expected ErrSnapshotInvalid from wsB, got %v", err)
	}
}
