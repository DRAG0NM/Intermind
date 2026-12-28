package repo

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/DRAG0NM/Intermind/services/control-plane/modules/pki/internal/domain"
	"github.com/DRAG0NM/Intermind/services/control-plane/pkg/contracts"
	"github.com/jackc/pgx/v5"
)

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
	queryRowFn func(sql string, args ...any) pgx.Row
	committed  bool
	rolledBack bool
}

func (t *stubTx) Exec(_ context.Context, sql string, args ...any) error {
	t.execCalls = append(t.execCalls, recordedCall{sql: sql, args: args})
	return nil
}

func (t *stubTx) QueryRow(_ context.Context, sql string, args ...any) pgx.Row {
	if t.queryRowFn != nil {
		return t.queryRowFn(sql, args...)
	}
	return stubPgRow{scanFn: func(...any) error { return pgx.ErrNoRows }}
}

func (t *stubTx) Commit(_ context.Context) error   { t.committed = true; return nil }
func (t *stubTx) Rollback(_ context.Context) error { t.rolledBack = true; return nil }

type stubPool struct {
	tx *stubTx
}

func (p *stubPool) Begin(_ context.Context) (pgxTx, error) { return p.tx, nil }

func TestPgxRevocationStorePersistenceAndCrossReplicaLookup(t *testing.T) {
	ctx := context.Background()
	wsA := contracts.WorkspaceID("11111111-1111-1111-1111-111111111111")
	wsB := contracts.WorkspaceID("22222222-2222-2222-2222-222222222222")

	tx := &stubTx{}
	store := NewPgxRevocationStore(nil)
	store.db = &stubPool{tx: tx}

	if err := store.TrackIssued(ctx, wsA, "ser-100", time.Now().UTC().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	// Cross-workspace revocation rejected before hitting DB.
	if err := store.Revoke(ctx, wsB, "ser-100"); !errors.Is(err, domain.ErrCrossWorkspaceRevocation) {
		t.Fatalf("expected ErrCrossWorkspaceRevocation, got %v", err)
	}
	if len(tx.execCalls) != 0 {
		t.Fatalf("expected 0 DB calls on cross-workspace revoke, got %d", len(tx.execCalls))
	}

	// Owner workspace revocation persists under FORCE RLS.
	if err := store.Revoke(ctx, wsA, "ser-100"); err != nil {
		t.Fatalf("Revoke failed: %v", err)
	}
	if !tx.committed || len(tx.execCalls) != 2 {
		t.Fatalf("expected committed tx with 2 execs (set_config + upsert), committed=%v calls=%d", tx.committed, len(tx.execCalls))
	}
	if !strings.Contains(tx.execCalls[0].sql, "app.current_workspace_id") || tx.execCalls[0].args[0] != wsA.String() {
		t.Fatalf("expected set_config with wsA, got %+v", tx.execCalls[0])
	}
	if !strings.Contains(tx.execCalls[1].sql, "cp.svid_revocations") {
		t.Fatalf("expected upsert into cp.svid_revocations, got %s", tx.execCalls[1].sql)
	}
	if revoked, err := store.IsRevoked(ctx, "ser-100"); err != nil || !revoked {
		t.Fatalf("expected local cache revoked=true, got %v err=%v", revoked, err)
	}

	// Second replica with empty cache queries Postgres under FORCE RLS and sees revocation.
	tx2 := &stubTx{
		queryRowFn: func(sql string, args ...any) pgx.Row {
			if !strings.Contains(sql, "cp.svid_revocations") || args[0] != "ser-200" {
				t.Fatalf("unexpected lookup query: %s args=%v", sql, args)
			}
			return stubPgRow{scanFn: func(dest ...any) error {
				*(dest[0].(*int)) = 1
				return nil
			}}
		},
	}
	replica2 := NewPgxRevocationStore(nil)
	replica2.db = &stubPool{tx: tx2}
	revoked, err := replica2.IsRevokedInWorkspace(ctx, wsA, "ser-200")
	if err != nil || !revoked || !tx2.committed {
		t.Fatalf("expected replica2 to find revoked serial via PG RLS, revoked=%v err=%v committed=%v", revoked, err, tx2.committed)
	}
}
