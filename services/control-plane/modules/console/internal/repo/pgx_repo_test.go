package repo

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/DRAG0NM/Intermind/services/control-plane/modules/console/internal/domain"
	"github.com/DRAG0NM/Intermind/services/control-plane/pkg/contracts"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

type recordedCall struct {
	sql  string
	args []any
}

type stubPgRow struct {
	scanFn func(dest ...any) error
}

func (r stubPgRow) Scan(dest ...any) error { return r.scanFn(dest...) }

type stubPgRows struct {
	idx  int
	data [][]any
	err  error
}

func (r *stubPgRows) Close()                                       {}
func (r *stubPgRows) Err() error                                   { return r.err }
func (r *stubPgRows) CommandTag() pgconn.CommandTag                { return pgconn.CommandTag{} }
func (r *stubPgRows) FieldDescriptions() []pgconn.FieldDescription { return nil }
func (r *stubPgRows) RawValues() [][]byte                          { return nil }
func (r *stubPgRows) Conn() *pgx.Conn                              { return nil }
func (r *stubPgRows) Values() ([]any, error)                       { return nil, nil }
func (r *stubPgRows) Next() bool {
	if r.idx >= len(r.data) {
		return false
	}
	r.idx++
	return true
}
func (r *stubPgRows) Scan(dest ...any) error {
	row := r.data[r.idx-1]
	if len(dest) != len(row) {
		return errors.New("column count mismatch")
	}
	for i := range dest {
		switch d := dest[i].(type) {
		case *string:
			*d = row[i].(string)
		case *bool:
			*d = row[i].(bool)
		case *int:
			*d = row[i].(int)
		case *[]byte:
			*d = row[i].([]byte)
		case *time.Time:
			*d = row[i].(time.Time)
		case **time.Time:
			if row[i] != nil {
				*d = row[i].(*time.Time)
			}
		default:
			return errors.New("unsupported scan dest")
		}
	}
	return nil
}

type stubTx struct {
	execCalls  []recordedCall
	queryCalls []recordedCall
	queryFn    func(sql string, args ...any) (pgx.Rows, error)
	rowFn      func(sql string, args ...any) pgx.Row
	committed  bool
	rolledBack bool
}

func (t *stubTx) Exec(_ context.Context, sql string, args ...any) error {
	t.execCalls = append(t.execCalls, recordedCall{sql: sql, args: args})
	return nil
}
func (t *stubTx) Query(_ context.Context, sql string, args ...any) (pgx.Rows, error) {
	t.queryCalls = append(t.queryCalls, recordedCall{sql: sql, args: args})
	if t.queryFn != nil {
		return t.queryFn(sql, args...)
	}
	return &stubPgRows{}, nil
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

func TestPgxSessionRepoNilPoolAndUUIDGuard(t *testing.T) {
	ctx := context.Background()
	nilRepo := NewPgxSessionRepo(nil)
	ws := contracts.WorkspaceID("11111111-1111-1111-1111-111111111111")

	if _, err := nilRepo.GetByID(ctx, ws, "sess-1"); err == nil {
		t.Fatal("expected error on nil pool GetByID")
	}
	if _, err := nilRepo.ListByWorkspace(ctx, ws); err == nil {
		t.Fatal("expected error on nil pool ListByWorkspace")
	}

	tx := &stubTx{}
	r := &PgxSessionRepo{db: &stubPool{tx: tx}}
	if _, err := r.GetByID(ctx, contracts.WorkspaceID("bad-ws"), "sess-1"); err == nil {
		t.Fatal("expected UUID validation error")
	}
	if len(tx.execCalls) != 0 {
		t.Fatalf("expected 0 DB calls on invalid UUID, got %d", len(tx.execCalls))
	}
}

func TestPgxSessionRepoEnforcesRLSAndKeyedChainPersistence(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 23, 3, 0, 0, 0, time.UTC)
	ws := contracts.WorkspaceID("11111111-1111-1111-1111-111111111111")
	chainKey := []byte("console-pgx-unit-test-hmac-key!!")

	genesis := domain.KeyedGenesisHash(chainKey, "sess-01", ws, "urn:host:prod/node/web-01", domain.KindSSHReadOnly)
	sess, err := domain.NewConsoleSession(
		"sess-01",
		ws,
		"urn:host:prod/node/web-01",
		"alice",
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
	sess.AppendKeyedEntry(chainKey, "input", "ps aux", now.Add(time.Second))
	sess.AppendKeyedEntry(chainKey, "output", "ok", now.Add(2*time.Second))

	tx := &stubTx{}
	r := &PgxSessionRepo{db: &stubPool{tx: tx}}
	if err := r.Save(ctx, sess); err != nil {
		t.Fatalf("Save failed: %v", err)
	}
	if !tx.committed || len(tx.execCalls) != 2 {
		t.Fatalf("expected committed tx with 2 exec calls (set_config + upsert), committed=%v calls=%d", tx.committed, len(tx.execCalls))
	}
	if !strings.Contains(tx.execCalls[0].sql, "app.current_workspace_id") || tx.execCalls[0].args[0] != ws.String() {
		t.Fatalf("expected set_config first with ws=%s, got %+v", ws, tx.execCalls[0])
	}
	if !strings.Contains(tx.execCalls[1].sql, "cp.console_sessions") || !strings.Contains(tx.execCalls[1].sql, "chain_head_hmac") {
		t.Fatalf("expected upsert targeting cp.console_sessions with chain_head_hmac, got:\n%s", tx.execCalls[1].sql)
	}

	transcriptBytes, err := json.Marshal(sess.Entries)
	if err != nil {
		t.Fatal(err)
	}
	listTx := &stubTx{
		queryFn: func(sql string, _ ...any) (pgx.Rows, error) {
			return &stubPgRows{
				data: [][]any{
					{
						ws.String(),
						sess.ID,
						sess.ActorID,
						sess.TargetURN,
						string(sess.Kind),
						string(sess.Status),
						sess.ReadOnly,
						sess.TranscriptHash,
						sess.BlockedAttempts,
						transcriptBytes,
						sess.CreatedAt,
						(*time.Time)(nil),
					},
				},
			}, nil
		},
	}
	r.db = &stubPool{tx: listTx}
	listed, err := r.ListByWorkspace(ctx, ws)
	if err != nil {
		t.Fatalf("ListByWorkspace failed: %v", err)
	}
	if !listTx.committed || len(listed) != 1 {
		t.Fatalf("expected 1 session, got %+v", listed)
	}
	if ok, reason := listed[0].VerifyKeyedTranscriptChain(chainKey); !ok {
		t.Fatalf("expected reloaded keyed HMAC chain to verify, got %q", reason)
	}

	// Missing session maps pgx.ErrNoRows to domain.ErrSessionNotFound.
	r.db = &stubPool{tx: &stubTx{}}
	if _, err := r.GetByID(ctx, ws, "missing"); !errors.Is(err, domain.ErrSessionNotFound) {
		t.Fatalf("expected ErrSessionNotFound, got %v", err)
	}
}
