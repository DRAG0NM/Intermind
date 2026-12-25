package repo

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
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

func TestPgxSessionRepoUpdateSessionAtomicForUpdateAndConcurrency(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 25, 2, 0, 0, 0, time.UTC)
	ws := contracts.WorkspaceID("11111111-1111-1111-1111-111111111111")
	chainKey := []byte("console-pgx-atomic-test-hmac-key")

	genesis := domain.KeyedGenesisHash(chainKey, "sess-atomic", ws, "urn:host:prod/node/web-01", domain.KindSSHReadOnly)
	initialSess, err := domain.NewConsoleSession(
		"sess-atomic",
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

	// 1. Contract check: Verify SET LOCAL app.current_workspace_id + SELECT ... FOR UPDATE + UPDATE + COMMIT.
	tx := &stubTx{
		rowFn: func(sql string, args ...any) pgx.Row {
			return stubPgRow{scanFn: func(dest ...any) error {
				*(dest[0].(*string)) = ws.String()
				*(dest[1].(*string)) = initialSess.ID
				*(dest[2].(*string)) = initialSess.ActorID
				*(dest[3].(*string)) = initialSess.TargetURN
				*(dest[4].(*string)) = string(initialSess.Kind)
				*(dest[5].(*string)) = string(initialSess.Status)
				*(dest[6].(*bool)) = initialSess.ReadOnly
				*(dest[7].(*string)) = initialSess.TranscriptHash
				*(dest[8].(*int)) = initialSess.BlockedAttempts
				*(dest[9].(*[]byte)) = []byte(`[]`)
				*(dest[10].(*time.Time)) = initialSess.CreatedAt
				*(dest[11].(**time.Time)) = nil
				return nil
			}}
		},
	}
	r := &PgxSessionRepo{db: &stubPool{tx: tx}}
	updated, err := r.UpdateSessionAtomic(ctx, ws, initialSess.ID, func(s *domain.ConsoleSession) error {
		s.AppendKeyedEntry(chainKey, "input", "ps aux", now.Add(time.Second))
		return nil
	})
	if err != nil {
		t.Fatalf("UpdateSessionAtomic failed: %v", err)
	}
	if !tx.committed || len(tx.execCalls) != 2 || len(tx.queryCalls) != 1 {
		t.Fatalf("expected committed tx with set_config + FOR UPDATE select + UPDATE, committed=%v execs=%d queries=%d",
			tx.committed, len(tx.execCalls), len(tx.queryCalls))
	}
	if !strings.Contains(tx.execCalls[0].sql, "app.current_workspace_id") || tx.execCalls[0].args[0] != ws.String() {
		t.Fatalf("expected set_config first with ws=%s, got %+v", ws, tx.execCalls[0])
	}
	forUpdateSQL := tx.queryCalls[0].sql
	if !strings.Contains(forUpdateSQL, "FROM cp.console_sessions") ||
		!strings.Contains(forUpdateSQL, "WHERE workspace_id = $1::uuid AND session_id = $2") ||
		!strings.Contains(forUpdateSQL, "FOR UPDATE") {
		t.Fatalf("expected SELECT ... FROM cp.console_sessions WHERE workspace_id = $1::uuid AND session_id = $2 FOR UPDATE, got:\n%s", forUpdateSQL)
	}
	if len(tx.queryCalls[0].args) != 2 || tx.queryCalls[0].args[0] != ws.String() || tx.queryCalls[0].args[1] != initialSess.ID {
		t.Fatalf("unexpected FOR UPDATE args: %+v", tx.queryCalls[0].args)
	}
	if !strings.Contains(tx.execCalls[1].sql, "UPDATE cp.console_sessions") {
		t.Fatalf("expected UPDATE cp.console_sessions, got:\n%s", tx.execCalls[1].sql)
	}
	if len(updated.Entries) != 1 {
		t.Fatalf("expected 1 transcript entry, got %d", len(updated.Entries))
	}

	// Mutate error MUST rollback without executing UPDATE.
	errTx := &stubTx{rowFn: tx.rowFn}
	r.db = &stubPool{tx: errTx}
	if _, err := r.UpdateSessionAtomic(ctx, ws, initialSess.ID, func(_ *domain.ConsoleSession) error {
		return domain.ErrSessionClosed
	}); !errors.Is(err, domain.ErrSessionClosed) {
		t.Fatalf("expected ErrSessionClosed, got %v", err)
	}
	if errTx.committed || !errTx.rolledBack || len(errTx.execCalls) != 1 {
		t.Fatalf("expected rollback with 0 UPDATEs on mutate error, committed=%v rolledBack=%v execs=%d",
			errTx.committed, errTx.rolledBack, len(errTx.execCalls))
	}

	// 2. Concurrent append test simulating PostgreSQL FOR UPDATE row locking across 20 goroutines.
	lockPool := newRowLockingStubPool(initialSess)
	concurrentRepo := &PgxSessionRepo{db: lockPool}
	const workers = 20
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			<-start
			_, err := concurrentRepo.UpdateSessionAtomic(ctx, ws, initialSess.ID, func(s *domain.ConsoleSession) error {
				s.AppendKeyedEntry(chainKey, "input", fmt.Sprintf("cmd-%d", idx), now.Add(time.Duration(idx+1)*time.Millisecond))
				return nil
			})
			if err != nil {
				t.Errorf("worker %d UpdateSessionAtomic failed: %v", idx, err)
			}
		}(i)
	}
	close(start)
	wg.Wait()

	finalSess, err := concurrentRepo.GetByID(ctx, ws, initialSess.ID)
	if err != nil {
		t.Fatalf("GetByID after concurrent appends failed: %v", err)
	}
	if len(finalSess.Entries) != workers {
		t.Fatalf("expected %d transcript entries without lost updates, got %d", workers, len(finalSess.Entries))
	}
	if ok, reason := finalSess.VerifyKeyedTranscriptChain(chainKey); !ok {
		t.Fatalf("expected concurrent keyed HMAC transcript chain to verify, got %q", reason)
	}
}

type rowLockingStubPool struct {
	rowMu sync.Mutex
	mu    sync.Mutex
	row   domain.ConsoleSession
}

func newRowLockingStubPool(initial domain.ConsoleSession) *rowLockingStubPool {
	return &rowLockingStubPool{row: initial}
}

func (p *rowLockingStubPool) Begin(_ context.Context) (pgxTx, error) {
	return &rowLockingStubTx{pool: p}, nil
}

type rowLockingStubTx struct {
	pool        *rowLockingStubPool
	holdsLock   bool
	pendingRow  *domain.ConsoleSession
	committed   bool
	rolledBack  bool
}

func (t *rowLockingStubTx) Exec(_ context.Context, sql string, args ...any) error {
	if strings.Contains(sql, "UPDATE cp.console_sessions") {
		t.pool.mu.Lock()
		base := t.pool.row
		t.pool.mu.Unlock()
		var entries []domain.TranscriptEntry
		if raw, ok := args[6].([]byte); ok && len(raw) > 0 {
			if err := json.Unmarshal(raw, &entries); err != nil {
				return err
			}
		}
		base.Status = domain.SessionStatus(args[2].(string))
		base.TranscriptHash = args[3].(string)
		base.BlockedAttempts = args[5].(int)
		base.Entries = entries
		if closed, ok := args[8].(*time.Time); ok {
			base.ClosedAt = closed
		}
		t.pendingRow = &base
	}
	return nil
}

func (t *rowLockingStubTx) Query(_ context.Context, _ string, _ ...any) (pgx.Rows, error) {
	return &stubPgRows{}, nil
}

func (t *rowLockingStubTx) QueryRow(_ context.Context, sql string, _ ...any) pgx.Row {
	if strings.Contains(sql, "FOR UPDATE") && !t.holdsLock {
		t.pool.rowMu.Lock()
		t.holdsLock = true
	}
	t.pool.mu.Lock()
	snap := t.pool.row
	t.pool.mu.Unlock()
	transcriptBytes, _ := json.Marshal(snap.Entries)
	return stubPgRow{scanFn: func(dest ...any) error {
		*(dest[0].(*string)) = snap.WorkspaceID.String()
		*(dest[1].(*string)) = snap.ID
		*(dest[2].(*string)) = snap.ActorID
		*(dest[3].(*string)) = snap.TargetURN
		*(dest[4].(*string)) = string(snap.Kind)
		*(dest[5].(*string)) = string(snap.Status)
		*(dest[6].(*bool)) = snap.ReadOnly
		*(dest[7].(*string)) = snap.TranscriptHash
		*(dest[8].(*int)) = snap.BlockedAttempts
		*(dest[9].(*[]byte)) = transcriptBytes
		*(dest[10].(*time.Time)) = snap.CreatedAt
		*(dest[11].(**time.Time)) = snap.ClosedAt
		return nil
	}}
}

func (t *rowLockingStubTx) Commit(_ context.Context) error {
	if t.pendingRow != nil {
		t.pool.mu.Lock()
		t.pool.row = *t.pendingRow
		t.pool.mu.Unlock()
	}
	t.committed = true
	if t.holdsLock {
		t.holdsLock = false
		t.pool.rowMu.Unlock()
	}
	return nil
}

func (t *rowLockingStubTx) Rollback(_ context.Context) error {
	t.rolledBack = true
	if t.holdsLock {
		t.holdsLock = false
		t.pool.rowMu.Unlock()
	}
	return nil
}
