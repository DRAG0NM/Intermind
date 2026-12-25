package kernel

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/DRAG0NM/Intermind/services/control-plane/pkg/contracts"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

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
		case *[]byte:
			*d = row[i].([]byte)
		case *time.Time:
			*d = row[i].(time.Time)
		case **time.Time:
			if row[i] != nil {
				t := row[i].(time.Time)
				*d = &t
			}
		case *int:
			*d = row[i].(int)
		default:
			return errors.New("unsupported scan dest")
		}
	}
	return nil
}

type recordedCall struct {
	sql  string
	args []any
}

type stubPgOutboxTx struct {
	execCalls    []recordedCall
	queryCalls   []recordedCall
	queryRows    pgx.Rows
	queryFn      func(sql string, args ...any) (pgx.Rows, error)
	row          pgx.Row
	rowsAffected int64
	committed    bool
	rolledBack   bool
}

func (t *stubPgOutboxTx) Exec(_ context.Context, sql string, args ...any) (int64, error) {
	t.execCalls = append(t.execCalls, recordedCall{sql: sql, args: args})
	if strings.Contains(strings.ToUpper(sql), "UPDATE CP.OUTBOX_EVENTS") {
		return t.rowsAffected, nil
	}
	return 1, nil
}
func (t *stubPgOutboxTx) Query(_ context.Context, sql string, args ...any) (pgx.Rows, error) {
	t.queryCalls = append(t.queryCalls, recordedCall{sql: sql, args: args})
	if t.queryFn != nil {
		return t.queryFn(sql, args...)
	}
	return t.queryRows, nil
}
func (t *stubPgOutboxTx) QueryRow(_ context.Context, sql string, args ...any) pgx.Row {
	t.queryCalls = append(t.queryCalls, recordedCall{sql: sql, args: args})
	return t.row
}
func (t *stubPgOutboxTx) Commit(_ context.Context) error {
	t.committed = true
	return nil
}
func (t *stubPgOutboxTx) Rollback(_ context.Context) error {
	t.rolledBack = true
	return nil
}

type stubPgOutboxPool struct {
	tx *stubPgOutboxTx
}

func (p *stubPgOutboxPool) Begin(_ context.Context) (pgOutboxTx, error) {
	return p.tx, nil
}

func TestComputeRetryBackoff(t *testing.T) {
	base := 500 * time.Millisecond
	max := 4 * time.Second
	cases := []struct {
		attempts int
		want     time.Duration
	}{
		{0, 500 * time.Millisecond},
		{1, 500 * time.Millisecond},
		{2, 1 * time.Second},
		{3, 2 * time.Second},
		{4, 4 * time.Second},
		{10, 4 * time.Second},
	}
	for _, tc := range cases {
		got := ComputeRetryBackoff(tc.attempts, base, max)
		if got != tc.want {
			t.Errorf("attempts=%d: want %s, got %s", tc.attempts, tc.want, got)
		}
	}
}

func TestPgOutboxStoreNilPoolRejected(t *testing.T) {
	store := NewPgOutboxStore(nil)
	ctx := context.Background()
	if err := store.Append(ctx, OutboxRecord{ID: "id-1", WorkspaceID: "22222222-2222-2222-2222-222222222222"}); err == nil {
		t.Fatal("expected error for nil pool on Append")
	}
	if _, err := store.ListUnpublished(ctx, time.Now(), 10); err == nil {
		t.Fatal("expected error for nil pool on ListUnpublished")
	}
	if err := store.MarkPublished(ctx, "id-1", time.Now()); err == nil {
		t.Fatal("expected error for nil pool on MarkPublished")
	}
	if _, _, err := store.RecordFailure(ctx, "id-1", "boom"); err == nil {
		t.Fatal("expected error for nil pool on RecordFailure")
	}
}

func TestPgOutboxStoreListUnpublishedEnforcesRLSAndTwoPhaseClaimLease(t *testing.T) {
	now := time.Date(2026, 12, 22, 10, 0, 0, 0, time.UTC)
	ws := contracts.WorkspaceID("22222222-2222-2222-2222-222222222222")
	claimExp := now.Add(30 * time.Second)
	tx := &stubPgOutboxTx{
		queryFn: func(sql string, _ ...any) (pgx.Rows, error) {
			if strings.Contains(sql, "list_pending_outbox_workspaces_after") {
				return &stubPgRows{data: [][]any{{ws.String(), now}}}, nil
			}
			return &stubPgRows{
				data: [][]any{
					{
						"11111111-1111-1111-1111-111111111111",
						ws.String(),
						"topology.entity.upserted.v1",
						"intermind.v1.ws.topology.upserted",
						"urn:k8s:prod/svc/api",
						[]byte(`{"id":"evt-1"}`),
						now,
						nil,
						2,
						"previous error",
						now,
						"worker-1",
						claimExp,
					},
				},
			}, nil
		},
	}
	store := &PgOutboxStore{
		db:            &stubPgOutboxPool{tx: tx},
		owner:         "worker-1",
		leaseDuration: 30 * time.Second,
		baseBackoff:   500 * time.Millisecond,
		maxBackoff:    30 * time.Second,
		nowFn:         func() time.Time { return now },
		workspaces:    make(map[contracts.WorkspaceID]struct{}), // empty! Must discover from DB automatically (H3-04)
		recordWS:      make(map[string]contracts.WorkspaceID),
	}

	records, err := store.ListUnpublished(context.Background(), now, 25)
	if err != nil {
		t.Fatalf("ListUnpublished failed: %v", err)
	}
	if !tx.committed {
		t.Fatal("expected transaction to commit")
	}
	if len(tx.execCalls) != 1 || !strings.Contains(tx.execCalls[0].sql, "app.current_workspace_id") || tx.execCalls[0].args[0] != ws.String() {
		t.Fatalf("expected RLS set_config first with ws=%s, got %+v", ws, tx.execCalls)
	}
	if len(tx.queryCalls) != 2 {
		t.Fatalf("expected 2 query calls (discover + claim), got %d", len(tx.queryCalls))
	}
	if !strings.Contains(tx.queryCalls[0].sql, "cp.list_pending_outbox_workspaces_after") {
		t.Fatalf("expected paginated workspace discovery query first, got:\n%s", tx.queryCalls[0].sql)
	}
	sql := strings.ToUpper(tx.queryCalls[1].sql)
	for _, want := range []string{
		"PUBLISHED_AT IS NULL",
		"NEXT_RETRY_AT <= NOW()",
		"CLAIM_EXPIRES_AT IS NULL OR CLAIM_EXPIRES_AT <= NOW()",
		"FOR UPDATE SKIP LOCKED",
		"SET CLAIM_OWNER",
		"ATTEMPT_COUNT",
	} {
		if !strings.Contains(sql, want) {
			t.Errorf("expected SQL to contain %q, got:\n%s", want, tx.queryCalls[1].sql)
		}
	}
	if len(tx.queryCalls[1].args) != 3 || tx.queryCalls[1].args[0] != 25 || tx.queryCalls[1].args[1] != "worker-1" || tx.queryCalls[1].args[2] != 30 {
		t.Fatalf("unexpected claim args: %v", tx.queryCalls[1].args)
	}
	if len(records) != 1 || records[0].AttemptCount != 2 || records[0].ClaimOwner != "worker-1" {
		t.Fatalf("unexpected records: %+v", records)
	}
}

func TestPgOutboxStoreAppendMarkPublishedRowsAffectedAndRecordFailureUnderRLS(t *testing.T) {
	now := time.Date(2026, 12, 22, 10, 0, 0, 0, time.UTC)
	ws := contracts.WorkspaceID("22222222-2222-2222-2222-222222222222")
	recID := "11111111-1111-1111-1111-111111111111"

	// 1. Append sets workspace RLS config and inserts row.
	appendTx := &stubPgOutboxTx{}
	store := &PgOutboxStore{
		db:            &stubPgOutboxPool{tx: appendTx},
		owner:         "worker-a",
		leaseDuration: 30 * time.Second,
		baseBackoff:   1 * time.Second,
		maxBackoff:    10 * time.Second,
		nowFn:         func() time.Time { return now },
		workspaces:    make(map[contracts.WorkspaceID]struct{}),
		recordWS:      make(map[string]contracts.WorkspaceID),
	}
	err := store.Append(context.Background(), OutboxRecord{
		ID:           recID,
		WorkspaceID:  ws,
		EventType:    "alert.fired.v1",
		Subject:      "intermind.v1.ws.alert.fired",
		AggregateURN: "urn:host:prod/node/web-01",
		Payload:      json.RawMessage(`{"severity":"high"}`),
		CreatedAt:    now,
	})
	if err != nil {
		t.Fatalf("Append failed: %v", err)
	}
	if !appendTx.committed || len(appendTx.execCalls) != 3 {
		t.Fatalf("expected committed tx with 3 exec calls (set_config + insert outbox + upsert pending workspace), committed=%v calls=%d", appendTx.committed, len(appendTx.execCalls))
	}
	if !strings.Contains(appendTx.execCalls[0].sql, "app.current_workspace_id") {
		t.Fatalf("expected workspace RLS set_config first, got %s", appendTx.execCalls[0].sql)
	}
	if !strings.Contains(appendTx.execCalls[2].sql, "cp.outbox_pending_workspaces") {
		t.Fatalf("expected upsert into cp.outbox_pending_workspaces third, got %s", appendTx.execCalls[2].sql)
	}

	// 2. MarkPublished fails with ErrOutboxClaimLost if RowsAffected() == 0 (lease stolen/expired).
	lostTx := &stubPgOutboxTx{rowsAffected: 0}
	store.db = &stubPgOutboxPool{tx: lostTx}
	if err := store.MarkPublished(context.Background(), recID, now); !errors.Is(err, ErrOutboxClaimLost) {
		t.Fatalf("expected ErrOutboxClaimLost when RowsAffected==0, got %v", err)
	}

	// 3. MarkPublished succeeds when RowsAffected() == 1 under workspace RLS checking claim_owner.
	pubTx := &stubPgOutboxTx{rowsAffected: 1}
	store.db = &stubPgOutboxPool{tx: pubTx}
	if err := store.MarkPublished(context.Background(), recID, now); err != nil {
		t.Fatalf("MarkPublished failed: %v", err)
	}
	if !pubTx.committed || len(pubTx.execCalls) != 3 ||
		!strings.Contains(pubTx.execCalls[0].sql, "app.current_workspace_id") ||
		!strings.Contains(strings.ToUpper(pubTx.execCalls[1].sql), "CLAIM_OWNER = $3") ||
		!strings.Contains(pubTx.execCalls[2].sql, "cp.outbox_pending_workspaces") {
		t.Fatalf("unexpected MarkPublished exec calls: %+v", pubTx.execCalls)
	}

	// 4. RecordFailure runs under workspace RLS, increments attempts, and applies exponential backoff (attempt 3 -> 4s).
	failTx := &stubPgOutboxTx{
		rowsAffected: 1,
		row: stubPgRow{scanFn: func(dest ...any) error {
			*(dest[0].(*int)) = 2
			return nil
		}},
	}
	store.db = &stubPgOutboxPool{tx: failTx}
	attempts, nextRetry, err := store.RecordFailure(context.Background(), recID, "nats timeout")
	if err != nil {
		t.Fatalf("RecordFailure failed: %v", err)
	}
	if !failTx.committed || !strings.Contains(failTx.execCalls[0].sql, "app.current_workspace_id") {
		t.Fatalf("expected RLS set_config + commit on RecordFailure, execCalls=%+v committed=%v", failTx.execCalls, failTx.committed)
	}
	if attempts != 3 {
		t.Fatalf("expected attempts=3, got %d", attempts)
	}
	wantNext := now.Add(4 * time.Second)
	if !nextRetry.Equal(wantNext) {
		t.Fatalf("expected next_retry_at=%s, got %s", wantNext, nextRetry)
	}
}

func TestPgOutboxStoreDiscoverPendingWorkspacesKeysetPagination(t *testing.T) {
	baseTime := time.Date(2026, 12, 25, 1, 0, 0, 0, time.UTC)
	page1 := make([][]any, 0, 100)
	for i := 0; i < 100; i++ {
		id := "01944000-0000-7000-8000-" + padHex12(i+1)
		page1 = append(page1, []any{id, baseTime.Add(time.Duration(i) * time.Second)})
	}
	page2 := make([][]any, 0, 51)
	for i := 100; i < 151; i++ {
		id := "01944000-0000-7000-8000-" + padHex12(i+1)
		page2 = append(page2, []any{id, baseTime.Add(time.Duration(i) * time.Second)})
	}

	callIdx := 0
	tx := &stubPgOutboxTx{
		queryFn: func(sql string, args ...any) (pgx.Rows, error) {
			if !strings.Contains(sql, "cp.list_pending_outbox_workspaces_after") {
				return nil, errors.New("unexpected query: " + sql)
			}
			callIdx++
			if callIdx == 1 {
				if args[0] != nil || args[1] != nil || args[2] != 100 {
					return nil, errors.New("expected nil cursor and limit=100 on page 1")
				}
				return &stubPgRows{data: page1}, nil
			}
			if callIdx == 2 {
				gotTS, okTS := args[0].(time.Time)
				gotWS, okWS := args[1].(string)
				if !okTS || !okWS || !gotTS.Equal(baseTime.Add(99*time.Second)) || gotWS != "01944000-0000-7000-8000-"+padHex12(100) {
					return nil, errors.New("unexpected cursor on page 2")
				}
				return &stubPgRows{data: page2}, nil
			}
			return &stubPgRows{}, nil
		},
	}

	store := &PgOutboxStore{
		db:         &stubPgOutboxPool{tx: tx},
		workspaces: make(map[contracts.WorkspaceID]struct{}),
		recordWS:   make(map[string]contracts.WorkspaceID),
	}
	got, err := store.DiscoverPendingWorkspaces(context.Background(), 0)
	if err != nil {
		t.Fatalf("DiscoverPendingWorkspaces failed: %v", err)
	}
	if len(got) != 151 {
		t.Fatalf("expected 151 paginated workspaces, got %d", len(got))
	}
	if callIdx != 2 {
		t.Fatalf("expected exactly 2 paginated queries, got %d", callIdx)
	}
	if got[150] != contracts.WorkspaceID("01944000-0000-7000-8000-"+padHex12(151)) {
		t.Fatalf("unexpected last workspace: %s", got[150])
	}
}

func padHex12(n int) string {
	const digits = "0123456789abcdef"
	var b [12]byte
	for i := 11; i >= 0; i-- {
		b[i] = digits[n&0xf]
		n >>= 4
	}
	return string(b[:])
}
