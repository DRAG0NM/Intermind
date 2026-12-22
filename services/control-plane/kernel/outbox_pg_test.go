package kernel

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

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
	execCalls  []recordedCall
	queryCalls []recordedCall
	queryRows  pgx.Rows
	row        pgx.Row
	committed  bool
	rolledBack bool
}

func (t *stubPgOutboxTx) Exec(_ context.Context, sql string, args ...any) error {
	t.execCalls = append(t.execCalls, recordedCall{sql: sql, args: args})
	return nil
}
func (t *stubPgOutboxTx) Query(_ context.Context, sql string, args ...any) (pgx.Rows, error) {
	t.queryCalls = append(t.queryCalls, recordedCall{sql: sql, args: args})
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
	tx        *stubPgOutboxTx
	execCalls []recordedCall
}

func (p *stubPgOutboxPool) Begin(_ context.Context) (pgOutboxTx, error) {
	return p.tx, nil
}
func (p *stubPgOutboxPool) Exec(_ context.Context, sql string, args ...any) error {
	p.execCalls = append(p.execCalls, recordedCall{sql: sql, args: args})
	return nil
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
	if err := store.Append(ctx, OutboxRecord{ID: "id-1", WorkspaceID: "ws_1"}); err == nil {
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

func TestPgOutboxStoreListUnpublishedUsesSkipLocked(t *testing.T) {
	now := time.Date(2026, 12, 22, 10, 0, 0, 0, time.UTC)
	tx := &stubPgOutboxTx{
		queryRows: &stubPgRows{
			data: [][]any{
				{
					"11111111-1111-1111-1111-111111111111",
					"22222222-2222-2222-2222-222222222222",
					"topology.entity.upserted.v1",
					"intermind.v1.ws.topology.upserted",
					"urn:k8s:prod/svc/api",
					[]byte(`{"id":"evt-1"}`),
					now,
					nil,
					2,
					"previous error",
					now,
				},
			},
		},
	}
	store := &PgOutboxStore{
		db:          &stubPgOutboxPool{tx: tx},
		baseBackoff: 500 * time.Millisecond,
		maxBackoff:  30 * time.Second,
		nowFn:       func() time.Time { return now },
	}

	records, err := store.ListUnpublished(context.Background(), now, 25)
	if err != nil {
		t.Fatalf("ListUnpublished failed: %v", err)
	}
	if !tx.committed {
		t.Fatal("expected transaction to commit")
	}
	if len(tx.queryCalls) != 1 {
		t.Fatalf("expected 1 query call, got %d", len(tx.queryCalls))
	}
	sql := strings.ToUpper(tx.queryCalls[0].sql)
	for _, want := range []string{"PUBLISHED_AT IS NULL", "NEXT_RETRY_AT <= NOW()", "ORDER BY CREATED_AT ASC", "FOR UPDATE SKIP LOCKED"} {
		if !strings.Contains(sql, want) {
			t.Errorf("expected SQL to contain %q, got:\n%s", want, tx.queryCalls[0].sql)
		}
	}
	if len(tx.queryCalls[0].args) != 1 || tx.queryCalls[0].args[0] != 25 {
		t.Fatalf("expected limit arg 25, got %v", tx.queryCalls[0].args)
	}
	if len(records) != 1 || records[0].Attempts != 2 || records[0].LastError != "previous error" {
		t.Fatalf("unexpected records: %+v", records)
	}
}

func TestPgOutboxStoreAppendMarkPublishedAndRecordFailure(t *testing.T) {
	now := time.Date(2026, 12, 22, 10, 0, 0, 0, time.UTC)

	// Append sets workspace RLS config and inserts row.
	appendTx := &stubPgOutboxTx{}
	appendPool := &stubPgOutboxPool{tx: appendTx}
	store := &PgOutboxStore{
		db:          appendPool,
		baseBackoff: 1 * time.Second,
		maxBackoff:  10 * time.Second,
		nowFn:       func() time.Time { return now },
	}
	err := store.Append(context.Background(), OutboxRecord{
		ID:           "11111111-1111-1111-1111-111111111111",
		WorkspaceID:  "22222222-2222-2222-2222-222222222222",
		EventType:    "alert.fired.v1",
		Subject:      "intermind.v1.ws.alert.fired",
		AggregateURN: "urn:host:prod/node/web-01",
		Payload:      json.RawMessage(`{"severity":"high"}`),
		CreatedAt:    now,
	})
	if err != nil {
		t.Fatalf("Append failed: %v", err)
	}
	if !appendTx.committed || len(appendTx.execCalls) != 2 {
		t.Fatalf("expected committed tx with 2 exec calls (set_config + insert), committed=%v calls=%d", appendTx.committed, len(appendTx.execCalls))
	}
	if !strings.Contains(appendTx.execCalls[0].sql, "app.current_workspace_id") {
		t.Fatalf("expected workspace RLS set_config first, got %s", appendTx.execCalls[0].sql)
	}

	// MarkPublished updates published_at where published_at IS NULL.
	if err := store.MarkPublished(context.Background(), "11111111-1111-1111-1111-111111111111", now); err != nil {
		t.Fatalf("MarkPublished failed: %v", err)
	}
	if len(appendPool.execCalls) != 1 || !strings.Contains(strings.ToUpper(appendPool.execCalls[0].sql), "SET PUBLISHED_AT = $2") {
		t.Fatalf("unexpected MarkPublished exec calls: %+v", appendPool.execCalls)
	}

	// RecordFailure increments attempts and applies exponential backoff (attempt 3 -> 4s).
	failTx := &stubPgOutboxTx{
		row: stubPgRow{scanFn: func(dest ...any) error {
			*(dest[0].(*int)) = 2
			return nil
		}},
	}
	store.db = &stubPgOutboxPool{tx: failTx}
	attempts, nextRetry, err := store.RecordFailure(context.Background(), "11111111-1111-1111-1111-111111111111", "nats timeout")
	if err != nil {
		t.Fatalf("RecordFailure failed: %v", err)
	}
	if !failTx.committed {
		t.Fatal("expected failure tx to commit")
	}
	if attempts != 3 {
		t.Fatalf("expected attempts=3, got %d", attempts)
	}
	wantNext := now.Add(4 * time.Second)
	if !nextRetry.Equal(wantNext) {
		t.Fatalf("expected next_retry_at=%s, got %s", wantNext, nextRetry)
	}
}
