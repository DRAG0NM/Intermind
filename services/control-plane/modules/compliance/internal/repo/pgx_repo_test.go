package repo

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/DRAG0NM/Intermind/services/control-plane/modules/compliance/internal/domain"
	"github.com/DRAG0NM/Intermind/services/control-plane/pkg/contracts"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

type recordedCall struct {
	sql  string
	args []any
}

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
		case *bool:
			*d = row[i].(bool)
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

type stubPgRow struct {
	scanFn func(dest ...any) error
}

func (r stubPgRow) Scan(dest ...any) error { return r.scanFn(dest...) }

type stubTx struct {
	execCalls  []recordedCall
	queryCalls []recordedCall
	queryFn    func(sql string, args ...any) (pgx.Rows, error)
	queryRowFn func(sql string, args ...any) pgx.Row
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

func TestPgxAuditRepoNilPoolAndUUIDGuard(t *testing.T) {
	ctx := context.Background()
	nilRepo := NewPgxAuditRepo(nil)
	ws := contracts.WorkspaceID("11111111-1111-1111-1111-111111111111")

	if _, err := nilRepo.ListAudit(ctx, ws, 10); err == nil {
		t.Fatal("expected error on nil pool ListAudit")
	}
	if _, err := nilRepo.ListLegalHolds(ctx, ws); err == nil {
		t.Fatal("expected error on nil pool ListLegalHolds")
	}

	tx := &stubTx{}
	r := &PgxAuditRepo{db: &stubPool{tx: tx}}
	if _, err := r.ListAudit(ctx, contracts.WorkspaceID("not-a-uuid"), 10); err == nil {
		t.Fatal("expected UUID validation error")
	}
	if len(tx.execCalls) != 0 {
		t.Fatalf("expected 0 DB calls on invalid UUID, got %d", len(tx.execCalls))
	}
}

func TestPgxAuditRepoEnforcesRLSAndSQLContracts(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 23, 3, 0, 0, 0, time.UTC)
	ws := contracts.WorkspaceID("11111111-1111-1111-1111-111111111111")

	entry, err := domain.NewAuditEntry(
		"audit-001",
		ws,
		"alice",
		"compliance.export_evidence_bundle",
		"urn:evidence:b1",
		"allow",
		map[string]any{"file_count": 2},
		now,
	)
	if err != nil {
		t.Fatal(err)
	}

	tx := &stubTx{}
	r := &PgxAuditRepo{db: &stubPool{tx: tx}}
	chained, err := r.AppendAuditChained(ctx, entry)
	if err != nil {
		t.Fatalf("AppendAuditChained failed: %v", err)
	}
	if !tx.committed || len(tx.execCalls) != 3 {
		t.Fatalf("expected committed tx with 3 execs (set_config + advisory_lock + insert), committed=%v calls=%d", tx.committed, len(tx.execCalls))
	}
	if !strings.Contains(tx.execCalls[0].sql, "app.current_workspace_id") || tx.execCalls[0].args[0] != ws.String() {
		t.Fatalf("expected set_config first with ws=%s, got %+v", ws, tx.execCalls[0])
	}
	if !strings.Contains(tx.execCalls[1].sql, "pg_advisory_xact_lock") || tx.execCalls[1].args[0] != ws.String() {
		t.Fatalf("expected pg_advisory_xact_lock second with ws=%s, got %+v", ws, tx.execCalls[1])
	}
	if !strings.Contains(tx.execCalls[2].sql, "cp.compliance_audits") || !strings.Contains(tx.execCalls[2].sql, "chain_hash") {
		t.Fatalf("expected insert targeting cp.compliance_audits with chain_hash, got:\n%s", tx.execCalls[2].sql)
	}
	if chained.PrevHash != domain.AuditGenesisPrevHash || chained.ChainHash == "" {
		t.Fatalf("expected chained genesis entry, got prev=%q chain=%q", chained.PrevHash, chained.ChainHash)
	}

	// Second entry links onto previous chain_hash.
	entry2, err := domain.NewAuditEntry(
		"audit-002",
		ws,
		"alice",
		"compliance.verify",
		"urn:evidence:b2",
		"allow",
		nil,
		now.Add(time.Second),
	)
	if err != nil {
		t.Fatal(err)
	}
	tx2 := &stubTx{
		queryRowFn: func(sql string, _ ...any) pgx.Row {
			return stubPgRow{scanFn: func(dest ...any) error {
				*(dest[0].(*string)) = chained.ChainHash
				return nil
			}}
		},
	}
	r.db = &stubPool{tx: tx2}
	chained2, err := r.AppendAuditChained(ctx, entry2)
	if err != nil {
		t.Fatalf("second AppendAuditChained failed: %v", err)
	}
	if chained2.PrevHash != chained.ChainHash {
		t.Fatalf("expected prev_hash=%q, got %q", chained.ChainHash, chained2.PrevHash)
	}

	listTx := &stubTx{
		queryFn: func(sql string, _ ...any) (pgx.Rows, error) {
			if !strings.Contains(sql, "cp.compliance_audits") || !strings.Contains(sql, "ORDER BY seq DESC") {
				t.Fatalf("expected query targeting cp.compliance_audits ordered by seq DESC, got:\n%s", sql)
			}
			return &stubPgRows{
				data: [][]any{
					{
						"audit-001",
						ws.String(),
						"alice",
						"compliance.export_evidence_bundle",
						"urn:evidence:b1",
						"allow",
						[]byte(`{"file_count":2}`),
						chained.PrevHash,
						chained.ChainHash,
						now,
					},
				},
			}, nil
		},
	}
	r.db = &stubPool{tx: listTx}
	items, err := r.ListAudit(ctx, ws, 20)
	if err != nil {
		t.Fatalf("ListAudit failed: %v", err)
	}
	if !listTx.committed || len(items) != 1 || items[0].ID != "audit-001" || items[0].ChainHash != chained.ChainHash {
		t.Fatalf("unexpected listed audit items: %+v", items)
	}

	chronoTx := &stubTx{
		queryFn: func(sql string, _ ...any) (pgx.Rows, error) {
			if !strings.Contains(sql, "ORDER BY seq ASC") {
				t.Fatalf("expected chronological query ordered by seq ASC, got:\n%s", sql)
			}
			return &stubPgRows{
				data: [][]any{
					{
						"audit-001",
						ws.String(),
						"alice",
						"compliance.export_evidence_bundle",
						"urn:evidence:b1",
						"allow",
						[]byte(`{"file_count":2}`),
						chained.PrevHash,
						chained.ChainHash,
						now,
					},
					{
						"audit-002",
						ws.String(),
						"alice",
						"compliance.verify",
						"urn:evidence:b2",
						"allow",
						[]byte(`{}`),
						chained2.PrevHash,
						chained2.ChainHash,
						now.Add(time.Second),
					},
				},
			}, nil
		},
	}
	r.db = &stubPool{tx: chronoTx}
	chrono, err := r.ListAuditChronological(ctx, ws)
	if err != nil {
		t.Fatalf("ListAuditChronological failed: %v", err)
	}
	if n, err := domain.VerifyAuditChain(ws, chrono); err != nil || n != 2 {
		t.Fatalf("expected VerifyAuditChain=2, got n=%d err=%v", n, err)
	}
}
