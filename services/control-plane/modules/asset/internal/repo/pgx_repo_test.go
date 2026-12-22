package repo

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/DRAG0NM/Intermind/services/control-plane/modules/asset/internal/domain"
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
		case *int64:
			*d = row[i].(int64)
		case *[]byte:
			*d = row[i].([]byte)
		case *time.Time:
			*d = row[i].(time.Time)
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

func TestPGXHostRepositoryNilPoolAndWorkspaceUUIDGuard(t *testing.T) {
	ctx := context.Background()
	nilRepo := NewPGXRepository(nil)
	validWS := contracts.WorkspaceID("11111111-1111-1111-1111-111111111111")

	if _, err := nilRepo.GetByURN(ctx, validWS, "urn:host:prod/node/web-01"); err == nil {
		t.Fatal("expected nil pool error on GetByURN")
	}
	if _, err := nilRepo.ListByWorkspace(ctx, validWS); err == nil {
		t.Fatal("expected nil pool error on ListByWorkspace")
	}

	tx := &stubTx{}
	repo := &PGXHostRepository{db: &stubPool{tx: tx}}
	invalidWS := contracts.WorkspaceID("ws-not-a-uuid")
	if _, err := repo.GetByURN(ctx, invalidWS, "urn:host:prod/node/web-01"); err == nil {
		t.Fatal("expected UUID validation error on GetByURN")
	}
	if _, err := repo.BatchGetByURNs(ctx, invalidWS, []string{}); err == nil {
		t.Fatal("expected UUID validation error on BatchGetByURNs even with empty slice")
	}
	if _, err := repo.ListByWorkspace(ctx, invalidWS); err == nil {
		t.Fatal("expected UUID validation error on ListByWorkspace")
	}
	if len(tx.execCalls) != 0 {
		t.Fatalf("expected zero DB calls when UUID validation fails, got %d", len(tx.execCalls))
	}
}

func TestPGXHostRepositoryEnforcesRLSAndSQLContracts(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 22, 11, 0, 0, 0, time.UTC)
	ws := contracts.WorkspaceID("11111111-1111-1111-1111-111111111111")

	host, err := domain.NewManagedHost(
		"22222222-2222-2222-2222-222222222222",
		ws,
		"urn:host:prod-eu-west/node/app-01",
		"app-01",
		"10.20.0.10",
		"linux",
		"amd64",
		"vault://kv/prod/ssh/app-01",
		map[string]string{"env": "prod"},
		domain.HostOnline,
		1,
		now,
	)
	if err != nil {
		t.Fatal(err)
	}
	host = host.WithCluster("prod-eu-west", "eu-west-1")

	tx := &stubTx{}
	repo := &PGXHostRepository{db: &stubPool{tx: tx}}
	if err := repo.Upsert(ctx, host); err != nil {
		t.Fatalf("Upsert failed: %v", err)
	}
	if !tx.committed || len(tx.execCalls) != 2 {
		t.Fatalf("expected committed tx with 2 exec calls (set_config + upsert), committed=%v calls=%d", tx.committed, len(tx.execCalls))
	}
	if !strings.Contains(tx.execCalls[0].sql, "app.current_workspace_id") || tx.execCalls[0].args[0] != ws.String() {
		t.Fatalf("expected RLS set_config first with ws=%s, got %+v", ws, tx.execCalls[0])
	}
	if !strings.Contains(tx.execCalls[1].sql, "cp.managed_hosts") || !strings.Contains(tx.execCalls[1].sql, "cluster_id") || !strings.Contains(tx.execCalls[1].sql, "region") {
		t.Fatalf("expected upsert SQL targeting cp.managed_hosts with cluster_id/region, got:\n%s", tx.execCalls[1].sql)
	}

	// ListByWorkspace returns scanned domain hosts with cluster_id & region preserved.
	listTx := &stubTx{
		queryFn: func(sql string, _ ...any) (pgx.Rows, error) {
			if !strings.Contains(sql, "cp.managed_hosts") {
				t.Fatalf("expected query targeting cp.managed_hosts, got:\n%s", sql)
			}
			return &stubPgRows{
				data: [][]any{
					{
						"22222222-2222-2222-2222-222222222222",
						ws.String(),
						"urn:host:prod-eu-west/node/app-01",
						"app-01",
						"10.20.0.10",
						"linux",
						"amd64",
						"vault://kv/prod/ssh/app-01",
						[]byte(`{"env":"prod"}`),
						"prod-eu-west",
						"eu-west-1",
						"online",
						int64(1),
						now,
					},
				},
			}, nil
		},
	}
	repo.db = &stubPool{tx: listTx}
	hosts, err := repo.ListByWorkspace(ctx, ws)
	if err != nil {
		t.Fatalf("ListByWorkspace failed: %v", err)
	}
	if !listTx.committed || len(hosts) != 1 || hosts[0].ClusterID != "prod-eu-west" || hosts[0].Region != "eu-west-1" {
		t.Fatalf("unexpected hosts: %+v", hosts)
	}

	// GetByURN maps pgx.ErrNoRows to domain.ErrHostNotFound.
	missTx := &stubTx{}
	repo.db = &stubPool{tx: missTx}
	if _, err := repo.GetByURN(ctx, ws, "urn:host:missing"); !errors.Is(err, domain.ErrHostNotFound) {
		t.Fatalf("expected domain.ErrHostNotFound, got %v", err)
	}
}
