package adapter

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/DRAG0NM/Intermind/services/control-plane/modules/database/internal/domain"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

type stubRow struct {
	scanFn func(dest ...any) error
}

func (r stubRow) Scan(dest ...any) error { return r.scanFn(dest...) }

type stubRows struct {
	idx  int
	data [][]any
}

func (r *stubRows) Close()                                       {}
func (r *stubRows) Err() error                                   { return nil }
func (r *stubRows) CommandTag() pgconn.CommandTag                { return pgconn.CommandTag{} }
func (r *stubRows) FieldDescriptions() []pgconn.FieldDescription { return nil }
func (r *stubRows) RawValues() [][]byte                          { return nil }
func (r *stubRows) Conn() *pgx.Conn                              { return nil }
func (r *stubRows) Values() ([]any, error)                       { return r.data[r.idx-1], nil }
func (r *stubRows) Next() bool {
	if r.idx >= len(r.data) {
		return false
	}
	r.idx++
	return true
}
func (r *stubRows) Scan(dest ...any) error {
	row := r.data[r.idx-1]
	for i := range dest {
		switch d := dest[i].(type) {
		case *int64:
			*d = row[i].(int64)
		case *string:
			*d = row[i].(string)
		default:
			return errors.New("unsupported dest type")
		}
	}
	return nil
}

type stubTx struct {
	execs      []string
	queries    []string
	rows       pgx.Rows
	rowQueue   []pgx.Row
	committed  bool
	rolledBack bool
}

func (t *stubTx) Exec(_ context.Context, sql string, _ ...any) error {
	t.execs = append(t.execs, sql)
	return nil
}
func (t *stubTx) Query(_ context.Context, sql string, _ ...any) (pgx.Rows, error) {
	t.queries = append(t.queries, sql)
	return t.rows, nil
}
func (t *stubTx) QueryRow(_ context.Context, sql string, _ ...any) pgx.Row {
	t.queries = append(t.queries, sql)
	row := t.rowQueue[0]
	t.rowQueue = t.rowQueue[1:]
	return row
}
func (t *stubTx) Commit(_ context.Context) error {
	t.committed = true
	return nil
}
func (t *stubTx) Rollback(_ context.Context) error {
	t.rolledBack = true
	return nil
}

type stubPool struct {
	tx     *stubTx
	txOpts pgx.TxOptions
	begins int
}

func (p *stubPool) BeginTx(_ context.Context, opts pgx.TxOptions) (pgReadOnlyTx, error) {
	p.begins++
	p.txOpts = opts
	return p.tx, nil
}

func TestPGReadOnlyInspectorRejectsArbitraryAndGUCEscapeSQLBeforeTx(t *testing.T) {
	pool := &stubPool{tx: &stubTx{}}
	insp := &PGReadOnlyInspector{db: pool}

	blocked := []string{
		"SELECT action FROM cp.audit_logs WHERE (SELECT set_config('app.current_workspace_id', '00000000-0000-0000-0000-000000000000', true)) IS NOT NULL",
		"SELECT pid FROM pg_stat_activity",
		"SET ROLE postgres",
		"DELETE FROM users",
		"SELECT 1; DROP TABLE cp.workspaces",
		"SELECT pg_terminate_backend(1)",
		"SELECT pg_read_file('/etc/passwd')",
		"SELECT pg_sleep(10)",
		"SELECT * FROM dblink('dbname=postgres', 'SELECT 1') AS t(a int)",
	}
	for _, q := range blocked {
		if _, err := insp.InspectActiveQueries(context.Background(), q); !errors.Is(err, domain.ErrArbitrarySQLForbidden) {
			t.Errorf("expected ErrArbitrarySQLForbidden for %q, got %v", q, err)
		}
	}
	if pool.begins != 0 {
		t.Fatalf("expected 0 transactions opened for rejected SQL, got %d", pool.begins)
	}
}

func TestPGReadOnlyInspectorExecutesFixedTemplatesInReadOnlyTx(t *testing.T) {
	for _, tc := range []struct {
		template   string
		wantSubstr string
	}{
		{"", "FROM pg_stat_activity"},
		{"active_connections", "FROM pg_stat_activity"},
		{"pg_settings_summary", "FROM pg_settings"},
		{"replication_lag", "FROM pg_stat_replication"},
	} {
		tx := &stubTx{
			rows: &stubRows{
				data: [][]any{
					{int64(4242), "active", int64(125), "SELECT 1"},
				},
			},
		}
		pool := &stubPool{tx: tx}
		insp := &PGReadOnlyInspector{db: pool}

		queries, err := insp.InspectActiveQueries(context.Background(), tc.template)
		if err != nil {
			t.Fatalf("InspectActiveQueries(%q) failed: %v", tc.template, err)
		}
		if pool.txOpts.AccessMode != pgx.ReadOnly {
			t.Fatalf("expected pgx.ReadOnly access mode, got %v", pool.txOpts.AccessMode)
		}
		if len(tx.execs) != 1 || tx.execs[0] != "SET LOCAL statement_timeout = '3000ms'" {
			t.Fatalf("expected SET LOCAL statement_timeout = '3000ms', got %v", tx.execs)
		}
		if len(tx.queries) != 1 || !strings.Contains(tx.queries[0], tc.wantSubstr) {
			t.Fatalf("expected query containing %q, got %v", tc.wantSubstr, tx.queries)
		}
		if tx.committed || !tx.rolledBack {
			t.Fatalf("expected rollback-only tx, committed=%v rolledBack=%v", tx.committed, tx.rolledBack)
		}
		if len(queries) != 1 || queries[0].PID != 4242 || queries[0].DurationMS != 125 {
			t.Fatalf("unexpected active queries: %+v", queries)
		}
	}
}

func TestPGReadOnlyInspectorPoolStatsAndNilPool(t *testing.T) {
	nilInsp := NewPGReadOnlyInspector(nil)
	if _, err := nilInsp.InspectActiveQueries(context.Background(), ""); err == nil {
		t.Fatal("expected error for nil pool")
	}

	tx := &stubTx{
		rowQueue: []pgx.Row{
			stubRow{scanFn: func(dest ...any) error { *(dest[0].(*int)) = 100; return nil }},
			stubRow{scanFn: func(dest ...any) error {
				*(dest[0].(*int)) = 80
				*(dest[1].(*int)) = 15
				return nil
			}},
		},
	}
	pool := &stubPool{tx: tx}
	insp := &PGReadOnlyInspector{db: pool}

	inst, err := domain.NewDBInstance(
		"id-1", "ws_db_01", "urn:db:prod/pg/main", "main-pg",
		domain.EnginePostgres, "127.0.0.1", 5432, "app",
		"vault://kv/prod/db", 50, 0, 0, domain.StatusOnline, nil, 1, time.Now().UTC(),
	)
	if err != nil {
		t.Fatal(err)
	}
	stats, err := insp.InspectPoolStats(context.Background(), inst)
	if err != nil {
		t.Fatalf("InspectPoolStats failed: %v", err)
	}
	if pool.txOpts.AccessMode != pgx.ReadOnly || !tx.rolledBack || tx.committed {
		t.Fatalf("expected read-only rolled-back tx, opts=%+v rolledBack=%v committed=%v", pool.txOpts, tx.rolledBack, tx.committed)
	}
	if !strings.Contains(tx.execs[0], "statement_timeout = '3000ms'") {
		t.Fatalf("expected statement_timeout exec, got %v", tx.execs)
	}
	if stats.MaxConns != 100 || stats.ActiveConns != 80 || stats.IdleConns != 15 || stats.Health != "warning" || stats.Simulated {
		t.Fatalf("unexpected pool stats: %+v", stats)
	}
}
