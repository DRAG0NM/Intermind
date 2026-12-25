package kernel

import (
	"context"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/jackc/pgx/v5"
)

type stubMigrateTx struct {
	pool      *stubMigratePool
	execSQLs  []string
	committed bool
}

func (t *stubMigrateTx) Exec(_ context.Context, sql string, args ...any) error {
	t.execSQLs = append(t.execSQLs, sql)
	if strings.Contains(sql, "INSERT INTO cp.schema_migrations") && len(args) == 1 {
		t.pool.applied[args[0].(string)] = true
	} else {
		t.pool.executedSQLs = append(t.pool.executedSQLs, sql)
	}
	return nil
}

func (t *stubMigrateTx) QueryRow(_ context.Context, _ string, args ...any) pgx.Row {
	version := args[0].(string)
	exists := t.pool.applied[version]
	return stubPgRow{scanFn: func(dest ...any) error {
		*(dest[0].(*bool)) = exists
		return nil
	}}
}

func (t *stubMigrateTx) Commit(_ context.Context) error   { t.committed = true; return nil }
func (t *stubMigrateTx) Rollback(_ context.Context) error { return nil }

type stubMigratePool struct {
	applied      map[string]bool
	ensuredTable bool
	executedSQLs []string
}

func (p *stubMigratePool) Exec(_ context.Context, sql string, _ ...any) error {
	if strings.Contains(sql, "CREATE TABLE IF NOT EXISTS cp.schema_migrations") {
		p.ensuredTable = true
	}
	return nil
}

func (p *stubMigratePool) Begin(_ context.Context) (pgMigrateTx, error) {
	return &stubMigrateTx{pool: p}, nil
}

func TestExtractGooseUpSQL(t *testing.T) {
	raw := `-- +goose Up
-- +goose StatementBegin
CREATE TABLE IF NOT EXISTS cp.test_tbl (id INT);
-- +goose StatementEnd
-- +goose Down
DROP TABLE IF EXISTS cp.test_tbl;
`
	got := ExtractGooseUpSQL(raw)
	if strings.Contains(got, "DROP TABLE") || strings.Contains(got, "+goose") {
		t.Fatalf("expected Down section and goose directives stripped, got:\n%s", got)
	}
	if !strings.Contains(got, "CREATE TABLE IF NOT EXISTS cp.test_tbl") {
		t.Fatalf("expected Up SQL preserved, got:\n%s", got)
	}
}

func TestRunMigrationsWithDBSortedAndIdempotent(t *testing.T) {
	fsys := fstest.MapFS{
		"00002_second.sql": &fstest.MapFile{
			Data: []byte("-- +goose Up\nCREATE TABLE cp.b (id INT);\n-- +goose Down\nDROP TABLE cp.b;\n"),
		},
		"00001_first.sql": &fstest.MapFile{
			Data: []byte("-- +goose Up\nCREATE TABLE cp.a (id INT);\n-- +goose Down\nDROP TABLE cp.a;\n"),
		},
		"README.md": &fstest.MapFile{
			Data: []byte("ignore non-sql files"),
		},
	}

	pool := &stubMigratePool{applied: make(map[string]bool)}
	n, err := runMigrationsWithDB(context.Background(), pool, fsys)
	if err != nil {
		t.Fatalf("first run failed: %v", err)
	}
	if !pool.ensuredTable || n != 2 {
		t.Fatalf("expected ensuredTable=true and applied=2, got ensured=%v applied=%d", pool.ensuredTable, n)
	}
	if len(pool.executedSQLs) != 2 || !strings.Contains(pool.executedSQLs[0], "cp.a") || !strings.Contains(pool.executedSQLs[1], "cp.b") {
		t.Fatalf("expected sorted execution [cp.a, cp.b], got %v", pool.executedSQLs)
	}

	// Second run is idempotent (0 newly applied).
	n2, err := runMigrationsWithDB(context.Background(), pool, fsys)
	if err != nil {
		t.Fatalf("second run failed: %v", err)
	}
	if n2 != 0 {
		t.Fatalf("expected 0 newly applied on idempotent re-run, got %d", n2)
	}
}
