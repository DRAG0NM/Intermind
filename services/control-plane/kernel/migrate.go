package kernel

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"path"
	"sort"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

const (
	sqlEnsureSchemaMigrationsTable = `
CREATE TABLE IF NOT EXISTS cp.schema_migrations (
	version    TEXT PRIMARY KEY,
	applied_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
ALTER TABLE cp.schema_migrations ENABLE ROW LEVEL SECURITY;
ALTER TABLE cp.schema_migrations FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS schema_migrations_cp_role_only ON cp.schema_migrations;
CREATE POLICY schema_migrations_cp_role_only ON cp.schema_migrations
	USING (current_user IN ('cp_role', 'cp_migrator', 'postgres'))
	WITH CHECK (current_user IN ('cp_role', 'cp_migrator', 'postgres'));
DO $$
BEGIN
	IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'cp_role') THEN
		GRANT SELECT, INSERT, UPDATE, DELETE ON cp.schema_migrations TO cp_role;
	END IF;
	IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'cp_migrator') THEN
		GRANT SELECT, INSERT, UPDATE, DELETE ON cp.schema_migrations TO cp_migrator;
	END IF;
END $$;`

	sqlCheckMigrationApplied = `SELECT EXISTS (SELECT 1 FROM cp.schema_migrations WHERE version = $1)`

	sqlRecordMigrationApplied = `
INSERT INTO cp.schema_migrations (version)
VALUES ($1)
ON CONFLICT (version) DO NOTHING`
)

type pgMigrateTx interface {
	Exec(ctx context.Context, sql string, arguments ...any) error
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
	Commit(ctx context.Context) error
	Rollback(ctx context.Context) error
}

type pgMigratePool interface {
	Exec(ctx context.Context, sql string, arguments ...any) error
	Begin(ctx context.Context) (pgMigrateTx, error)
}

type pgxMigratePoolAdapter struct {
	pool *pgxpool.Pool
}

type pgxMigrateTxAdapter struct {
	tx pgx.Tx
}

func (a pgxMigrateTxAdapter) Exec(ctx context.Context, sql string, arguments ...any) error {
	_, err := a.tx.Exec(ctx, sql, arguments...)
	return err
}

func (a pgxMigrateTxAdapter) QueryRow(ctx context.Context, sql string, args ...any) pgx.Row {
	return a.tx.QueryRow(ctx, sql, args...)
}

func (a pgxMigrateTxAdapter) Commit(ctx context.Context) error   { return a.tx.Commit(ctx) }
func (a pgxMigrateTxAdapter) Rollback(ctx context.Context) error { return a.tx.Rollback(ctx) }

func (a pgxMigratePoolAdapter) Exec(ctx context.Context, sql string, arguments ...any) error {
	_, err := a.pool.Exec(ctx, sql, arguments...)
	return err
}

func (a pgxMigratePoolAdapter) Begin(ctx context.Context) (pgMigrateTx, error) {
	tx, err := a.pool.Begin(ctx)
	if err != nil {
		return nil, err
	}
	return pgxMigrateTxAdapter{tx: tx}, nil
}

// ExtractGooseUpSQL extracts the `-- +goose Up` portion of a goose SQL migration,
// discarding everything from `-- +goose Down` onward and stripping goose directives.
func ExtractGooseUpSQL(raw string) string {
	lines := strings.Split(strings.ReplaceAll(raw, "\r\n", "\n"), "\n")
	out := make([]string, 0, len(lines))
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		lower := strings.ToLower(trimmed)
		if strings.HasPrefix(lower, "-- +goose down") {
			break
		}
		if strings.HasPrefix(lower, "-- +goose ") {
			continue
		}
		out = append(out, line)
	}
	return strings.TrimSpace(strings.Join(out, "\n"))
}

// RunMigrationsFromFS executes all `*.sql` goose Up migrations from fsys in sorted
// filename order idempotently, recording applied versions in cp.schema_migrations.
func RunMigrationsFromFS(ctx context.Context, pool *pgxpool.Pool, fsys fs.FS) (int, error) {
	if pool == nil {
		return 0, errors.New("migration pool is nil")
	}
	return runMigrationsWithDB(ctx, pgxMigratePoolAdapter{pool: pool}, fsys)
}

func runMigrationsWithDB(ctx context.Context, db pgMigratePool, fsys fs.FS) (int, error) {
	if db == nil {
		return 0, errors.New("migration db is nil")
	}
	if fsys == nil {
		return 0, errors.New("migration filesystem is nil")
	}

	entries, err := fs.ReadDir(fsys, ".")
	if err != nil {
		return 0, fmt.Errorf("read migrations directory: %w", err)
	}
	files := make([]string, 0, len(entries))
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		name := entry.Name()
		if strings.HasSuffix(strings.ToLower(name), ".sql") {
			files = append(files, name)
		}
	}
	sort.Strings(files)
	if len(files) == 0 {
		return 0, errors.New("no .sql migration files found")
	}

	if err := db.Exec(ctx, sqlEnsureSchemaMigrationsTable); err != nil {
		return 0, fmt.Errorf("ensure cp.schema_migrations table: %w", err)
	}

	applied := 0
	for _, name := range files {
		rawBytes, err := fs.ReadFile(fsys, path.Clean(name))
		if err != nil {
			return applied, fmt.Errorf("read migration %q: %w", name, err)
		}
		upSQL := ExtractGooseUpSQL(string(rawBytes))
		if upSQL == "" {
			continue
		}

		tx, err := db.Begin(ctx)
		if err != nil {
			return applied, fmt.Errorf("begin migration tx for %q: %w", name, err)
		}

		var alreadyApplied bool
		if err := tx.QueryRow(ctx, sqlCheckMigrationApplied, name).Scan(&alreadyApplied); err != nil {
			_ = tx.Rollback(ctx)
			return applied, fmt.Errorf("check migration status for %q: %w", name, err)
		}
		if alreadyApplied {
			_ = tx.Rollback(ctx)
			continue
		}

		if err := tx.Exec(ctx, upSQL); err != nil {
			_ = tx.Rollback(ctx)
			return applied, fmt.Errorf("execute migration %q: %w", name, err)
		}
		if err := tx.Exec(ctx, sqlRecordMigrationApplied, name); err != nil {
			_ = tx.Rollback(ctx)
			return applied, fmt.Errorf("record migration %q: %w", name, err)
		}
		if err := tx.Commit(ctx); err != nil {
			return applied, fmt.Errorf("commit migration %q: %w", name, err)
		}
		applied++
	}
	return applied, nil
}
