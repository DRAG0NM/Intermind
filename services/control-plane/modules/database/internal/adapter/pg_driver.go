// Package adapter provides a read-only PostgreSQL diagnostic driver backed by a dedicated target pgxpool.
package adapter

import (
	"context"
	"errors"
	"fmt"

	"github.com/DRAG0NM/Intermind/services/control-plane/modules/database/internal/domain"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

const (
	sqlSetStatementTimeout = "SET LOCAL statement_timeout = '3000ms'"
	sqlMaxConnections      = "SELECT current_setting('max_connections')::int"
	sqlConnCounts          = "SELECT count(*) FILTER (WHERE state = 'active')::int, count(*) FILTER (WHERE state = 'idle')::int FROM pg_stat_activity"
	maxActiveQueryRows     = 200
)

type pgReadOnlyTx interface {
	Exec(ctx context.Context, sql string, arguments ...any) error
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
	Commit(ctx context.Context) error
	Rollback(ctx context.Context) error
}

type pgReadOnlyPool interface {
	BeginTx(ctx context.Context, txOptions pgx.TxOptions) (pgReadOnlyTx, error)
}

type pgxTxReadOnlyAdapter struct {
	tx pgx.Tx
}

func (a pgxTxReadOnlyAdapter) Exec(ctx context.Context, sql string, arguments ...any) error {
	_, err := a.tx.Exec(ctx, sql, arguments...)
	return err
}

func (a pgxTxReadOnlyAdapter) Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error) {
	return a.tx.Query(ctx, sql, args...)
}

func (a pgxTxReadOnlyAdapter) QueryRow(ctx context.Context, sql string, args ...any) pgx.Row {
	return a.tx.QueryRow(ctx, sql, args...)
}

func (a pgxTxReadOnlyAdapter) Commit(ctx context.Context) error   { return a.tx.Commit(ctx) }
func (a pgxTxReadOnlyAdapter) Rollback(ctx context.Context) error { return a.tx.Rollback(ctx) }

type pgxPoolReadOnlyAdapter struct {
	pool *pgxpool.Pool
}

func (a pgxPoolReadOnlyAdapter) BeginTx(ctx context.Context, txOptions pgx.TxOptions) (pgReadOnlyTx, error) {
	tx, err := a.pool.BeginTx(ctx, txOptions)
	if err != nil {
		return nil, err
	}
	return pgxTxReadOnlyAdapter{tx: tx}, nil
}

// PGReadOnlyInspector executes strictly predefined, server-owned read-only PostgreSQL
// diagnostic templates inside BEGIN TRANSACTION READ ONLY with SET LOCAL statement_timeout = '3000ms'.
// Arbitrary user-supplied SQL is NEVER executed.
type PGReadOnlyInspector struct {
	db pgReadOnlyPool
}

// NewPGReadOnlyInspector creates a PGReadOnlyInspector backed by a dedicated target pgxpool.
// Callers must NEVER pass the control-plane's own cp.* primary database pool.
func NewPGReadOnlyInspector(pool *pgxpool.Pool) *PGReadOnlyInspector {
	var db pgReadOnlyPool
	if pool != nil {
		db = pgxPoolReadOnlyAdapter{pool: pool}
	}
	return &PGReadOnlyInspector{db: db}
}

func (p *PGReadOnlyInspector) beginReadOnly(ctx context.Context) (pgReadOnlyTx, error) {
	if p == nil || p.db == nil {
		return nil, errors.New("postgres read-only inspector pool is nil")
	}
	tx, err := p.db.BeginTx(ctx, pgx.TxOptions{AccessMode: pgx.ReadOnly})
	if err != nil {
		return nil, fmt.Errorf("begin read-only transaction: %w", err)
	}
	if err := tx.Exec(ctx, sqlSetStatementTimeout); err != nil {
		_ = tx.Rollback(ctx)
		return nil, fmt.Errorf("set statement_timeout: %w", err)
	}
	return tx, nil
}

// InspectPoolStats queries max_connections and active/idle pg_stat_activity counts
// inside a read-only, timeout-bounded transaction against a dedicated target connection.
func (p *PGReadOnlyInspector) InspectPoolStats(ctx context.Context, inst domain.DBInstance) (domain.PoolStats, error) {
	tx, err := p.beginReadOnly(ctx)
	if err != nil {
		return domain.PoolStats{}, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	var maxConns int
	if err := tx.QueryRow(ctx, sqlMaxConnections).Scan(&maxConns); err != nil {
		return domain.PoolStats{}, fmt.Errorf("query max_connections: %w", err)
	}
	var activeConns, idleConns int
	if err := tx.QueryRow(ctx, sqlConnCounts).Scan(&activeConns, &idleConns); err != nil {
		return domain.PoolStats{}, fmt.Errorf("query pg_stat_activity connection counts: %w", err)
	}
	snapshot := inst
	snapshot.PoolMaxConns = maxConns
	snapshot.PoolActiveConns = activeConns
	snapshot.PoolIdleConns = idleConns
	stats := snapshot.ComputePoolStats()
	stats.Simulated = false
	return stats, nil
}

// InspectActiveQueries ONLY executes fixed, server-defined read-only diagnostic templates
// (active_connections, pg_settings_summary, replication_lag) inside BEGIN TRANSACTION READ ONLY
// with statement_timeout = '3000ms'. Any user-supplied arbitrary SQL is rejected with ErrArbitrarySQLForbidden.
func (p *PGReadOnlyInspector) InspectActiveQueries(ctx context.Context, templateName string) ([]domain.ActiveQuery, error) {
	tmpl, err := domain.ParseDiagnosticTemplate(templateName)
	if err != nil {
		return nil, err
	}
	fixedSQL, ok := domain.DiagnosticTemplateSQL(tmpl)
	if !ok {
		return nil, domain.ErrArbitrarySQLForbidden
	}

	tx, err := p.beginReadOnly(ctx)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	rows, err := tx.Query(ctx, fixedSQL)
	if err != nil {
		return nil, fmt.Errorf("execute diagnostic template %q: %w", tmpl, err)
	}
	defer rows.Close()

	out := make([]domain.ActiveQuery, 0)
	for rows.Next() && len(out) < maxActiveQueryRows {
		var q domain.ActiveQuery
		if err := rows.Scan(&q.PID, &q.State, &q.DurationMS, &q.Query); err != nil {
			return nil, fmt.Errorf("scan diagnostic template %q row: %w", tmpl, err)
		}
		out = append(out, q)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate diagnostic template %q rows: %w", tmpl, err)
	}
	return out, nil
}
