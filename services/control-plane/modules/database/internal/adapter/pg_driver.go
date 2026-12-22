// Package adapter provides a read-only PostgreSQL diagnostic driver backed by pgxpool.
package adapter

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/DRAG0NM/Intermind/services/control-plane/modules/database/internal/domain"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

const (
	sqlSetStatementTimeout = "SET LOCAL statement_timeout = '3000ms'"
	sqlMaxConnections      = "SELECT current_setting('max_connections')::int"
	sqlConnCounts          = "SELECT count(*) FILTER (WHERE state = 'active')::int, count(*) FILTER (WHERE state = 'idle')::int FROM pg_stat_activity"
	sqlDefaultActiveQuery  = "SELECT pid, COALESCE(state, ''), COALESCE((EXTRACT(EPOCH FROM (now() - query_start)) * 1000)::bigint, 0), COALESCE(query, '') FROM pg_stat_activity WHERE state = 'active' ORDER BY query_start ASC LIMIT 50"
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

// PGReadOnlyInspector executes strictly read-only PostgreSQL diagnostic queries inside
// BEGIN TRANSACTION READ ONLY with SET LOCAL statement_timeout = '3000ms'.
type PGReadOnlyInspector struct {
	db pgReadOnlyPool
}

// NewPGReadOnlyInspector creates a PGReadOnlyInspector backed by pool.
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
// inside a read-only, timeout-bounded transaction.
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
	return snapshot.ComputePoolStats(), nil
}

// InspectActiveQueries validates probeQuery with domain.ValidateReadOnlySQL and executes
// the read-only query inside BEGIN TRANSACTION READ ONLY with statement_timeout = 3000ms.
func (p *PGReadOnlyInspector) InspectActiveQueries(ctx context.Context, probeQuery string) ([]domain.ActiveQuery, error) {
	query := strings.TrimSpace(probeQuery)
	if query == "" {
		query = sqlDefaultActiveQuery
	} else {
		if err := domain.ValidateReadOnlySQL(query); err != nil {
			return nil, err
		}
	}

	tx, err := p.beginReadOnly(ctx)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	rows, err := tx.Query(ctx, query)
	if err != nil {
		return nil, fmt.Errorf("execute read-only diagnostic query: %w", err)
	}
	defer rows.Close()

	out := make([]domain.ActiveQuery, 0)
	for rows.Next() && len(out) < maxActiveQueryRows {
		if query == sqlDefaultActiveQuery {
			var q domain.ActiveQuery
			if err := rows.Scan(&q.PID, &q.State, &q.DurationMS, &q.Query); err != nil {
				return nil, fmt.Errorf("scan pg_stat_activity row: %w", err)
			}
			out = append(out, q)
			continue
		}
		vals, err := rows.Values()
		if err != nil {
			return nil, fmt.Errorf("read diagnostic query values: %w", err)
		}
		q := domain.ActiveQuery{State: "active", Query: fmt.Sprint(vals)}
		if len(vals) >= 1 {
			if pid, ok := asInt64(vals[0]); ok {
				q.PID = pid
			}
		}
		if len(vals) >= 2 {
			q.State = fmt.Sprint(vals[1])
		}
		if len(vals) >= 3 {
			if dur, ok := asInt64(vals[2]); ok {
				q.DurationMS = dur
			} else {
				q.Query = fmt.Sprint(vals[2])
			}
		}
		if len(vals) >= 4 {
			q.Query = fmt.Sprint(vals[3])
		}
		out = append(out, q)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate diagnostic query rows: %w", err)
	}
	return out, nil
}

func asInt64(v any) (int64, bool) {
	switch n := v.(type) {
	case int64:
		return n, true
	case int32:
		return int64(n), true
	case int:
		return int64(n), true
	default:
		return 0, false
	}
}
