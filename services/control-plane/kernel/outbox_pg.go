package kernel

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/DRAG0NM/Intermind/services/control-plane/pkg/contracts"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

const (
	defaultOutboxBatchSize = 100
	defaultBaseBackoff     = 500 * time.Millisecond
	defaultMaxBackoff      = 30 * time.Second

	sqlAppendOutbox = `
INSERT INTO cp.outbox_events (
	id, workspace_id, event_type, subject, aggregate_urn, payload, created_at, next_retry_at
) VALUES (
	$1::uuid, $2::uuid, $3, $4, $5, $6::jsonb, $7, $8
)
ON CONFLICT DO NOTHING`

	sqlListPendingOutbox = `
SELECT
	id::text,
	workspace_id::text,
	event_type,
	subject,
	aggregate_urn,
	payload,
	created_at,
	published_at,
	attempts,
	COALESCE(last_error, ''),
	next_retry_at
FROM cp.outbox_events
WHERE published_at IS NULL
  AND next_retry_at <= now()
ORDER BY created_at ASC
LIMIT $1
FOR UPDATE SKIP LOCKED`

	sqlMarkPublishedOutbox = `
UPDATE cp.outbox_events
SET published_at = $2,
    last_error = NULL
WHERE id = $1::uuid
  AND published_at IS NULL`

	sqlMarkFailedOutbox = `
UPDATE cp.outbox_events
SET attempts = $2,
    last_error = $3,
    next_retry_at = $4
WHERE id = $1::uuid
  AND published_at IS NULL`

	sqlSelectAttemptsOutbox = `
SELECT attempts
FROM cp.outbox_events
WHERE id = $1::uuid
  AND published_at IS NULL
FOR UPDATE`

	sqlSetWorkspaceConfig = `SELECT set_config('app.current_workspace_id', $1, true)`
)

// Compile-time check that PgOutboxStore implements OutboxStore.
var _ OutboxStore = (*PgOutboxStore)(nil)

type pgOutboxTx interface {
	Exec(ctx context.Context, sql string, arguments ...any) error
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
	Commit(ctx context.Context) error
	Rollback(ctx context.Context) error
}

type pgOutboxPool interface {
	Begin(ctx context.Context) (pgOutboxTx, error)
	Exec(ctx context.Context, sql string, arguments ...any) error
}

type pgxPoolOutboxAdapter struct {
	pool *pgxpool.Pool
}

type pgxTxOutboxAdapter struct {
	tx pgx.Tx
}

func (a pgxTxOutboxAdapter) Exec(ctx context.Context, sql string, arguments ...any) error {
	_, err := a.tx.Exec(ctx, sql, arguments...)
	return err
}

func (a pgxTxOutboxAdapter) Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error) {
	return a.tx.Query(ctx, sql, args...)
}

func (a pgxTxOutboxAdapter) QueryRow(ctx context.Context, sql string, args ...any) pgx.Row {
	return a.tx.QueryRow(ctx, sql, args...)
}

func (a pgxTxOutboxAdapter) Commit(ctx context.Context) error   { return a.tx.Commit(ctx) }
func (a pgxTxOutboxAdapter) Rollback(ctx context.Context) error { return a.tx.Rollback(ctx) }

func (a pgxPoolOutboxAdapter) Begin(ctx context.Context) (pgOutboxTx, error) {
	tx, err := a.pool.Begin(ctx)
	if err != nil {
		return nil, err
	}
	return pgxTxOutboxAdapter{tx: tx}, nil
}

func (a pgxPoolOutboxAdapter) Exec(ctx context.Context, sql string, arguments ...any) error {
	_, err := a.pool.Exec(ctx, sql, arguments...)
	return err
}

// PgOutboxStore is a persistent PostgreSQL OutboxStore backed by cp.outbox_events.
type PgOutboxStore struct {
	db          pgOutboxPool
	baseBackoff time.Duration
	maxBackoff  time.Duration
	nowFn       func() time.Time
}

// NewPgOutboxStore constructs a PgOutboxStore using the provided pgxpool.Pool.
func NewPgOutboxStore(pool *pgxpool.Pool) *PgOutboxStore {
	var db pgOutboxPool
	if pool != nil {
		db = pgxPoolOutboxAdapter{pool: pool}
	}
	return &PgOutboxStore{
		db:          db,
		baseBackoff: defaultBaseBackoff,
		maxBackoff:  defaultMaxBackoff,
		nowFn:       func() time.Time { return time.Now().UTC() },
	}
}

// WithBackoff configures the exponential retry backoff used by RecordFailure.
func (s *PgOutboxStore) WithBackoff(base, max time.Duration) *PgOutboxStore {
	if base > 0 {
		s.baseBackoff = base
	}
	if max > 0 {
		s.maxBackoff = max
	}
	return s
}

// WithClock overrides the clock used for defaults and RecordFailure scheduling.
func (s *PgOutboxStore) WithClock(nowFn func() time.Time) *PgOutboxStore {
	if nowFn != nil {
		s.nowFn = nowFn
	}
	return s
}

// ComputeRetryBackoff returns an exponential backoff duration capped at maxBackoff.
func ComputeRetryBackoff(attempts int, baseBackoff, maxBackoff time.Duration) time.Duration {
	if baseBackoff <= 0 {
		baseBackoff = defaultBaseBackoff
	}
	if maxBackoff <= 0 {
		maxBackoff = defaultMaxBackoff
	}
	if baseBackoff > maxBackoff {
		return maxBackoff
	}
	if attempts <= 1 {
		return baseBackoff
	}
	delay := baseBackoff
	for i := 1; i < attempts; i++ {
		if delay >= maxBackoff/2 {
			return maxBackoff
		}
		delay *= 2
	}
	if delay > maxBackoff {
		return maxBackoff
	}
	return delay
}

// Append inserts an outbox event idempotently inside a transaction scoped to the record workspace.
func (s *PgOutboxStore) Append(ctx context.Context, record OutboxRecord) error {
	if s == nil || s.db == nil {
		return errors.New("pg outbox store pool is nil")
	}
	if strings.TrimSpace(record.ID) == "" {
		return errors.New("outbox record id is required")
	}
	if err := record.WorkspaceID.Validate(); err != nil {
		return fmt.Errorf("invalid outbox workspace_id: %w", err)
	}
	createdAt := record.CreatedAt.UTC()
	if createdAt.IsZero() {
		createdAt = s.nowFn().UTC()
	}
	nextRetryAt := record.NextRetryAt.UTC()
	if nextRetryAt.IsZero() {
		nextRetryAt = createdAt
	}
	payload := record.Payload
	if len(payload) == 0 {
		payload = json.RawMessage(`{}`)
	}

	tx, err := s.db.Begin(ctx)
	if err != nil {
		return fmt.Errorf("begin outbox append tx: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	if err := tx.Exec(ctx, sqlSetWorkspaceConfig, record.WorkspaceID.String()); err != nil {
		return fmt.Errorf("set workspace context for outbox append: %w", err)
	}
	if err := tx.Exec(
		ctx,
		sqlAppendOutbox,
		record.ID,
		record.WorkspaceID.String(),
		record.EventType,
		record.Subject,
		record.AggregateURN,
		[]byte(payload),
		createdAt,
		nextRetryAt,
	); err != nil {
		return fmt.Errorf("insert outbox record %q: %w", record.ID, err)
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("commit outbox append tx: %w", err)
	}
	return nil
}

// ListUnpublished fetches up to limit eligible unpublished rows inside a transaction using
// FOR UPDATE SKIP LOCKED so concurrent relay workers never claim the same batch.
func (s *PgOutboxStore) ListUnpublished(ctx context.Context, _ time.Time, limit int) ([]OutboxRecord, error) {
	if s == nil || s.db == nil {
		return nil, errors.New("pg outbox store pool is nil")
	}
	if limit <= 0 {
		limit = defaultOutboxBatchSize
	}

	tx, err := s.db.Begin(ctx)
	if err != nil {
		return nil, fmt.Errorf("begin outbox poll tx: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	rows, err := tx.Query(ctx, sqlListPendingOutbox, limit)
	if err != nil {
		return nil, fmt.Errorf("query pending outbox events: %w", err)
	}
	defer rows.Close()

	records := make([]OutboxRecord, 0)
	for rows.Next() {
		var (
			rec      OutboxRecord
			wsRaw    string
			payloadB []byte
		)
		if err := rows.Scan(
			&rec.ID,
			&wsRaw,
			&rec.EventType,
			&rec.Subject,
			&rec.AggregateURN,
			&payloadB,
			&rec.CreatedAt,
			&rec.PublishedAt,
			&rec.Attempts,
			&rec.LastError,
			&rec.NextRetryAt,
		); err != nil {
			return nil, fmt.Errorf("scan outbox record: %w", err)
		}
		rec.WorkspaceID = contracts.WorkspaceID(wsRaw)
		rec.Payload = append(json.RawMessage(nil), payloadB...)
		records = append(records, rec)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate pending outbox rows: %w", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, fmt.Errorf("commit outbox poll tx: %w", err)
	}
	return records, nil
}

// MarkPublished marks an outbox event as published idempotently.
func (s *PgOutboxStore) MarkPublished(ctx context.Context, id string, publishedAt time.Time) error {
	if s == nil || s.db == nil {
		return errors.New("pg outbox store pool is nil")
	}
	if strings.TrimSpace(id) == "" {
		return errors.New("outbox record id is required")
	}
	ts := publishedAt.UTC()
	if ts.IsZero() {
		ts = s.nowFn().UTC()
	}
	if err := s.db.Exec(ctx, sqlMarkPublishedOutbox, id, ts); err != nil {
		return fmt.Errorf("mark outbox record %q published: %w", id, err)
	}
	return nil
}

// MarkFailed updates retry metadata for a failed delivery attempt.
func (s *PgOutboxStore) MarkFailed(ctx context.Context, id string, errMsg string, nextRetryAt time.Time, attempts int) error {
	if s == nil || s.db == nil {
		return errors.New("pg outbox store pool is nil")
	}
	if strings.TrimSpace(id) == "" {
		return errors.New("outbox record id is required")
	}
	if attempts < 0 {
		attempts = 0
	}
	next := nextRetryAt.UTC()
	if next.IsZero() {
		next = s.nowFn().UTC().Add(ComputeRetryBackoff(attempts, s.baseBackoff, s.maxBackoff))
	}
	if err := s.db.Exec(ctx, sqlMarkFailedOutbox, id, attempts, errMsg, next); err != nil {
		return fmt.Errorf("mark outbox record %q failed: %w", id, err)
	}
	return nil
}

// RecordFailure increments attempts, persists last_error, and schedules next_retry_at
// using exponential backoff inside a single transaction.
func (s *PgOutboxStore) RecordFailure(ctx context.Context, id string, errMsg string) (int, time.Time, error) {
	if s == nil || s.db == nil {
		return 0, time.Time{}, errors.New("pg outbox store pool is nil")
	}
	if strings.TrimSpace(id) == "" {
		return 0, time.Time{}, errors.New("outbox record id is required")
	}

	tx, err := s.db.Begin(ctx)
	if err != nil {
		return 0, time.Time{}, fmt.Errorf("begin outbox failure tx: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	var currentAttempts int
	if err := tx.QueryRow(ctx, sqlSelectAttemptsOutbox, id).Scan(&currentAttempts); err != nil {
		return 0, time.Time{}, fmt.Errorf("load attempts for outbox record %q: %w", id, err)
	}
	nextAttempts := currentAttempts + 1
	nextRetryAt := s.nowFn().UTC().Add(ComputeRetryBackoff(nextAttempts, s.baseBackoff, s.maxBackoff))

	if err := tx.Exec(ctx, sqlMarkFailedOutbox, id, nextAttempts, errMsg, nextRetryAt); err != nil {
		return 0, time.Time{}, fmt.Errorf("record failure for outbox record %q: %w", id, err)
	}
	if err := tx.Commit(ctx); err != nil {
		return 0, time.Time{}, fmt.Errorf("commit outbox failure tx: %w", err)
	}
	return nextAttempts, nextRetryAt, nil
}
