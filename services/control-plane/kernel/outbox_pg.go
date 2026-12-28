package kernel

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/DRAG0NM/Intermind/services/control-plane/pkg/contracts"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

const (
	defaultOutboxBatchSize      = 100
	defaultDiscoveryPageSize    = 100
	maxDiscoveryWorkspacesCap   = 10000
	defaultMaxTrackedWorkspaces = 4096
	defaultMaxTrackedRecords    = 16384
	defaultBaseBackoff          = 500 * time.Millisecond
	defaultMaxBackoff           = 30 * time.Second
	defaultClaimLease           = 30 * time.Second

	sqlAppendOutbox = `
INSERT INTO cp.outbox_events (
	id, workspace_id, event_type, subject, aggregate_urn, payload, created_at, next_retry_at
) VALUES (
	$1::uuid, $2::uuid, $3, $4, $5, $6::jsonb, $7, $8
)
ON CONFLICT DO NOTHING`

	// Two-phase atomic claim lease under transaction-local RLS (SET LOCAL app.current_workspace_id).
	// Concurrent relay workers use FOR UPDATE SKIP LOCKED and lease ownership so no row is double-published.
	sqlClaimPendingOutbox = `
WITH claimed AS (
	SELECT id, created_at
	FROM cp.outbox_events
	WHERE published_at IS NULL
	  AND next_retry_at <= NOW()
	  AND (claim_expires_at IS NULL OR claim_expires_at <= NOW())
	ORDER BY created_at ASC
	LIMIT $1
	FOR UPDATE SKIP LOCKED
)
UPDATE cp.outbox_events o
SET claim_owner      = $2,
    claim_expires_at = NOW() + make_interval(secs => $3),
    attempt_count    = o.attempt_count + 1,
    attempts         = o.attempts + 1
FROM claimed c
WHERE o.id = c.id
  AND o.created_at = c.created_at
RETURNING
	o.id::text,
	o.workspace_id::text,
	o.event_type,
	o.subject,
	o.aggregate_urn,
	o.payload,
	o.created_at,
	o.published_at,
	o.attempt_count,
	COALESCE(o.last_error, ''),
	o.next_retry_at,
	COALESCE(o.claim_owner, ''),
	o.claim_expires_at`

	sqlMarkPublishedOutbox = `
UPDATE cp.outbox_events
SET published_at     = $2,
    last_error       = NULL,
    claim_owner      = NULL,
    claim_expires_at = NULL
WHERE id = $1::uuid
  AND published_at IS NULL
  AND (claim_owner = $3 OR claim_owner IS NULL)`

	sqlMarkFailedOutbox = `
UPDATE cp.outbox_events
SET attempts         = $2,
    attempt_count    = GREATEST(attempt_count, $2),
    last_error       = $3,
    next_retry_at    = $4,
    claim_owner      = NULL,
    claim_expires_at = NULL
WHERE id = $1::uuid
  AND published_at IS NULL
  AND (claim_owner = $5 OR claim_owner IS NULL)`

	sqlSelectAttemptsOutbox = `
SELECT GREATEST(attempts, attempt_count)
FROM cp.outbox_events
WHERE id = $1::uuid
  AND published_at IS NULL
FOR UPDATE`

	sqlSetWorkspaceConfig = `SELECT set_config('app.current_workspace_id', $1, true)`

	sqlListPendingOutboxWorkspacesAfter = `SELECT workspace_id::text, updated_at FROM cp.list_pending_outbox_workspaces_after($1, $2, $3)`

	sqlUpsertPendingOutboxWorkspace = `
INSERT INTO cp.outbox_pending_workspaces (workspace_id, updated_at)
VALUES ($1::uuid, NOW())
ON CONFLICT (workspace_id) DO UPDATE SET updated_at = NOW()`

	sqlCleanupPendingOutboxWorkspace = `
DELETE FROM cp.outbox_pending_workspaces
WHERE workspace_id = $1::uuid
  AND NOT EXISTS (
      SELECT 1 FROM cp.outbox_events
      WHERE workspace_id = $1::uuid
        AND published_at IS NULL
  )`
)

// Compile-time check that PgOutboxStore implements OutboxStore.
var _ OutboxStore = (*PgOutboxStore)(nil)

type pgOutboxTx interface {
	Exec(ctx context.Context, sql string, arguments ...any) (int64, error)
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
	Commit(ctx context.Context) error
	Rollback(ctx context.Context) error
}

type pgOutboxPool interface {
	Begin(ctx context.Context) (pgOutboxTx, error)
}

type pgxPoolOutboxAdapter struct {
	pool *pgxpool.Pool
}

type pgxTxOutboxAdapter struct {
	tx pgx.Tx
}

func (a pgxTxOutboxAdapter) Exec(ctx context.Context, sql string, arguments ...any) (int64, error) {
	tag, err := a.tx.Exec(ctx, sql, arguments...)
	return tag.RowsAffected(), err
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

// PgOutboxStore is a persistent PostgreSQL OutboxStore backed by cp.outbox_events.
// Every query runs inside a transaction with SET LOCAL app.current_workspace_id
// so least-privilege cp_role (NOBYPASSRLS) relays safely with two-phase claim leases.
type PgOutboxStore struct {
	db            pgOutboxPool
	owner         string
	leaseDuration time.Duration
	baseBackoff   time.Duration
	maxBackoff    time.Duration
	nowFn         func() time.Time

	mu                       sync.RWMutex
	workspaces               map[contracts.WorkspaceID]struct{}
	workspaceOrder           []contracts.WorkspaceID
	recordWS                 map[string]contracts.WorkspaceID
	recordWSOrder            []string
	maxTrackedWorkspaces     int
	maxTrackedRecords        int
	maxDiscoveryCap          int
	discoveryCursorUpdatedAt *time.Time
	discoveryCursorWS        string
}

func newRelayOwnerID() string {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return fmt.Sprintf("relay-%d", time.Now().UTC().UnixNano())
	}
	return "relay-" + hex.EncodeToString(b[:])
}

// NewPgOutboxStore constructs a PgOutboxStore using the provided pgxpool.Pool.
func NewPgOutboxStore(pool *pgxpool.Pool, workspaces ...contracts.WorkspaceID) *PgOutboxStore {
	var db pgOutboxPool
	if pool != nil {
		db = pgxPoolOutboxAdapter{pool: pool}
	}
	s := &PgOutboxStore{
		db:            db,
		owner:         newRelayOwnerID(),
		leaseDuration: defaultClaimLease,
		baseBackoff:   defaultBaseBackoff,
		maxBackoff:    defaultMaxBackoff,
		nowFn:                func() time.Time { return time.Now().UTC() },
		workspaces:           make(map[contracts.WorkspaceID]struct{}),
		recordWS:             make(map[string]contracts.WorkspaceID),
		maxTrackedWorkspaces: defaultMaxTrackedWorkspaces,
		maxTrackedRecords:    defaultMaxTrackedRecords,
		maxDiscoveryCap:      maxDiscoveryWorkspacesCap,
	}
	s.WithWorkspaces(workspaces...)
	return s
}

// WithOwner configures the relay worker identity stored in claim_owner.
func (s *PgOutboxStore) WithOwner(owner string) *PgOutboxStore {
	if trimmed := strings.TrimSpace(owner); trimmed != "" {
		s.owner = trimmed
	}
	return s
}

// WithLeaseDuration configures the claim lease TTL for in-flight relay deliveries.
func (s *PgOutboxStore) WithLeaseDuration(d time.Duration) *PgOutboxStore {
	if d > 0 {
		s.leaseDuration = d
	}
	return s
}

func (s *PgOutboxStore) addWorkspaceLocked(ws contracts.WorkspaceID) {
	if s.workspaces == nil {
		s.workspaces = make(map[contracts.WorkspaceID]struct{})
	}
	if _, exists := s.workspaces[ws]; exists {
		return
	}
	capLimit := s.maxTrackedWorkspaces
	if capLimit <= 0 {
		capLimit = defaultMaxTrackedWorkspaces
	}
	for len(s.workspaces) >= capLimit && len(s.workspaceOrder) > 0 {
		oldest := s.workspaceOrder[0]
		s.workspaceOrder[0] = ""
		s.workspaceOrder = s.workspaceOrder[1:]
		delete(s.workspaces, oldest)
	}
	if len(s.workspaces) >= capLimit {
		for oldest := range s.workspaces {
			delete(s.workspaces, oldest)
			break
		}
	}
	s.workspaces[ws] = struct{}{}
	s.workspaceOrder = append(s.workspaceOrder, ws)
}

func (s *PgOutboxStore) pruneRecordWSOrderLocked() {
	if len(s.recordWSOrder) <= len(s.recordWS)*2 {
		return
	}
	kept := s.recordWSOrder[:0]
	for _, id := range s.recordWSOrder {
		if _, ok := s.recordWS[id]; ok {
			kept = append(kept, id)
		}
	}
	s.recordWSOrder = kept
}

func (s *PgOutboxStore) addRecordWSLocked(id string, ws contracts.WorkspaceID) {
	if s.recordWS == nil {
		s.recordWS = make(map[string]contracts.WorkspaceID)
	}
	if _, exists := s.recordWS[id]; exists {
		s.recordWS[id] = ws
		return
	}
	capLimit := s.maxTrackedRecords
	if capLimit <= 0 {
		capLimit = defaultMaxTrackedRecords
	}
	for len(s.recordWS) >= capLimit && len(s.recordWSOrder) > 0 {
		oldest := s.recordWSOrder[0]
		s.recordWSOrder[0] = ""
		s.recordWSOrder = s.recordWSOrder[1:]
		delete(s.recordWS, oldest)
	}
	if len(s.recordWS) >= capLimit {
		for oldest := range s.recordWS {
			delete(s.recordWS, oldest)
			break
		}
	}
	s.recordWS[id] = ws
	s.recordWSOrder = append(s.recordWSOrder, id)
}

func (s *PgOutboxStore) deleteRecordWSLocked(id string) {
	if s.recordWS == nil {
		return
	}
	delete(s.recordWS, id)
	s.pruneRecordWSOrderLocked()
}

// WithWorkspaces registers workspace IDs that this relay polls under FORCE RLS.
func (s *PgOutboxStore) WithWorkspaces(workspaces ...contracts.WorkspaceID) *PgOutboxStore {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, ws := range workspaces {
		if err := ws.ValidateUUID(); err == nil {
			s.addWorkspaceLocked(ws)
		}
	}
	return s
}

// RegisterWorkspace adds a workspace UUID to the store's RLS polling set.
func (s *PgOutboxStore) RegisterWorkspace(ws contracts.WorkspaceID) {
	s.WithWorkspaces(ws)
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

// WithMaxDiscoveryCap configures the maximum number of pending workspaces scanned
// per discovery poll cycle before saving the resumable fairness cursor.
func (s *PgOutboxStore) WithMaxDiscoveryCap(maxCap int) *PgOutboxStore {
	s.mu.Lock()
	defer s.mu.Unlock()
	if maxCap > 0 {
		if maxCap > maxDiscoveryWorkspacesCap {
			maxCap = maxDiscoveryWorkspacesCap
		}
		s.maxDiscoveryCap = maxCap
	}
	return s
}

func (s *PgOutboxStore) effectiveMaxDiscoveryCap() int {
	s.mu.RLock()
	capVal := s.maxDiscoveryCap
	s.mu.RUnlock()
	if capVal <= 0 || capVal > maxDiscoveryWorkspacesCap {
		return maxDiscoveryWorkspacesCap
	}
	return capVal
}

func (s *PgOutboxStore) effectiveOwner() string {
	if strings.TrimSpace(s.owner) == "" {
		return "relay-default"
	}
	return s.owner
}

func (s *PgOutboxStore) effectiveLeaseSeconds() int {
	secs := int(s.leaseDuration / time.Second)
	if secs < 1 {
		secs = int(defaultClaimLease / time.Second)
	}
	return secs
}

func (s *PgOutboxStore) trackRecordWorkspace(id string, ws contracts.WorkspaceID) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := ws.ValidateUUID(); err == nil {
		s.addWorkspaceLocked(ws)
		s.addRecordWSLocked(id, ws)
	}
}

func (s *PgOutboxStore) resolveWorkspaceForRecord(ctx context.Context, id string) (contracts.WorkspaceID, error) {
	s.mu.RLock()
	ws, ok := s.recordWS[id]
	s.mu.RUnlock()
	if ok && ws.ValidateUUID() == nil {
		return ws, nil
	}
	if actor, hasActor := ActorFromContext(ctx); hasActor && actor.WorkspaceID.ValidateUUID() == nil {
		return actor.WorkspaceID, nil
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if len(s.workspaces) == 1 {
		for onlyWS := range s.workspaces {
			return onlyWS, nil
		}
	}
	return "", fmt.Errorf("missing workspace RLS context for outbox record %q", id)
}

func (s *PgOutboxStore) listTargetWorkspaces(ctx context.Context) []contracts.WorkspaceID {
	seen := make(map[contracts.WorkspaceID]struct{})
	s.mu.RLock()
	for ws := range s.workspaces {
		seen[ws] = struct{}{}
	}
	s.mu.RUnlock()
	if actor, ok := ActorFromContext(ctx); ok && actor.WorkspaceID.ValidateUUID() == nil {
		seen[actor.WorkspaceID] = struct{}{}
	}
	out := make([]contracts.WorkspaceID, 0, len(seen))
	for ws := range seen {
		out = append(out, ws)
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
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
	if err := record.WorkspaceID.ValidateUUID(); err != nil {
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

	if _, err := tx.Exec(ctx, sqlSetWorkspaceConfig, record.WorkspaceID.String()); err != nil {
		return fmt.Errorf("set workspace context for outbox append: %w", err)
	}
	rowsAffected, err := tx.Exec(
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
	)
	if err != nil {
		return fmt.Errorf("insert outbox record %q: %w", record.ID, err)
	}
	if rowsAffected > 0 {
		if _, err := tx.Exec(ctx, sqlUpsertPendingOutboxWorkspace, record.WorkspaceID.String()); err != nil {
			return fmt.Errorf("register pending outbox workspace %q: %w", record.WorkspaceID, err)
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("commit outbox append tx: %w", err)
	}
	s.trackRecordWorkspace(record.ID, record.WorkspaceID)
	return nil
}

// ClaimBatch atomically claims up to limit unpublished rows for a single workspace
// under SET LOCAL app.current_workspace_id using FOR UPDATE SKIP LOCKED + lease ownership.
func (s *PgOutboxStore) ClaimBatch(
	ctx context.Context,
	ws contracts.WorkspaceID,
	owner string,
	limit int,
	leaseSeconds int,
) ([]OutboxRecord, error) {
	if s == nil || s.db == nil {
		return nil, errors.New("pg outbox store pool is nil")
	}
	if err := ws.ValidateUUID(); err != nil {
		return nil, fmt.Errorf("invalid claim workspace_id: %w", err)
	}
	if strings.TrimSpace(owner) == "" {
		owner = s.effectiveOwner()
	}
	if limit <= 0 {
		limit = defaultOutboxBatchSize
	}
	if leaseSeconds <= 0 {
		leaseSeconds = s.effectiveLeaseSeconds()
	}

	tx, err := s.db.Begin(ctx)
	if err != nil {
		return nil, fmt.Errorf("begin outbox claim tx: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	if _, err := tx.Exec(ctx, sqlSetWorkspaceConfig, ws.String()); err != nil {
		return nil, fmt.Errorf("set workspace context for outbox claim: %w", err)
	}

	rows, err := tx.Query(ctx, sqlClaimPendingOutbox, limit, owner, leaseSeconds)
	if err != nil {
		return nil, fmt.Errorf("claim pending outbox events: %w", err)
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
			&rec.AttemptCount,
			&rec.LastError,
			&rec.NextRetryAt,
			&rec.ClaimOwner,
			&rec.ClaimExpiresAt,
		); err != nil {
			return nil, fmt.Errorf("scan claimed outbox record: %w", err)
		}
		rec.WorkspaceID = contracts.WorkspaceID(wsRaw)
		rec.Attempts = rec.AttemptCount
		rec.Payload = append(json.RawMessage(nil), payloadB...)
		records = append(records, rec)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate claimed outbox rows: %w", err)
	}
	if len(records) == 0 {
		if _, err := tx.Exec(ctx, sqlCleanupPendingOutboxWorkspace, ws.String()); err != nil {
			return nil, fmt.Errorf("cleanup drained pending outbox workspace %q: %w", ws, err)
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, fmt.Errorf("commit outbox claim tx: %w", err)
	}
	for _, rec := range records {
		s.trackRecordWorkspace(rec.ID, rec.WorkspaceID)
	}
	return records, nil
}

// DiscoverPendingWorkspaces keyset-paginates through cp.list_pending_outbox_workspaces_after
// in pages of 100 (up to maxWorkspaces, capped at maxDiscoveryCap / 10,000) so 100+ stale pointers
// in cp.outbox_pending_workspaces can never starve newly appended workspaces under cp_role (H3-04).
// When a poll hits maxWorkspaces before draining all pages, it saves a resumable fairness cursor
// so the next poll continues past the cap; once a page returns fewer than pageSize rows, the
// cursor resets to the beginning (M4-03).
func (s *PgOutboxStore) DiscoverPendingWorkspaces(ctx context.Context, limit int) ([]contracts.WorkspaceID, error) {
	if s == nil || s.db == nil {
		return nil, errors.New("pg outbox store pool is nil")
	}
	effectiveCap := s.effectiveMaxDiscoveryCap()
	maxWorkspaces := limit
	if maxWorkspaces <= 0 || maxWorkspaces > effectiveCap {
		maxWorkspaces = effectiveCap
	}

	tx, err := s.db.Begin(ctx)
	if err != nil {
		return nil, fmt.Errorf("begin outbox workspace discovery tx: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	discovered := make([]contracts.WorkspaceID, 0)
	seen := make(map[contracts.WorkspaceID]struct{})
	var (
		cursorUpdatedAt   any
		cursorWorkspaceID any
		lastUpdatedAt     time.Time
		lastWorkspaceID   string
		drained           bool
	)
	s.mu.RLock()
	if s.discoveryCursorUpdatedAt != nil && s.discoveryCursorWS != "" {
		cursorUpdatedAt = *s.discoveryCursorUpdatedAt
		cursorWorkspaceID = s.discoveryCursorWS
	}
	s.mu.RUnlock()

	for len(discovered) < maxWorkspaces {
		pageSize := defaultDiscoveryPageSize
		if rem := maxWorkspaces - len(discovered); rem < pageSize {
			pageSize = rem
		}

		rows, err := tx.Query(ctx, sqlListPendingOutboxWorkspacesAfter, cursorUpdatedAt, cursorWorkspaceID, pageSize)
		if err != nil {
			return nil, fmt.Errorf("list pending outbox workspaces: %w", err)
		}

		pageCount := 0
		for rows.Next() {
			var (
				wsRaw     string
				updatedAt time.Time
			)
			if err := rows.Scan(&wsRaw, &updatedAt); err != nil {
				rows.Close()
				return nil, fmt.Errorf("scan pending outbox workspace_id: %w", err)
			}
			pageCount++
			wsTrimmed := strings.TrimSpace(wsRaw)
			lastUpdatedAt = updatedAt
			lastWorkspaceID = wsTrimmed
			ws := contracts.WorkspaceID(wsTrimmed)
			if err := ws.ValidateUUID(); err == nil {
				if _, dup := seen[ws]; !dup {
					seen[ws] = struct{}{}
					discovered = append(discovered, ws)
				}
			}
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return nil, fmt.Errorf("iterate pending outbox workspaces: %w", err)
		}
		rows.Close()

		if pageCount < pageSize || lastWorkspaceID == "" {
			drained = true
			break
		}
		cursorUpdatedAt = lastUpdatedAt
		cursorWorkspaceID = lastWorkspaceID
	}

	if err := tx.Commit(ctx); err != nil {
		return nil, fmt.Errorf("commit outbox workspace discovery tx: %w", err)
	}
	s.mu.Lock()
	if drained {
		s.discoveryCursorUpdatedAt = nil
		s.discoveryCursorWS = ""
	} else if lastWorkspaceID != "" {
		tsCopy := lastUpdatedAt
		s.discoveryCursorUpdatedAt = &tsCopy
		s.discoveryCursorWS = lastWorkspaceID
	}
	s.mu.Unlock()
	return discovered, nil
}

// ListUnpublished discovers pending workspaces from PostgreSQL (paginating up to maxDiscoveryCap
// workspaces per cycle with a resumable fairness cursor so stale pointers never starve newer
// workspaces), merges them with registered workspaces, and claims up to limit eligible unpublished
// rows using per-workspace RLS transactions and two-phase claim leases.
func (s *PgOutboxStore) ListUnpublished(ctx context.Context, _ time.Time, limit int) ([]OutboxRecord, error) {
	if s == nil || s.db == nil {
		return nil, errors.New("pg outbox store pool is nil")
	}
	if limit <= 0 {
		limit = defaultOutboxBatchSize
	}
	discovered, err := s.DiscoverPendingWorkspaces(ctx, s.effectiveMaxDiscoveryCap())
	if err != nil {
		return nil, err
	}
	targets := make([]contracts.WorkspaceID, 0, len(discovered))
	seen := make(map[contracts.WorkspaceID]struct{}, len(discovered))
	for _, ws := range discovered {
		if _, dup := seen[ws]; !dup {
			seen[ws] = struct{}{}
			targets = append(targets, ws)
		}
	}
	for _, ws := range s.listTargetWorkspaces(ctx) {
		if _, dup := seen[ws]; !dup {
			seen[ws] = struct{}{}
			targets = append(targets, ws)
		}
	}
	if len(targets) == 0 {
		return []OutboxRecord{}, nil
	}

	owner := s.effectiveOwner()
	leaseSecs := s.effectiveLeaseSeconds()
	out := make([]OutboxRecord, 0)
	remaining := limit
	for _, ws := range targets {
		if remaining <= 0 {
			break
		}
		batch, err := s.ClaimBatch(ctx, ws, owner, remaining, leaseSecs)
		if err != nil {
			return nil, err
		}
		out = append(out, batch...)
		remaining -= len(batch)
	}
	return out, nil
}

// MarkPublished marks a claimed outbox event as published under workspace RLS,
// verifying claim_owner and RowsAffected() == 1.
func (s *PgOutboxStore) MarkPublished(ctx context.Context, id string, publishedAt time.Time) error {
	if s == nil || s.db == nil {
		return errors.New("pg outbox store pool is nil")
	}
	if strings.TrimSpace(id) == "" {
		return errors.New("outbox record id is required")
	}
	ws, err := s.resolveWorkspaceForRecord(ctx, id)
	if err != nil {
		return err
	}
	ts := publishedAt.UTC()
	if ts.IsZero() {
		ts = s.nowFn().UTC()
	}

	tx, err := s.db.Begin(ctx)
	if err != nil {
		return fmt.Errorf("begin outbox publish tx: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	if _, err := tx.Exec(ctx, sqlSetWorkspaceConfig, ws.String()); err != nil {
		return fmt.Errorf("set workspace context for outbox publish: %w", err)
	}
	affected, err := tx.Exec(ctx, sqlMarkPublishedOutbox, id, ts, s.effectiveOwner())
	if err != nil {
		return fmt.Errorf("mark outbox record %q published: %w", id, err)
	}
	if affected != 1 {
		s.mu.Lock()
		s.deleteRecordWSLocked(id)
		s.mu.Unlock()
		return fmt.Errorf("%w: record %q affected %d rows", ErrOutboxClaimLost, id, affected)
	}
	if _, err := tx.Exec(ctx, sqlCleanupPendingOutboxWorkspace, ws.String()); err != nil {
		return fmt.Errorf("cleanup pending outbox workspace %q after publish: %w", ws, err)
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("commit outbox publish tx: %w", err)
	}
	s.mu.Lock()
	s.deleteRecordWSLocked(id)
	s.mu.Unlock()
	return nil
}

// MarkFailed updates retry metadata and releases the claim lease under workspace RLS.
func (s *PgOutboxStore) MarkFailed(ctx context.Context, id string, errMsg string, nextRetryAt time.Time, attempts int) error {
	if s == nil || s.db == nil {
		return errors.New("pg outbox store pool is nil")
	}
	if strings.TrimSpace(id) == "" {
		return errors.New("outbox record id is required")
	}
	ws, err := s.resolveWorkspaceForRecord(ctx, id)
	if err != nil {
		return err
	}
	if attempts < 0 {
		attempts = 0
	}
	next := nextRetryAt.UTC()
	if next.IsZero() {
		next = s.nowFn().UTC().Add(ComputeRetryBackoff(attempts, s.baseBackoff, s.maxBackoff))
	}

	tx, err := s.db.Begin(ctx)
	if err != nil {
		return fmt.Errorf("begin outbox mark-failed tx: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	if _, err := tx.Exec(ctx, sqlSetWorkspaceConfig, ws.String()); err != nil {
		return fmt.Errorf("set workspace context for outbox mark-failed: %w", err)
	}
	if _, err := tx.Exec(ctx, sqlMarkFailedOutbox, id, attempts, errMsg, next, s.effectiveOwner()); err != nil {
		return fmt.Errorf("mark outbox record %q failed: %w", id, err)
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("commit outbox mark-failed tx: %w", err)
	}
	return nil
}

// RecordFailure increments attempts, persists last_error, releases the claim lease,
// and schedules next_retry_at using exponential backoff inside an RLS-scoped transaction.
func (s *PgOutboxStore) RecordFailure(ctx context.Context, id string, errMsg string) (int, time.Time, error) {
	if s == nil || s.db == nil {
		return 0, time.Time{}, errors.New("pg outbox store pool is nil")
	}
	if strings.TrimSpace(id) == "" {
		return 0, time.Time{}, errors.New("outbox record id is required")
	}
	ws, err := s.resolveWorkspaceForRecord(ctx, id)
	if err != nil {
		return 0, time.Time{}, err
	}

	tx, err := s.db.Begin(ctx)
	if err != nil {
		return 0, time.Time{}, fmt.Errorf("begin outbox failure tx: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	if _, err := tx.Exec(ctx, sqlSetWorkspaceConfig, ws.String()); err != nil {
		return 0, time.Time{}, fmt.Errorf("set workspace context for outbox failure: %w", err)
	}

	var currentAttempts int
	if err := tx.QueryRow(ctx, sqlSelectAttemptsOutbox, id).Scan(&currentAttempts); err != nil {
		return 0, time.Time{}, fmt.Errorf("load attempts for outbox record %q: %w", id, err)
	}
	nextAttempts := currentAttempts + 1
	nextRetryAt := s.nowFn().UTC().Add(ComputeRetryBackoff(nextAttempts, s.baseBackoff, s.maxBackoff))

	if _, err := tx.Exec(ctx, sqlMarkFailedOutbox, id, nextAttempts, errMsg, nextRetryAt, s.effectiveOwner()); err != nil {
		return 0, time.Time{}, fmt.Errorf("record failure for outbox record %q: %w", id, err)
	}
	if err := tx.Commit(ctx); err != nil {
		return 0, time.Time{}, fmt.Errorf("commit outbox failure tx: %w", err)
	}
	return nextAttempts, nextRetryAt, nil
}
