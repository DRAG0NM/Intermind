// Package repo implements PostgreSQL persistence for PKI SVID revocations enforcing FORCE RLS.
package repo

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/DRAG0NM/Intermind/services/control-plane/modules/pki/internal/domain"
	"github.com/DRAG0NM/Intermind/services/control-plane/pkg/contracts"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

const (
	// DefaultMaxRevocationEntries caps in-memory issued/revoked caches inside PgxRevocationStore.
	DefaultMaxRevocationEntries = 16384

	sqlSetLocalWorkspace = `SELECT set_config('app.current_workspace_id', $1, true)`

	sqlUpsertSVIDRevocation = `
INSERT INTO cp.svid_revocations (
	workspace_id, serial, revoked_at, expires_at
) VALUES (
	$1::uuid, $2, NOW(), $3
)
ON CONFLICT (workspace_id, serial) DO UPDATE SET
	revoked_at = EXCLUDED.revoked_at,
	expires_at = COALESCE(EXCLUDED.expires_at, cp.svid_revocations.expires_at)`

	sqlCheckSVIDRevoked = `
SELECT 1
FROM cp.svid_revocations
WHERE serial = $1
  AND (expires_at IS NULL OR expires_at > NOW())
LIMIT 1`
)

type pgxTx interface {
	Exec(ctx context.Context, sql string, arguments ...any) error
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
	Commit(ctx context.Context) error
	Rollback(ctx context.Context) error
}

type pgxPool interface {
	Begin(ctx context.Context) (pgxTx, error)
}

type pgxPoolAdapter struct {
	pool *pgxpool.Pool
}

type pgxTxAdapter struct {
	tx pgx.Tx
}

func (a pgxTxAdapter) Exec(ctx context.Context, sql string, arguments ...any) error {
	_, err := a.tx.Exec(ctx, sql, arguments...)
	return err
}

func (a pgxTxAdapter) QueryRow(ctx context.Context, sql string, args ...any) pgx.Row {
	return a.tx.QueryRow(ctx, sql, args...)
}

func (a pgxTxAdapter) Commit(ctx context.Context) error   { return a.tx.Commit(ctx) }
func (a pgxTxAdapter) Rollback(ctx context.Context) error { return a.tx.Rollback(ctx) }

func (a pgxPoolAdapter) Begin(ctx context.Context) (pgxTx, error) {
	tx, err := a.pool.Begin(ctx)
	if err != nil {
		return nil, err
	}
	return pgxTxAdapter{tx: tx}, nil
}

type issuedRecord struct {
	ws        contracts.WorkspaceID
	expiresAt time.Time
}

type revokedRecord struct {
	ws        contracts.WorkspaceID
	expiresAt time.Time
}

// PgxRevocationStore persists SVID revocations to cp.svid_revocations under FORCE RLS
// while maintaining bounded FIFO in-memory ownership/revocation caches.
type PgxRevocationStore struct {
	db           pgxPool
	mu           sync.RWMutex
	maxEntries   int
	issued       map[string]issuedRecord
	issuedOrder  []string
	revoked      map[string]revokedRecord
	revokedOrder []string
}

// NewPgxRevocationStore constructs a PgxRevocationStore backed by pool.
func NewPgxRevocationStore(pool *pgxpool.Pool) *PgxRevocationStore {
	var db pgxPool
	if pool != nil {
		db = pgxPoolAdapter{pool: pool}
	}
	return &PgxRevocationStore{
		db:         db,
		maxEntries: DefaultMaxRevocationEntries,
		issued:     make(map[string]issuedRecord),
		revoked:    make(map[string]revokedRecord),
	}
}

func (r *PgxRevocationStore) withWorkspaceTx(ctx context.Context, ws contracts.WorkspaceID, fn func(tx pgxTx) error) error {
	if r == nil || r.db == nil {
		return errors.New("pgx svid revocation store pool is nil")
	}
	if err := ws.ValidateUUID(); err != nil {
		return err
	}
	tx, err := r.db.Begin(ctx)
	if err != nil {
		return fmt.Errorf("begin svid revocation tx: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	if err := tx.Exec(ctx, sqlSetLocalWorkspace, ws.String()); err != nil {
		return fmt.Errorf("set local workspace_id for svid revocation: %w", err)
	}
	if err := fn(tx); err != nil {
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("commit svid revocation tx: %w", err)
	}
	return nil
}

func (r *PgxRevocationStore) pruneAndCapIssuedLocked(now time.Time) {
	if len(r.issued) < r.maxEntries {
		return
	}
	kept := r.issuedOrder[:0]
	for _, serial := range r.issuedOrder {
		rec, ok := r.issued[serial]
		if !ok {
			continue
		}
		if !rec.expiresAt.IsZero() && now.After(rec.expiresAt) {
			delete(r.issued, serial)
			continue
		}
		kept = append(kept, serial)
	}
	r.issuedOrder = kept
	for len(r.issued) >= r.maxEntries && len(r.issuedOrder) > 0 {
		oldest := r.issuedOrder[0]
		r.issuedOrder[0] = ""
		r.issuedOrder = r.issuedOrder[1:]
		delete(r.issued, oldest)
	}
}

func (r *PgxRevocationStore) pruneAndCapRevokedLocked(now time.Time) {
	if len(r.revoked) < r.maxEntries {
		return
	}
	kept := r.revokedOrder[:0]
	for _, serial := range r.revokedOrder {
		rec, ok := r.revoked[serial]
		if !ok {
			continue
		}
		if !rec.expiresAt.IsZero() && now.After(rec.expiresAt) {
			delete(r.revoked, serial)
			continue
		}
		kept = append(kept, serial)
	}
	r.revokedOrder = kept
	for len(r.revoked) >= r.maxEntries && len(r.revokedOrder) > 0 {
		oldest := r.revokedOrder[0]
		r.revokedOrder[0] = ""
		r.revokedOrder = r.revokedOrder[1:]
		delete(r.revoked, oldest)
	}
}

func (r *PgxRevocationStore) cacheRevoked(ws contracts.WorkspaceID, serial string, expiresAt time.Time) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, exists := r.revoked[serial]; !exists {
		r.pruneAndCapRevokedLocked(time.Now().UTC())
		r.revokedOrder = append(r.revokedOrder, serial)
	}
	r.revoked[serial] = revokedRecord{ws: ws, expiresAt: expiresAt}
}

func (r *PgxRevocationStore) TrackIssued(_ context.Context, ws contracts.WorkspaceID, serial string, expiresAt time.Time) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, exists := r.issued[serial]; !exists {
		r.pruneAndCapIssuedLocked(time.Now().UTC())
		r.issuedOrder = append(r.issuedOrder, serial)
	}
	r.issued[serial] = issuedRecord{ws: ws, expiresAt: expiresAt}
	return nil
}

func (r *PgxRevocationStore) Revoke(ctx context.Context, ws contracts.WorkspaceID, serial string) error {
	var expiresAt time.Time
	r.mu.RLock()
	if rec, ok := r.issued[serial]; ok {
		if rec.ws != ws {
			r.mu.RUnlock()
			return fmt.Errorf("%w: serial does not belong to workspace %q", domain.ErrCrossWorkspaceRevocation, ws)
		}
		expiresAt = rec.expiresAt
	}
	if rev, ok := r.revoked[serial]; ok && rev.ws != ws {
		r.mu.RUnlock()
		return fmt.Errorf("%w: serial is already scoped to another workspace", domain.ErrCrossWorkspaceRevocation)
	}
	r.mu.RUnlock()

	if r.db != nil && ws.ValidateUUID() == nil {
		var expArg *time.Time
		if !expiresAt.IsZero() {
			t := expiresAt.UTC()
			expArg = &t
		}
		if err := r.withWorkspaceTx(ctx, ws, func(tx pgxTx) error {
			return tx.Exec(ctx, sqlUpsertSVIDRevocation, ws.String(), serial, expArg)
		}); err != nil {
			return err
		}
	}

	r.cacheRevoked(ws, serial, expiresAt)
	return nil
}

func (r *PgxRevocationStore) IsRevoked(_ context.Context, serial string) (bool, error) {
	r.mu.RLock()
	rec, ok := r.revoked[serial]
	r.mu.RUnlock()
	if !ok {
		return false, nil
	}
	if !rec.expiresAt.IsZero() && time.Now().UTC().After(rec.expiresAt) {
		return false, nil
	}
	return true, nil
}

// IsRevokedInWorkspace checks the bounded local cache first and then queries
// cp.svid_revocations under FORCE RLS so revocations persisted by other replicas are honored immediately.
func (r *PgxRevocationStore) IsRevokedInWorkspace(ctx context.Context, ws contracts.WorkspaceID, serial string) (bool, error) {
	if revoked, err := r.IsRevoked(ctx, serial); err == nil && revoked {
		return true, nil
	}
	if r.db == nil || ws.ValidateUUID() != nil {
		return false, nil
	}
	var found int
	err := r.withWorkspaceTx(ctx, ws, func(tx pgxTx) error {
		return tx.QueryRow(ctx, sqlCheckSVIDRevoked, serial).Scan(&found)
	})
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return false, nil
		}
		return false, err
	}
	r.cacheRevoked(ws, serial, time.Time{})
	return true, nil
}
