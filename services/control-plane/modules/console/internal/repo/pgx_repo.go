package repo

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/DRAG0NM/Intermind/services/control-plane/modules/console/internal/domain"
	"github.com/DRAG0NM/Intermind/services/control-plane/pkg/contracts"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

const (
	sqlSetLocalWorkspace = `SELECT set_config('app.current_workspace_id', $1, true)`

	sqlUpsertConsoleSession = `
INSERT INTO cp.console_sessions (
	workspace_id, session_id, actor_id, target_urn, kind, status, read_only,
	chain_head_hmac, entry_count, blocked_attempts, transcript, created_at, updated_at, closed_at
) VALUES (
	$1::uuid, $2, $3, $4, $5, $6, $7,
	$8, $9, $10, $11::jsonb, $12, $13, $14
)
ON CONFLICT (workspace_id, session_id) DO UPDATE SET
	status           = EXCLUDED.status,
	chain_head_hmac  = EXCLUDED.chain_head_hmac,
	entry_count      = EXCLUDED.entry_count,
	blocked_attempts = EXCLUDED.blocked_attempts,
	transcript       = EXCLUDED.transcript,
	updated_at       = EXCLUDED.updated_at,
	closed_at        = EXCLUDED.closed_at`

	sqlSelectConsoleSessionByID = `
SELECT
	workspace_id::text, session_id, actor_id, target_urn, kind, status, read_only,
	chain_head_hmac, blocked_attempts, transcript, created_at, closed_at
FROM cp.console_sessions
WHERE session_id = $1`

	sqlSelectConsoleSessionForUpdate = `
SELECT
	workspace_id::text, session_id, actor_id, target_urn, kind, status, read_only,
	chain_head_hmac, blocked_attempts, transcript, created_at, closed_at
FROM cp.console_sessions
WHERE workspace_id = $1::uuid AND session_id = $2
FOR UPDATE`

	sqlUpdateConsoleSession = `
UPDATE cp.console_sessions
SET status           = $3,
    chain_head_hmac  = $4,
    entry_count      = $5,
    blocked_attempts = $6,
    transcript       = $7::jsonb,
    updated_at       = $8,
    closed_at        = $9
WHERE workspace_id = $1::uuid AND session_id = $2`

	sqlListConsoleSessionsByWorkspace = `
SELECT
	workspace_id::text, session_id, actor_id, target_urn, kind, status, read_only,
	chain_head_hmac, blocked_attempts, transcript, created_at, closed_at
FROM cp.console_sessions
ORDER BY created_at DESC`
)

type pgxTx interface {
	Exec(ctx context.Context, sql string, arguments ...any) error
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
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

func (a pgxTxAdapter) Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error) {
	return a.tx.Query(ctx, sql, args...)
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

// PgxSessionRepo persists diagnostic console sessions and keyed HMAC transcript chains
// directly via pgxpool.Pool while enforcing transaction-local PostgreSQL FORCE RLS.
type PgxSessionRepo struct {
	db pgxPool
}

// NewPgxSessionRepo constructs a PgxSessionRepo backed by pool.
func NewPgxSessionRepo(pool *pgxpool.Pool) *PgxSessionRepo {
	var db pgxPool
	if pool != nil {
		db = pgxPoolAdapter{pool: pool}
	}
	return &PgxSessionRepo{db: db}
}

func (r *PgxSessionRepo) withWorkspaceTx(ctx context.Context, ws contracts.WorkspaceID, fn func(tx pgxTx) error) error {
	if r == nil || r.db == nil {
		return errors.New("pgx console session repo pool is nil")
	}
	if err := ws.ValidateUUID(); err != nil {
		return err
	}
	tx, err := r.db.Begin(ctx)
	if err != nil {
		return fmt.Errorf("begin console tx: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	if err := tx.Exec(ctx, sqlSetLocalWorkspace, ws.String()); err != nil {
		return fmt.Errorf("set local workspace_id: %w", err)
	}
	if err := fn(tx); err != nil {
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("commit console tx: %w", err)
	}
	return nil
}

func scanConsoleSession(row pgx.Row) (domain.ConsoleSession, error) {
	var (
		workspaceID     string
		sessionID       string
		actorID         string
		targetURN       string
		kind            string
		status          string
		readOnly        bool
		chainHeadHMAC   string
		blockedAttempts int
		transcriptRaw   []byte
		createdAt       time.Time
		closedAt        *time.Time
	)
	if err := row.Scan(
		&workspaceID,
		&sessionID,
		&actorID,
		&targetURN,
		&kind,
		&status,
		&readOnly,
		&chainHeadHMAC,
		&blockedAttempts,
		&transcriptRaw,
		&createdAt,
		&closedAt,
	); err != nil {
		return domain.ConsoleSession{}, err
	}
	var entries []domain.TranscriptEntry
	if len(transcriptRaw) > 0 {
		if err := json.Unmarshal(transcriptRaw, &entries); err != nil {
			return domain.ConsoleSession{}, err
		}
	}
	return domain.NewConsoleSession(
		sessionID,
		contracts.WorkspaceID(workspaceID),
		targetURN,
		actorID,
		domain.SessionKind(kind),
		domain.SessionStatus(status),
		readOnly,
		entries,
		chainHeadHMAC,
		blockedAttempts,
		createdAt,
		closedAt,
	)
}

func (r *PgxSessionRepo) Save(ctx context.Context, s domain.ConsoleSession) error {
	transcriptRaw := []byte(`[]`)
	if len(s.Entries) > 0 {
		b, err := json.Marshal(s.Entries)
		if err != nil {
			return fmt.Errorf("marshal console transcript: %w", err)
		}
		transcriptRaw = b
	}
	now := time.Now().UTC()
	return r.withWorkspaceTx(ctx, s.WorkspaceID, func(tx pgxTx) error {
		return tx.Exec(
			ctx,
			sqlUpsertConsoleSession,
			s.WorkspaceID.String(),
			s.ID,
			s.ActorID,
			s.TargetURN,
			string(s.Kind),
			string(s.Status),
			s.ReadOnly,
			s.TranscriptHash,
			len(s.Entries),
			s.BlockedAttempts,
			transcriptRaw,
			s.CreatedAt.UTC(),
			now,
			s.ClosedAt,
		)
	})
}

func (r *PgxSessionRepo) GetByID(ctx context.Context, ws contracts.WorkspaceID, id string) (domain.ConsoleSession, error) {
	var sess domain.ConsoleSession
	err := r.withWorkspaceTx(ctx, ws, func(tx pgxTx) error {
		s, err := scanConsoleSession(tx.QueryRow(ctx, sqlSelectConsoleSessionByID, id))
		if err != nil {
			return err
		}
		sess = s
		return nil
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return domain.ConsoleSession{}, domain.ErrSessionNotFound
	}
	if err != nil {
		return domain.ConsoleSession{}, err
	}
	return sess, nil
}

// UpdateSessionAtomic locks the session row via SELECT ... FOR UPDATE inside an RLS-scoped
// transaction, applies mutate to the latest persisted state, and updates the row atomically
// so concurrent Exec/Close calls serialize cleanly without lost transcript entries (M3-02).
func (r *PgxSessionRepo) UpdateSessionAtomic(
	ctx context.Context,
	ws contracts.WorkspaceID,
	sessionID string,
	mutate func(sess *domain.ConsoleSession) error,
) (domain.ConsoleSession, error) {
	if mutate == nil {
		return domain.ConsoleSession{}, errors.New("console session mutate callback is nil")
	}
	var updated domain.ConsoleSession
	err := r.withWorkspaceTx(ctx, ws, func(tx pgxTx) error {
		sess, err := scanConsoleSession(tx.QueryRow(ctx, sqlSelectConsoleSessionForUpdate, ws.String(), sessionID))
		if err != nil {
			return err
		}
		if err := mutate(&sess); err != nil {
			return err
		}
		transcriptRaw := []byte(`[]`)
		if len(sess.Entries) > 0 {
			b, err := json.Marshal(sess.Entries)
			if err != nil {
				return fmt.Errorf("marshal console transcript: %w", err)
			}
			transcriptRaw = b
		}
		now := time.Now().UTC()
		if err := tx.Exec(
			ctx,
			sqlUpdateConsoleSession,
			sess.WorkspaceID.String(),
			sess.ID,
			string(sess.Status),
			sess.TranscriptHash,
			len(sess.Entries),
			sess.BlockedAttempts,
			transcriptRaw,
			now,
			sess.ClosedAt,
		); err != nil {
			return err
		}
		updated = sess
		return nil
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return domain.ConsoleSession{}, domain.ErrSessionNotFound
	}
	if err != nil {
		return domain.ConsoleSession{}, err
	}
	return updated, nil
}

func (r *PgxSessionRepo) ListByWorkspace(ctx context.Context, ws contracts.WorkspaceID) ([]domain.ConsoleSession, error) {
	out := make([]domain.ConsoleSession, 0)
	err := r.withWorkspaceTx(ctx, ws, func(tx pgxTx) error {
		rows, err := tx.Query(ctx, sqlListConsoleSessionsByWorkspace)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			s, err := scanConsoleSession(rows)
			if err != nil {
				return err
			}
			out = append(out, s)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}
