package repo

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/DRAG0NM/Intermind/services/control-plane/modules/compliance/internal/domain"
	"github.com/DRAG0NM/Intermind/services/control-plane/pkg/contracts"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

const (
	sqlSetLocalWorkspace = `SELECT set_config('app.current_workspace_id', $1, true)`

	sqlInsertComplianceAudit = `
INSERT INTO cp.compliance_audits (
	workspace_id, audit_id, actor_id, action, resource_urn, outcome, payload, entry_hash, recorded_at
) VALUES (
	$1::uuid, $2, $3, $4, $5, $6, $7::jsonb, $8, $9
)
ON CONFLICT (workspace_id, audit_id) DO NOTHING`

	sqlListComplianceAudits = `
SELECT
	audit_id, workspace_id::text, actor_id, action, resource_urn, outcome, payload, recorded_at
FROM cp.compliance_audits
ORDER BY recorded_at DESC
LIMIT $1`

	sqlUpsertLegalHold = `
INSERT INTO cp.legal_holds (
	id, workspace_id, target_ref, reason, created_by, active, created_at, released_at
) VALUES (
	$1::uuid, $2::uuid, $3, $4, $5, $6, $7, $8
)
ON CONFLICT (id) DO UPDATE SET
	target_ref  = EXCLUDED.target_ref,
	reason      = EXCLUDED.reason,
	active      = EXCLUDED.active,
	released_at = EXCLUDED.released_at`

	sqlListLegalHolds = `
SELECT
	id::text, workspace_id::text, target_ref, reason, created_by, active, created_at, released_at
FROM cp.legal_holds
ORDER BY created_at DESC`
)

type pgxTx interface {
	Exec(ctx context.Context, sql string, arguments ...any) error
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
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

func (a pgxTxAdapter) Commit(ctx context.Context) error   { return a.tx.Commit(ctx) }
func (a pgxTxAdapter) Rollback(ctx context.Context) error { return a.tx.Rollback(ctx) }

func (a pgxPoolAdapter) Begin(ctx context.Context) (pgxTx, error) {
	tx, err := a.pool.Begin(ctx)
	if err != nil {
		return nil, err
	}
	return pgxTxAdapter{tx: tx}, nil
}

// PgxAuditRepo persists compliance audit trails and legal holds directly via pgxpool.Pool
// while enforcing transaction-local PostgreSQL FORCE RLS on every operation.
type PgxAuditRepo struct {
	db pgxPool
}

// NewPgxAuditRepo constructs a PgxAuditRepo backed by pool.
func NewPgxAuditRepo(pool *pgxpool.Pool) *PgxAuditRepo {
	var db pgxPool
	if pool != nil {
		db = pgxPoolAdapter{pool: pool}
	}
	return &PgxAuditRepo{db: db}
}

// ComputeAuditEntryHash computes a deterministic SHA-256 digest over an immutable audit record.
func ComputeAuditEntryHash(entry domain.AuditEntry, payloadJSON []byte) string {
	h := sha256.New()
	_, _ = fmt.Fprintf(
		h,
		"intermind-audit-v1|%s|%s|%s|%s|%s|%s|%s|",
		entry.WorkspaceID.String(),
		entry.ID,
		entry.ActorID,
		entry.Action,
		entry.ResourceURN,
		entry.Decision,
		entry.RecordedAt.UTC().Format(time.RFC3339Nano),
	)
	h.Write(payloadJSON)
	return hex.EncodeToString(h.Sum(nil))
}

func (r *PgxAuditRepo) withWorkspaceTx(ctx context.Context, ws contracts.WorkspaceID, fn func(tx pgxTx) error) error {
	if r == nil || r.db == nil {
		return errors.New("pgx compliance audit repo pool is nil")
	}
	if err := ws.ValidateUUID(); err != nil {
		return err
	}
	tx, err := r.db.Begin(ctx)
	if err != nil {
		return fmt.Errorf("begin compliance tx: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	if err := tx.Exec(ctx, sqlSetLocalWorkspace, ws.String()); err != nil {
		return fmt.Errorf("set local workspace_id: %w", err)
	}
	if err := fn(tx); err != nil {
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("commit compliance tx: %w", err)
	}
	return nil
}

func (r *PgxAuditRepo) AppendAudit(ctx context.Context, entry domain.AuditEntry) error {
	payload := []byte(`{}`)
	if len(entry.Details) > 0 {
		b, err := json.Marshal(entry.Details)
		if err != nil {
			return fmt.Errorf("marshal audit payload: %w", err)
		}
		payload = b
	}
	entryHash := ComputeAuditEntryHash(entry, payload)
	return r.withWorkspaceTx(ctx, entry.WorkspaceID, func(tx pgxTx) error {
		return tx.Exec(
			ctx,
			sqlInsertComplianceAudit,
			entry.WorkspaceID.String(),
			entry.ID,
			entry.ActorID,
			entry.Action,
			entry.ResourceURN,
			entry.Decision,
			payload,
			entryHash,
			entry.RecordedAt.UTC(),
		)
	})
}

func (r *PgxAuditRepo) ListAudit(ctx context.Context, ws contracts.WorkspaceID, limit int) ([]domain.AuditEntry, error) {
	if limit <= 0 || limit > 500 {
		limit = 50
	}
	out := make([]domain.AuditEntry, 0)
	err := r.withWorkspaceTx(ctx, ws, func(tx pgxTx) error {
		rows, err := tx.Query(ctx, sqlListComplianceAudits, limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var (
				auditID     string
				workspaceID string
				actorID     string
				action      string
				resourceURN string
				outcome     string
				payload     []byte
				recordedAt  time.Time
			)
			if err := rows.Scan(
				&auditID,
				&workspaceID,
				&actorID,
				&action,
				&resourceURN,
				&outcome,
				&payload,
				&recordedAt,
			); err != nil {
				return err
			}
			var details map[string]any
			if len(payload) > 0 {
				if err := json.Unmarshal(payload, &details); err != nil {
					return err
				}
			}
			entry, err := domain.NewAuditEntry(
				auditID,
				contracts.WorkspaceID(workspaceID),
				actorID,
				action,
				resourceURN,
				outcome,
				details,
				recordedAt,
			)
			if err != nil {
				return err
			}
			out = append(out, entry)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

func (r *PgxAuditRepo) SaveLegalHold(ctx context.Context, hold domain.LegalHold) error {
	return r.withWorkspaceTx(ctx, hold.WorkspaceID, func(tx pgxTx) error {
		return tx.Exec(
			ctx,
			sqlUpsertLegalHold,
			hold.ID,
			hold.WorkspaceID.String(),
			hold.TargetRef,
			hold.Reason,
			hold.CreatedBy,
			hold.Active,
			hold.CreatedAt.UTC(),
			hold.ReleasedAt,
		)
	})
}

func (r *PgxAuditRepo) ListLegalHolds(ctx context.Context, ws contracts.WorkspaceID) ([]domain.LegalHold, error) {
	out := make([]domain.LegalHold, 0)
	err := r.withWorkspaceTx(ctx, ws, func(tx pgxTx) error {
		rows, err := tx.Query(ctx, sqlListLegalHolds)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var (
				id          string
				workspaceID string
				targetRef   string
				reason      string
				createdBy   string
				active      bool
				createdAt   time.Time
				releasedAt  *time.Time
			)
			if err := rows.Scan(
				&id,
				&workspaceID,
				&targetRef,
				&reason,
				&createdBy,
				&active,
				&createdAt,
				&releasedAt,
			); err != nil {
				return err
			}
			hold, err := domain.NewLegalHold(
				id,
				contracts.WorkspaceID(workspaceID),
				targetRef,
				reason,
				createdBy,
				active,
				createdAt,
				releasedAt,
			)
			if err != nil {
				return err
			}
			out = append(out, hold)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}
