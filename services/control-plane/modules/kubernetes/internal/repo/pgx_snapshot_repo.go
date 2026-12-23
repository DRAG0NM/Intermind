package repo

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/DRAG0NM/Intermind/services/control-plane/modules/kubernetes/internal/domain"
	"github.com/DRAG0NM/Intermind/services/control-plane/pkg/contracts"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

const (
	sqlSetLocalWorkspace = `SELECT set_config('app.current_workspace_id', $1, true)`

	sqlUpsertKubernetesSnapshot = `
INSERT INTO cp.kubernetes_snapshots (
	workspace_id, snapshot_id, deployment_urn, namespace, name,
	replicas, image, revision, cluster, version, config_hash, captured_at
) VALUES (
	$1::uuid, $2, $3, $4, $5,
	$6, $7, $8, $9, $10, $11, $12
)
ON CONFLICT (workspace_id, snapshot_id) DO UPDATE SET
	deployment_urn = EXCLUDED.deployment_urn,
	namespace      = EXCLUDED.namespace,
	name           = EXCLUDED.name,
	replicas       = EXCLUDED.replicas,
	image          = EXCLUDED.image,
	revision       = EXCLUDED.revision,
	cluster        = EXCLUDED.cluster,
	version        = EXCLUDED.version,
	config_hash    = EXCLUDED.config_hash,
	captured_at    = EXCLUDED.captured_at`

	sqlSelectKubernetesSnapshot = `
SELECT
	workspace_id::text, snapshot_id, deployment_urn, namespace, name,
	replicas, image, revision, cluster, version, config_hash, captured_at
FROM cp.kubernetes_snapshots
WHERE snapshot_id = $1`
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

// PgxSnapshotRepo persists Kubernetes TNR PreSnapshots directly via pgxpool.Pool
// while enforcing transaction-local PostgreSQL FORCE RLS.
type PgxSnapshotRepo struct {
	db pgxPool
}

// NewPgxSnapshotRepo constructs a PgxSnapshotRepo backed by pool.
func NewPgxSnapshotRepo(pool *pgxpool.Pool) *PgxSnapshotRepo {
	var db pgxPool
	if pool != nil {
		db = pgxPoolAdapter{pool: pool}
	}
	return &PgxSnapshotRepo{db: db}
}

func (r *PgxSnapshotRepo) withWorkspaceTx(ctx context.Context, ws contracts.WorkspaceID, fn func(tx pgxTx) error) error {
	if r == nil || r.db == nil {
		return errors.New("pgx kubernetes snapshot repo pool is nil")
	}
	if err := ws.ValidateUUID(); err != nil {
		return err
	}
	tx, err := r.db.Begin(ctx)
	if err != nil {
		return fmt.Errorf("begin kubernetes snapshot tx: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	if err := tx.Exec(ctx, sqlSetLocalWorkspace, ws.String()); err != nil {
		return fmt.Errorf("set local workspace_id: %w", err)
	}
	if err := fn(tx); err != nil {
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("commit kubernetes snapshot tx: %w", err)
	}
	return nil
}

func (r *PgxSnapshotRepo) SaveSnapshot(ctx context.Context, snap domain.PreSnapshot) error {
	capturedAt := snap.CapturedAt
	if capturedAt.IsZero() {
		capturedAt = time.Now().UTC()
	}
	return r.withWorkspaceTx(ctx, snap.WorkspaceID, func(tx pgxTx) error {
		return tx.Exec(
			ctx,
			sqlUpsertKubernetesSnapshot,
			snap.WorkspaceID.String(),
			snap.SnapshotID,
			snap.DeploymentURN,
			snap.Namespace,
			snap.Name,
			snap.Replicas,
			snap.Image,
			snap.Revision,
			snap.Cluster,
			snap.Version,
			snap.ConfigHash,
			capturedAt.UTC(),
		)
	})
}

func (r *PgxSnapshotRepo) GetSnapshot(ctx context.Context, ws contracts.WorkspaceID, snapshotID string) (domain.PreSnapshot, error) {
	var snap domain.PreSnapshot
	err := r.withWorkspaceTx(ctx, ws, func(tx pgxTx) error {
		var (
			workspaceID string
			replicas    int32
			revision    int64
			capturedAt  time.Time
		)
		if err := tx.QueryRow(ctx, sqlSelectKubernetesSnapshot, snapshotID).Scan(
			&workspaceID,
			&snap.SnapshotID,
			&snap.DeploymentURN,
			&snap.Namespace,
			&snap.Name,
			&replicas,
			&snap.Image,
			&revision,
			&snap.Cluster,
			&snap.Version,
			&snap.ConfigHash,
			&capturedAt,
		); err != nil {
			return err
		}
		snap.WorkspaceID = contracts.WorkspaceID(workspaceID)
		snap.Replicas = replicas
		snap.Revision = revision
		snap.CapturedAt = capturedAt.UTC()
		return nil
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return domain.PreSnapshot{}, domain.ErrSnapshotInvalid
	}
	if err != nil {
		return domain.PreSnapshot{}, err
	}
	return snap, nil
}
