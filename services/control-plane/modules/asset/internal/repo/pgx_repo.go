package repo

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/DRAG0NM/Intermind/services/control-plane/modules/asset/internal/domain"
	"github.com/DRAG0NM/Intermind/services/control-plane/pkg/contracts"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

const (
	sqlSetLocalWorkspace = `SELECT set_config('app.current_workspace_id', $1, true)`

	sqlUpsertManagedHost = `
INSERT INTO cp.managed_hosts (
	id, workspace_id, urn, hostname, address, os, arch, credential_ref, labels,
	cluster_id, region, status, version, updated_at
) VALUES (
	$1::uuid, $2::uuid, $3, $4, $5, $6, $7, $8, $9::jsonb,
	$10, $11, $12, $13, $14
)
ON CONFLICT (workspace_id, urn) DO UPDATE SET
	hostname       = EXCLUDED.hostname,
	address        = EXCLUDED.address,
	os             = EXCLUDED.os,
	arch           = EXCLUDED.arch,
	credential_ref = EXCLUDED.credential_ref,
	labels         = EXCLUDED.labels,
	cluster_id     = EXCLUDED.cluster_id,
	region         = EXCLUDED.region,
	status         = EXCLUDED.status,
	version        = EXCLUDED.version,
	updated_at     = EXCLUDED.updated_at`

	sqlSelectManagedHostByURN = `
SELECT
	id::text, workspace_id::text, urn, hostname, address, os, arch,
	credential_ref, labels, cluster_id, region, status, version, updated_at
FROM cp.managed_hosts
WHERE urn = $1`

	sqlBatchSelectManagedHostsByURNs = `
SELECT
	id::text, workspace_id::text, urn, hostname, address, os, arch,
	credential_ref, labels, cluster_id, region, status, version, updated_at
FROM cp.managed_hosts
WHERE urn = ANY($1)`

	sqlListManagedHostsByWorkspace = `
SELECT
	id::text, workspace_id::text, urn, hostname, address, os, arch,
	credential_ref, labels, cluster_id, region, status, version, updated_at
FROM cp.managed_hosts
ORDER BY updated_at DESC`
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

// PGXHostRepository persists managed hosts directly via pgxpool.Pool while enforcing
// transaction-local PostgreSQL RLS isolation on every operation.
type PGXHostRepository struct {
	db pgxPool
}

// NewPGXRepository constructs a PGXHostRepository backed by pool.
func NewPGXRepository(pool *pgxpool.Pool) *PGXHostRepository {
	var db pgxPool
	if pool != nil {
		db = pgxPoolAdapter{pool: pool}
	}
	return &PGXHostRepository{db: db}
}

func (r *PGXHostRepository) withWorkspaceTx(ctx context.Context, ws contracts.WorkspaceID, fn func(tx pgxTx) error) error {
	if r == nil || r.db == nil {
		return errors.New("pgx host repository pool is nil")
	}
	if err := ws.ValidateUUID(); err != nil {
		return err
	}
	tx, err := r.db.Begin(ctx)
	if err != nil {
		return fmt.Errorf("begin host tx: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	if err := tx.Exec(ctx, sqlSetLocalWorkspace, ws.String()); err != nil {
		return fmt.Errorf("set local workspace_id: %w", err)
	}
	if err := fn(tx); err != nil {
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("commit host tx: %w", err)
	}
	return nil
}

func scanManagedHost(row pgx.Row) (domain.ManagedHost, error) {
	var (
		m      ManagedHostModel
		labels []byte
	)
	if err := row.Scan(
		&m.ID,
		&m.WorkspaceID,
		&m.URN,
		&m.Hostname,
		&m.Address,
		&m.OS,
		&m.Arch,
		&m.CredentialRef,
		&labels,
		&m.ClusterID,
		&m.Region,
		&m.Status,
		&m.Version,
		&m.UpdatedAt,
	); err != nil {
		return domain.ManagedHost{}, err
	}
	m.LabelsJSON = append(json.RawMessage(nil), labels...)
	return m.ToDomain()
}

func (r *PGXHostRepository) Upsert(ctx context.Context, host domain.ManagedHost) error {
	m, err := FromDomain(host)
	if err != nil {
		return err
	}
	return r.withWorkspaceTx(ctx, host.WorkspaceID, func(tx pgxTx) error {
		return tx.Exec(
			ctx,
			sqlUpsertManagedHost,
			m.ID,
			m.WorkspaceID,
			m.URN,
			m.Hostname,
			m.Address,
			m.OS,
			m.Arch,
			m.CredentialRef,
			[]byte(m.LabelsJSON),
			m.ClusterID,
			m.Region,
			m.Status,
			m.Version,
			m.UpdatedAt,
		)
	})
}

func (r *PGXHostRepository) GetByURN(ctx context.Context, ws contracts.WorkspaceID, urn string) (domain.ManagedHost, error) {
	var host domain.ManagedHost
	err := r.withWorkspaceTx(ctx, ws, func(tx pgxTx) error {
		h, err := scanManagedHost(tx.QueryRow(ctx, sqlSelectManagedHostByURN, urn))
		if err != nil {
			return err
		}
		host = h
		return nil
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return domain.ManagedHost{}, domain.ErrHostNotFound
	}
	if err != nil {
		return domain.ManagedHost{}, err
	}
	return host, nil
}

func (r *PGXHostRepository) BatchGetByURNs(ctx context.Context, ws contracts.WorkspaceID, urns []string) ([]domain.ManagedHost, error) {
	if r == nil || r.db == nil {
		return nil, errors.New("pgx host repository pool is nil")
	}
	if err := ws.ValidateUUID(); err != nil {
		return nil, err
	}
	if len(urns) == 0 {
		return []domain.ManagedHost{}, nil
	}
	out := make([]domain.ManagedHost, 0, len(urns))
	err := r.withWorkspaceTx(ctx, ws, func(tx pgxTx) error {
		rows, err := tx.Query(ctx, sqlBatchSelectManagedHostsByURNs, urns)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			h, err := scanManagedHost(rows)
			if err != nil {
				return err
			}
			out = append(out, h)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

func (r *PGXHostRepository) ListByWorkspace(ctx context.Context, ws contracts.WorkspaceID) ([]domain.ManagedHost, error) {
	out := make([]domain.ManagedHost, 0)
	err := r.withWorkspaceTx(ctx, ws, func(tx pgxTx) error {
		rows, err := tx.Query(ctx, sqlListManagedHostsByWorkspace)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			h, err := scanManagedHost(rows)
			if err != nil {
				return err
			}
			out = append(out, h)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}
