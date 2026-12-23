package repo

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/DRAG0NM/Intermind/services/control-plane/modules/topology/internal/domain"
	"github.com/DRAG0NM/Intermind/services/control-plane/pkg/contracts"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

const (
	// $4 is ALWAYS a server-generated CSPRNG lease token for new acquisitions/takeovers.
	// $6 is the client-presented renewal proof token, accepted ONLY for an active non-fenced same-leader renewal.
	sqlAcquireRegionLease = `
INSERT INTO cp.region_leases (
	workspace_id, region, leader_instance_id, lease_token, epoch,
	health_state, failover_count, acquired_at, expires_at, updated_at
) VALUES (
	$1::uuid, $2, $3, $4, 1,
	'active', 0, NOW(), NOW() + ($5 * INTERVAL '1 millisecond'), NOW()
)
ON CONFLICT (workspace_id, region) DO UPDATE SET
	leader_instance_id = EXCLUDED.leader_instance_id,
	lease_token = CASE
		WHEN cp.region_leases.leader_instance_id = EXCLUDED.leader_instance_id
		     AND cp.region_leases.health_state <> 'fenced'
		     AND cp.region_leases.expires_at > NOW()
		     AND $6 <> ''
		     AND cp.region_leases.lease_token = $6
		THEN cp.region_leases.lease_token
		ELSE EXCLUDED.lease_token
	END,
	epoch = CASE
		WHEN cp.region_leases.leader_instance_id = EXCLUDED.leader_instance_id
		     AND cp.region_leases.health_state <> 'fenced'
		     AND cp.region_leases.expires_at > NOW()
		     AND $6 <> ''
		     AND cp.region_leases.lease_token = $6
		THEN cp.region_leases.epoch
		ELSE cp.region_leases.epoch + 1
	END,
	health_state = 'active',
	acquired_at = CASE
		WHEN cp.region_leases.leader_instance_id = EXCLUDED.leader_instance_id
		     AND cp.region_leases.health_state <> 'fenced'
		     AND cp.region_leases.expires_at > NOW()
		     AND $6 <> ''
		     AND cp.region_leases.lease_token = $6
		THEN cp.region_leases.acquired_at
		ELSE NOW()
	END,
	expires_at = NOW() + ($5 * INTERVAL '1 millisecond'),
	updated_at = NOW()
WHERE cp.region_leases.expires_at <= NOW()
   OR cp.region_leases.health_state = 'fenced'
   OR (cp.region_leases.leader_instance_id = EXCLUDED.leader_instance_id
       AND $6 <> ''
       AND cp.region_leases.lease_token = $6)
RETURNING
	workspace_id::text, region, leader_instance_id, lease_token, epoch,
	health_state, failover_count, acquired_at, expires_at, updated_at`

	sqlSelectRegionLease = `
SELECT
	workspace_id::text, region, leader_instance_id, lease_token, epoch,
	health_state, failover_count, acquired_at, expires_at, updated_at
FROM cp.region_leases
WHERE region = $1`

	sqlSelectRegionLeaseWithNow = `
SELECT
	workspace_id::text, region, leader_instance_id, lease_token, epoch,
	health_state, failover_count, acquired_at, expires_at, updated_at, NOW()
FROM cp.region_leases
WHERE region = $1`

	sqlListRegionLeases = `
SELECT
	workspace_id::text, region, leader_instance_id, lease_token, epoch,
	health_state, failover_count, acquired_at, expires_at, updated_at
FROM cp.region_leases
ORDER BY region ASC`

	sqlFenceSourceRegionLease = `
INSERT INTO cp.region_leases (
	workspace_id, region, leader_instance_id, lease_token, epoch,
	health_state, failover_count, acquired_at, expires_at, updated_at
) VALUES (
	$1::uuid, $2, 'fenced', $3, 1,
	'fenced', 0, NOW(), NOW(), NOW()
)
ON CONFLICT (workspace_id, region) DO UPDATE SET
	health_state = 'fenced',
	lease_token  = $3,
	expires_at   = LEAST(cp.region_leases.expires_at, NOW()),
	updated_at   = NOW()
RETURNING
	workspace_id::text, region, leader_instance_id, lease_token, epoch,
	health_state, failover_count, acquired_at, expires_at, updated_at`

	sqlPromoteTargetRegionLease = `
INSERT INTO cp.region_leases (
	workspace_id, region, leader_instance_id, lease_token, epoch,
	health_state, failover_count, acquired_at, expires_at, updated_at
) VALUES (
	$1::uuid, $2, $3, $4, $5,
	'active', 1, NOW(), NOW() + ($6 * INTERVAL '1 millisecond'), NOW()
)
ON CONFLICT (workspace_id, region) DO UPDATE SET
	leader_instance_id = EXCLUDED.leader_instance_id,
	lease_token        = EXCLUDED.lease_token,
	epoch              = GREATEST(cp.region_leases.epoch, $5 - 1) + 1,
	health_state       = 'active',
	failover_count     = cp.region_leases.failover_count + 1,
	acquired_at        = NOW(),
	expires_at         = NOW() + ($6 * INTERVAL '1 millisecond'),
	updated_at         = NOW()
RETURNING
	workspace_id::text, region, leader_instance_id, lease_token, epoch,
	health_state, failover_count, acquired_at, expires_at, updated_at`
)

var _ FailoverRepository = (*PGXFailoverRepository)(nil)

// PGXFailoverRepository persists regional leases in cp.region_leases via pgxpool.Pool
// with transaction-local PostgreSQL RLS isolation.
type PGXFailoverRepository struct {
	db pgxPool
}

// NewPGXFailoverRepository constructs a PGXFailoverRepository backed by pool.
func NewPGXFailoverRepository(pool *pgxpool.Pool) *PGXFailoverRepository {
	var db pgxPool
	if pool != nil {
		db = pgxPoolAdapter{pool: pool}
	}
	return &PGXFailoverRepository{db: db}
}

func (r *PGXFailoverRepository) withWorkspaceTx(ctx context.Context, ws contracts.WorkspaceID, fn func(tx pgxTx) error) error {
	if r == nil || r.db == nil {
		return errors.New("pgx failover repository pool is nil")
	}
	if err := ws.ValidateUUID(); err != nil {
		return err
	}
	tx, err := r.db.Begin(ctx)
	if err != nil {
		return fmt.Errorf("begin failover tx: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	if err := tx.Exec(ctx, sqlSetLocalWorkspace, ws.String()); err != nil {
		return fmt.Errorf("set local workspace_id: %w", err)
	}
	if err := fn(tx); err != nil {
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("commit failover tx: %w", err)
	}
	return nil
}

func scanRegionLease(row pgx.Row) (domain.RegionLease, error) {
	var (
		wsStr    string
		stateStr string
		lease    domain.RegionLease
	)
	if err := row.Scan(
		&wsStr,
		&lease.Region,
		&lease.LeaderInstanceID,
		&lease.LeaseToken,
		&lease.Epoch,
		&stateStr,
		&lease.FailoverCount,
		&lease.AcquiredAt,
		&lease.ExpiresAt,
		&lease.UpdatedAt,
	); err != nil {
		return domain.RegionLease{}, err
	}
	state, err := domain.ParseRegionHealthState(stateStr)
	if err != nil {
		return domain.RegionLease{}, err
	}
	lease.WorkspaceID = contracts.WorkspaceID(wsStr)
	lease.HealthState = state
	lease.AcquiredAt = lease.AcquiredAt.UTC()
	lease.ExpiresAt = lease.ExpiresAt.UTC()
	lease.UpdatedAt = lease.UpdatedAt.UTC()
	return lease, nil
}

func scanRegionLeaseWithNow(row pgx.Row) (domain.RegionLease, time.Time, error) {
	var (
		wsStr    string
		stateStr string
		dbNow    time.Time
		lease    domain.RegionLease
	)
	if err := row.Scan(
		&wsStr,
		&lease.Region,
		&lease.LeaderInstanceID,
		&lease.LeaseToken,
		&lease.Epoch,
		&stateStr,
		&lease.FailoverCount,
		&lease.AcquiredAt,
		&lease.ExpiresAt,
		&lease.UpdatedAt,
		&dbNow,
	); err != nil {
		return domain.RegionLease{}, time.Time{}, err
	}
	state, err := domain.ParseRegionHealthState(stateStr)
	if err != nil {
		return domain.RegionLease{}, time.Time{}, err
	}
	lease.WorkspaceID = contracts.WorkspaceID(wsStr)
	lease.HealthState = state
	lease.AcquiredAt = lease.AcquiredAt.UTC()
	lease.ExpiresAt = lease.ExpiresAt.UTC()
	lease.UpdatedAt = lease.UpdatedAt.UTC()
	return lease, dbNow.UTC(), nil
}

// AcquireLease atomically acquires, renews (with valid renewal token proof), or takes over
// a regional lease in PostgreSQL. Fresh CSPRNG tokens are ALWAYS generated server-side.
func (r *PGXFailoverRepository) AcquireLease(ctx context.Context, req domain.AcquireLeaseRequest) (domain.RegionLease, error) {
	norm, err := req.ValidateAndNormalize()
	if err != nil {
		return domain.RegionLease{}, err
	}
	freshToken, err := generateLeaseToken()
	if err != nil {
		return domain.RegionLease{}, err
	}

	var acquired domain.RegionLease
	err = r.withWorkspaceTx(ctx, norm.WorkspaceID, func(tx pgxTx) error {
		lease, err := scanRegionLease(tx.QueryRow(
			ctx,
			sqlAcquireRegionLease,
			norm.WorkspaceID.String(),
			norm.Region,
			norm.LeaderInstanceID,
			freshToken,
			norm.TTL.Milliseconds(),
			norm.LeaseToken,
		))
		if err != nil {
			return err
		}
		acquired = lease
		return nil
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return domain.RegionLease{}, domain.ErrLeaseHeldByOther
	}
	if err != nil {
		return domain.RegionLease{}, err
	}
	return acquired, nil
}

// GetLease fetches the current lease for (ws, region) under PostgreSQL RLS.
func (r *PGXFailoverRepository) GetLease(ctx context.Context, ws contracts.WorkspaceID, region string) (domain.RegionLease, error) {
	reg := strings.TrimSpace(region)
	if reg == "" {
		return domain.RegionLease{}, errors.New("region is required")
	}
	var out domain.RegionLease
	err := r.withWorkspaceTx(ctx, ws, func(tx pgxTx) error {
		lease, err := scanRegionLease(tx.QueryRow(ctx, sqlSelectRegionLease, reg))
		if err != nil {
			return err
		}
		out = lease
		return nil
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return domain.RegionLease{}, domain.ErrLeaseNotFound
	}
	if err != nil {
		return domain.RegionLease{}, err
	}
	return out, nil
}

// ListLeases lists all leases visible to ws under PostgreSQL RLS, ordered by region ASC.
func (r *PGXFailoverRepository) ListLeases(ctx context.Context, ws contracts.WorkspaceID) ([]domain.RegionLease, error) {
	out := make([]domain.RegionLease, 0)
	err := r.withWorkspaceTx(ctx, ws, func(tx pgxTx) error {
		rows, err := tx.Query(ctx, sqlListRegionLeases)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			lease, err := scanRegionLease(rows)
			if err != nil {
				return err
			}
			out = append(out, lease)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// ExecuteFailover atomically fences sourceRegion (invalidating its lease_token) and promotes
// targetRegion with a strictly monotonic epoch and fresh CSPRNG token inside one RLS-scoped transaction.
func (r *PGXFailoverRepository) ExecuteFailover(
	ctx context.Context,
	req domain.TriggerFailoverRequest,
	_ string,
) (domain.RegionLease, domain.RegionLease, error) {
	norm, err := req.ValidateAndNormalize()
	if err != nil {
		return domain.RegionLease{}, domain.RegionLease{}, err
	}
	targetToken, err := generateLeaseToken()
	if err != nil {
		return domain.RegionLease{}, domain.RegionLease{}, err
	}
	fencedRand, err := generateLeaseToken()
	if err != nil {
		return domain.RegionLease{}, domain.RegionLease{}, err
	}
	fencedToken := "fenced_" + fencedRand

	var (
		sourceLease domain.RegionLease
		targetLease domain.RegionLease
	)
	err = r.withWorkspaceTx(ctx, norm.WorkspaceID, func(tx pgxTx) error {
		src, err := scanRegionLease(tx.QueryRow(
			ctx,
			sqlFenceSourceRegionLease,
			norm.WorkspaceID.String(),
			norm.SourceRegion,
			fencedToken,
		))
		if err != nil {
			return fmt.Errorf("fence source region %q: %w", norm.SourceRegion, err)
		}
		sourceLease = src

		minNewEpoch := domain.NextFailoverEpoch(src.Epoch, 0)
		dst, err := scanRegionLease(tx.QueryRow(
			ctx,
			sqlPromoteTargetRegionLease,
			norm.WorkspaceID.String(),
			norm.TargetRegion,
			norm.TargetInstanceID,
			targetToken,
			minNewEpoch,
			norm.TTL.Milliseconds(),
		))
		if err != nil {
			return fmt.Errorf("promote target region %q: %w", norm.TargetRegion, err)
		}
		targetLease = dst
		return nil
	})
	if err != nil {
		return domain.RegionLease{}, domain.RegionLease{}, err
	}
	return sourceLease, targetLease, nil
}

// VerifyFencingToken checks whether leaseToken and minEpoch (>= 1) are still authoritative in PostgreSQL.
func (r *PGXFailoverRepository) VerifyFencingToken(
	ctx context.Context,
	ws contracts.WorkspaceID,
	region string,
	leaseToken string,
	minEpoch int64,
) (domain.FencingVerificationResult, error) {
	reg := strings.TrimSpace(region)
	if reg == "" {
		return domain.FencingVerificationResult{}, errors.New("region is required")
	}

	var (
		foundLease *domain.RegionLease
		dbNow      = time.Now().UTC()
	)
	err := r.withWorkspaceTx(ctx, ws, func(tx pgxTx) error {
		lease, now, err := scanRegionLeaseWithNow(tx.QueryRow(ctx, sqlSelectRegionLeaseWithNow, reg))
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		copied := lease
		foundLease = &copied
		if !now.IsZero() {
			dbNow = now
		}
		return nil
	})
	if err != nil {
		return domain.FencingVerificationResult{}, err
	}
	return domain.VerifyLeaseFencing(ws, reg, foundLease, leaseToken, minEpoch, dbNow), nil
}
