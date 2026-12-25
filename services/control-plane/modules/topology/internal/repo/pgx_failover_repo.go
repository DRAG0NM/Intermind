package repo

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/DRAG0NM/Intermind/services/control-plane/kernel"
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

	sqlSelectRegionLeaseForUpdate = `
SELECT
	workspace_id::text, region, leader_instance_id, lease_token, epoch,
	health_state, failover_count, acquired_at, expires_at, updated_at, NOW()
FROM cp.region_leases
WHERE region = $1
FOR UPDATE`

	sqlInsertFailoverExecutionPlaceholder = `
INSERT INTO cp.failover_executions (
	workspace_id, idempotency_key, source_region, target_region, new_epoch, result_json
) VALUES (
	$1::uuid, $2, $3, $4, 0, $5::jsonb
)
ON CONFLICT (workspace_id, idempotency_key) DO NOTHING
RETURNING idempotency_key`

	sqlSelectFailoverExecutionForUpdate = `
SELECT source_region, target_region, new_epoch, result_json
FROM cp.failover_executions
WHERE idempotency_key = $1
FOR UPDATE`

	sqlFinalizeFailoverExecution = `
UPDATE cp.failover_executions
SET new_epoch   = $2,
    result_json = $3::jsonb
WHERE idempotency_key = $1`

	sqlUpsertFailoverPendingOutboxWorkspace = `
INSERT INTO cp.outbox_pending_workspaces (workspace_id, updated_at)
VALUES ($1::uuid, NOW())
ON CONFLICT (workspace_id) DO UPDATE SET updated_at = NOW()`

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

type storedFailoverExecution struct {
	Fingerprint string             `json:"fingerprint"`
	SourceLease domain.RegionLease `json:"source_lease"`
	TargetLease domain.RegionLease `json:"target_lease"`
}

// ExecuteFailover atomically validates expected_epoch, active lease_token, and idempotency_key
// inside a single SELECT ... FOR UPDATE RLS-scoped PostgreSQL transaction, fencing sourceRegion
// and promoting targetRegion with a strictly monotonic epoch (H3-05).
func (r *PGXFailoverRepository) ExecuteFailover(
	ctx context.Context,
	req domain.TriggerFailoverRequest,
	newLeaseToken string,
) (domain.RegionLease, domain.RegionLease, error) {
	src, dst, _, err := r.ExecuteFailoverAtomic(ctx, req, newLeaseToken)
	return src, dst, err
}

// ExecuteFailoverAtomic executes failover inside a single SELECT ... FOR UPDATE transaction,
// enforcing cp.failover_executions idempotency, expected_epoch, and lease_token/force_fence
// atomically so concurrent replicas sharing PostgreSQL 17 never double-execute a failover (H3-05).
func (r *PGXFailoverRepository) ExecuteFailoverAtomic(
	ctx context.Context,
	req domain.TriggerFailoverRequest,
	newLeaseToken string,
) (domain.RegionLease, domain.RegionLease, bool, error) {
	return r.ExecuteFailoverAtomicWithOutbox(ctx, req, newLeaseToken, nil)
}

// ExecuteFailoverAtomicWithOutbox executes failover and (when !replayed and buildOutbox != nil)
// inserts the resulting kernel.OutboxRecord into cp.outbox_events and upserts
// cp.outbox_pending_workspaces within the SAME RLS-scoped PostgreSQL transaction (M4-03).
// Any outbox build or insert error rolls back the entire failover transition atomically.
func (r *PGXFailoverRepository) ExecuteFailoverAtomicWithOutbox(
	ctx context.Context,
	req domain.TriggerFailoverRequest,
	_ string,
	buildOutbox func(sourceLease, targetLease domain.RegionLease) (kernel.OutboxRecord, error),
) (domain.RegionLease, domain.RegionLease, bool, error) {
	norm, err := req.ValidateAndNormalize()
	if err != nil {
		return domain.RegionLease{}, domain.RegionLease{}, false, err
	}
	targetToken, err := generateLeaseToken()
	if err != nil {
		return domain.RegionLease{}, domain.RegionLease{}, false, err
	}
	fencedRand, err := generateLeaseToken()
	if err != nil {
		return domain.RegionLease{}, domain.RegionLease{}, false, err
	}
	fencedToken := "fenced_" + fencedRand
	reqFP := domain.FailoverRequestFingerprint(norm)

	var (
		sourceLease domain.RegionLease
		targetLease domain.RegionLease
		replayed    bool
	)
	err = r.withWorkspaceTx(ctx, norm.WorkspaceID, func(tx pgxTx) error {
		if norm.IdempotencyKey != "" {
			placeholderJSON, mErr := json.Marshal(storedFailoverExecution{Fingerprint: reqFP})
			if mErr != nil {
				return fmt.Errorf("marshal failover placeholder: %w", mErr)
			}
			var insertedKey string
			insErr := tx.QueryRow(
				ctx,
				sqlInsertFailoverExecutionPlaceholder,
				norm.WorkspaceID.String(),
				norm.IdempotencyKey,
				norm.SourceRegion,
				norm.TargetRegion,
				placeholderJSON,
			).Scan(&insertedKey)
			if errors.Is(insErr, pgx.ErrNoRows) {
				var (
					storedSrc   string
					storedDst   string
					storedEpoch int64
					resultRaw   []byte
				)
				if err := tx.QueryRow(ctx, sqlSelectFailoverExecutionForUpdate, norm.IdempotencyKey).Scan(
					&storedSrc,
					&storedDst,
					&storedEpoch,
					&resultRaw,
				); err != nil {
					return fmt.Errorf("load existing failover execution %q: %w", norm.IdempotencyKey, err)
				}
				var stored storedFailoverExecution
				if len(resultRaw) > 0 {
					if err := json.Unmarshal(resultRaw, &stored); err != nil {
						return fmt.Errorf("decode failover execution %q: %w", norm.IdempotencyKey, err)
					}
				}
				if stored.Fingerprint != reqFP || storedSrc != norm.SourceRegion || storedDst != norm.TargetRegion {
					return fmt.Errorf("%w: key %q", domain.ErrIdempotencyConflict, norm.IdempotencyKey)
				}
				sourceLease = stored.SourceLease
				targetLease = stored.TargetLease
				replayed = true
				return nil
			}
			if insErr != nil {
				return fmt.Errorf("claim failover idempotency key %q: %w", norm.IdempotencyKey, insErr)
			}
		}

		// Lock source region lease row inside the same transaction to prevent concurrent TOCTOU races.
		srcCur, dbNow, srcErr := scanRegionLeaseWithNow(tx.QueryRow(ctx, sqlSelectRegionLeaseForUpdate, norm.SourceRegion))
		switch {
		case srcErr == nil:
			if norm.ExpectedEpoch < 1 || norm.ExpectedEpoch != srcCur.Epoch {
				return fmt.Errorf("%w: expected %d, current source epoch is %d", domain.ErrEpochMismatch, norm.ExpectedEpoch, srcCur.Epoch)
			}
			if srcCur.HealthState == domain.RegionHealthFenced {
				if !norm.ForceFence {
					return fmt.Errorf("%w: source region %q is already fenced", domain.ErrFailoverAuthRequired, norm.SourceRegion)
				}
			} else if !srcCur.IsExpired(dbNow) {
				if !norm.ForceFence && !srcCur.MatchesToken(norm.LeaseToken) {
					return domain.ErrFailoverAuthRequired
				}
			}
		case errors.Is(srcErr, pgx.ErrNoRows):
			if norm.ExpectedEpoch != 0 {
				return fmt.Errorf("%w: source region %q has no lease (expected_epoch=%d)", domain.ErrEpochMismatch, norm.SourceRegion, norm.ExpectedEpoch)
			}
			if !norm.ForceFence {
				return domain.ErrFailoverAuthRequired
			}
		default:
			return fmt.Errorf("lock source region lease %q: %w", norm.SourceRegion, srcErr)
		}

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

		if norm.IdempotencyKey != "" {
			finalJSON, mErr := json.Marshal(storedFailoverExecution{
				Fingerprint: reqFP,
				SourceLease: sourceLease,
				TargetLease: targetLease,
			})
			if mErr != nil {
				return fmt.Errorf("marshal failover execution result: %w", mErr)
			}
			if err := tx.Exec(ctx, sqlFinalizeFailoverExecution, norm.IdempotencyKey, targetLease.Epoch, finalJSON); err != nil {
				return fmt.Errorf("finalize failover execution %q: %w", norm.IdempotencyKey, err)
			}
		}
		if !replayed && buildOutbox != nil {
			rec, bErr := buildOutbox(sourceLease, targetLease)
			if bErr != nil {
				return fmt.Errorf("build failover outbox record: %w", bErr)
			}
			recWS := rec.WorkspaceID
			if recWS == "" {
				recWS = norm.WorkspaceID
			} else if recWS != norm.WorkspaceID {
				return fmt.Errorf("failover outbox workspace mismatch: got %q, want %q", recWS, norm.WorkspaceID)
			}
			payload := rec.Payload
			if len(payload) == 0 {
				payload = json.RawMessage(`{}`)
			}
			createdAt := rec.CreatedAt.UTC()
			if createdAt.IsZero() {
				createdAt = time.Now().UTC()
			}
			nextRetryAt := rec.NextRetryAt.UTC()
			if nextRetryAt.IsZero() {
				nextRetryAt = createdAt
			}
			if err := tx.Exec(
				ctx,
				sqlInsertTopologyOutbox,
				rec.ID,
				recWS.String(),
				rec.EventType,
				rec.Subject,
				rec.AggregateURN,
				[]byte(payload),
				createdAt,
				nextRetryAt,
			); err != nil {
				return fmt.Errorf("insert failover outbox %q: %w", rec.ID, err)
			}
			if err := tx.Exec(ctx, sqlUpsertFailoverPendingOutboxWorkspace, recWS.String()); err != nil {
				return fmt.Errorf("upsert failover pending outbox workspace %q: %w", recWS.String(), err)
			}
		}
		return nil
	})
	if err != nil {
		return domain.RegionLease{}, domain.RegionLease{}, false, err
	}
	return sourceLease, targetLease, replayed, nil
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
