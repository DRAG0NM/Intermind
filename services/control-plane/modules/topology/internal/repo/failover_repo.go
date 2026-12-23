package repo

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/DRAG0NM/Intermind/services/control-plane/modules/topology/internal/domain"
	"github.com/DRAG0NM/Intermind/services/control-plane/pkg/contracts"
)

// FailoverRepository persists regional leadership leases and executes atomic failover transitions.
type FailoverRepository interface {
	AcquireLease(ctx context.Context, req domain.AcquireLeaseRequest) (domain.RegionLease, error)
	GetLease(ctx context.Context, ws contracts.WorkspaceID, region string) (domain.RegionLease, error)
	ListLeases(ctx context.Context, ws contracts.WorkspaceID) ([]domain.RegionLease, error)
	ExecuteFailover(ctx context.Context, req domain.TriggerFailoverRequest, newLeaseToken string) (sourceLease domain.RegionLease, targetLease domain.RegionLease, err error)
	VerifyFencingToken(ctx context.Context, ws contracts.WorkspaceID, region string, leaseToken string, minEpoch int64) (domain.FencingVerificationResult, error)
}

var _ FailoverRepository = (*InMemoryFailoverRepo)(nil)

// InMemoryFailoverRepo is a thread-safe in-memory FailoverRepository used in tests and
// local runs when PostgreSQL is not configured.
type InMemoryFailoverRepo struct {
	mu     sync.RWMutex
	leases map[contracts.WorkspaceID]map[string]domain.RegionLease
	nowFn  func() time.Time
}

// NewInMemoryFailoverRepo constructs a thread-safe InMemoryFailoverRepo.
func NewInMemoryFailoverRepo() *InMemoryFailoverRepo {
	return &InMemoryFailoverRepo{
		leases: make(map[contracts.WorkspaceID]map[string]domain.RegionLease),
		nowFn:  func() time.Time { return time.Now().UTC() },
	}
}

// WithClock overrides the clock used for lease expiry and timestamps (primarily for deterministic tests).
func (r *InMemoryFailoverRepo) WithClock(nowFn func() time.Time) *InMemoryFailoverRepo {
	if nowFn != nil {
		r.mu.Lock()
		r.nowFn = nowFn
		r.mu.Unlock()
	}
	return r
}

func (r *InMemoryFailoverRepo) nowUTC() time.Time {
	if r.nowFn != nil {
		return r.nowFn().UTC()
	}
	return time.Now().UTC()
}

func generateLeaseToken() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("generate fencing lease token: %w", err)
	}
	return "ftok_" + hex.EncodeToString(b[:]), nil
}

// AcquireLease atomically acquires, renews (same active leader presenting valid proof token),
// or takes over (expired or fenced) a regional leadership lease.
// On every new acquisition or takeover, a fresh CSPRNG lease_token is ALWAYS generated server-side
// and any client-supplied lease_token is ignored so an old token can never be re-used.
func (r *InMemoryFailoverRepo) AcquireLease(_ context.Context, req domain.AcquireLeaseRequest) (domain.RegionLease, error) {
	norm, err := req.ValidateAndNormalize()
	if err != nil {
		return domain.RegionLease{}, err
	}
	freshToken, err := generateLeaseToken()
	if err != nil {
		return domain.RegionLease{}, err
	}

	r.mu.Lock()
	defer r.mu.Unlock()

	now := r.nowUTC()
	wsMap, ok := r.leases[norm.WorkspaceID]
	if !ok {
		wsMap = make(map[string]domain.RegionLease)
		r.leases[norm.WorkspaceID] = wsMap
	}

	existing, exists := wsMap[norm.Region]
	if !exists {
		lease := domain.RegionLease{
			WorkspaceID:      norm.WorkspaceID,
			Region:           norm.Region,
			LeaderInstanceID: norm.LeaderInstanceID,
			LeaseToken:       freshToken,
			Epoch:            1,
			HealthState:      domain.RegionHealthActive,
			FailoverCount:    0,
			AcquiredAt:       now,
			ExpiresAt:        now.Add(norm.TTL),
			UpdatedAt:        now,
		}
		wsMap[norm.Region] = lease
		return lease, nil
	}

	if !existing.CanTakeOver(norm.LeaderInstanceID, now) {
		return domain.RegionLease{}, domain.ErrLeaseHeldByOther
	}

	// Active, non-expired, non-fenced same-leader renewal requires matching lease_token as proof.
	sameActiveLeader := existing.LeaderInstanceID == norm.LeaderInstanceID &&
		existing.HealthState != domain.RegionHealthFenced &&
		!existing.IsExpired(now)

	if sameActiveLeader {
		if !existing.MatchesToken(norm.LeaseToken) {
			return domain.RegionLease{}, domain.ErrStaleFencingToken
		}
		next := existing
		next.ExpiresAt = now.Add(norm.TTL)
		next.UpdatedAt = now
		wsMap[norm.Region] = next
		return next, nil
	}

	// Expired or fenced takeover: ALWAYS increment epoch and unconditionally rotate to freshToken.
	next := existing
	next.LeaderInstanceID = norm.LeaderInstanceID
	next.LeaseToken = freshToken
	next.Epoch = existing.Epoch + 1
	next.HealthState = domain.RegionHealthActive
	next.AcquiredAt = now
	next.ExpiresAt = now.Add(norm.TTL)
	next.UpdatedAt = now
	wsMap[norm.Region] = next
	return next, nil
}

// GetLease returns the current lease for (ws, region) or domain.ErrLeaseNotFound.
func (r *InMemoryFailoverRepo) GetLease(_ context.Context, ws contracts.WorkspaceID, region string) (domain.RegionLease, error) {
	if err := ws.Validate(); err != nil {
		return domain.RegionLease{}, err
	}
	reg := strings.TrimSpace(region)
	if reg == "" {
		return domain.RegionLease{}, fmt.Errorf("region is required")
	}

	r.mu.RLock()
	defer r.mu.RUnlock()

	wsMap, ok := r.leases[ws]
	if !ok {
		return domain.RegionLease{}, domain.ErrLeaseNotFound
	}
	lease, found := wsMap[reg]
	if !found {
		return domain.RegionLease{}, domain.ErrLeaseNotFound
	}
	return lease, nil
}

// ListLeases returns all leases for ws sorted deterministically by region.
func (r *InMemoryFailoverRepo) ListLeases(_ context.Context, ws contracts.WorkspaceID) ([]domain.RegionLease, error) {
	if err := ws.Validate(); err != nil {
		return nil, err
	}

	r.mu.RLock()
	defer r.mu.RUnlock()

	wsMap, ok := r.leases[ws]
	if !ok || len(wsMap) == 0 {
		return []domain.RegionLease{}, nil
	}
	out := make([]domain.RegionLease, 0, len(wsMap))
	for _, lease := range wsMap {
		out = append(out, lease)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Region < out[j].Region })
	return out, nil
}

// ExecuteFailover atomically fences the source region (rotating/invalidating its token)
// and promotes the target region with a strictly monotonic epoch, fresh CSPRNG token, and incremented failover_count.
func (r *InMemoryFailoverRepo) ExecuteFailover(
	_ context.Context,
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
	fencedToken, err := generateLeaseToken()
	if err != nil {
		return domain.RegionLease{}, domain.RegionLease{}, err
	}

	r.mu.Lock()
	defer r.mu.Unlock()

	now := r.nowUTC()
	wsMap, ok := r.leases[norm.WorkspaceID]
	if !ok {
		wsMap = make(map[string]domain.RegionLease)
		r.leases[norm.WorkspaceID] = wsMap
	}

	srcLease, srcExists := wsMap[norm.SourceRegion]
	if !srcExists {
		srcLease = domain.RegionLease{
			WorkspaceID:      norm.WorkspaceID,
			Region:           norm.SourceRegion,
			LeaderInstanceID: "fenced",
			LeaseToken:       "fenced_" + fencedToken,
			Epoch:            1,
			HealthState:      domain.RegionHealthFenced,
			FailoverCount:    0,
			AcquiredAt:       now,
			ExpiresAt:        now,
			UpdatedAt:        now,
		}
	} else {
		srcLease.HealthState = domain.RegionHealthFenced
		srcLease.LeaseToken = "fenced_" + fencedToken
		if srcLease.ExpiresAt.After(now) {
			srcLease.ExpiresAt = now
		}
		srcLease.UpdatedAt = now
	}
	wsMap[norm.SourceRegion] = srcLease

	var existingTargetEpoch int64
	var existingFailoverCount int64
	if prevTarget, exists := wsMap[norm.TargetRegion]; exists {
		existingTargetEpoch = prevTarget.Epoch
		existingFailoverCount = prevTarget.FailoverCount
	}

	newEpoch := domain.NextFailoverEpoch(srcLease.Epoch, existingTargetEpoch)
	targetLease := domain.RegionLease{
		WorkspaceID:      norm.WorkspaceID,
		Region:           norm.TargetRegion,
		LeaderInstanceID: norm.TargetInstanceID,
		LeaseToken:       targetToken,
		Epoch:            newEpoch,
		HealthState:      domain.RegionHealthActive,
		FailoverCount:    existingFailoverCount + 1,
		AcquiredAt:       now,
		ExpiresAt:        now.Add(norm.TTL),
		UpdatedAt:        now,
	}
	wsMap[norm.TargetRegion] = targetLease

	return srcLease, targetLease, nil
}

// VerifyFencingToken verifies that leaseToken and minEpoch remain authoritative for (ws, region).
func (r *InMemoryFailoverRepo) VerifyFencingToken(
	_ context.Context,
	ws contracts.WorkspaceID,
	region string,
	leaseToken string,
	minEpoch int64,
) (domain.FencingVerificationResult, error) {
	if err := ws.Validate(); err != nil {
		return domain.FencingVerificationResult{}, err
	}
	reg := strings.TrimSpace(region)
	if reg == "" {
		return domain.FencingVerificationResult{}, fmt.Errorf("region is required")
	}

	r.mu.RLock()
	defer r.mu.RUnlock()

	now := r.nowUTC()
	var leasePtr *domain.RegionLease
	if wsMap, ok := r.leases[ws]; ok {
		if lease, found := wsMap[reg]; found {
			copied := lease
			leasePtr = &copied
		}
	}
	return domain.VerifyLeaseFencing(ws, reg, leasePtr, leaseToken, minEpoch, now), nil
}
