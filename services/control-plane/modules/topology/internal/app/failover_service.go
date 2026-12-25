package app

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

	"github.com/DRAG0NM/Intermind/services/control-plane/kernel"
	"github.com/DRAG0NM/Intermind/services/control-plane/modules/topology/internal/domain"
	"github.com/DRAG0NM/Intermind/services/control-plane/pkg/contracts"
)

const (
	EventTypeRegionFailover = "topology.region.failover.v1"
)

// FailoverRepository defines storage operations required by FailoverService.
type FailoverRepository interface {
	AcquireLease(ctx context.Context, req domain.AcquireLeaseRequest) (domain.RegionLease, error)
	GetLease(ctx context.Context, ws contracts.WorkspaceID, region string) (domain.RegionLease, error)
	ListLeases(ctx context.Context, ws contracts.WorkspaceID) ([]domain.RegionLease, error)
	ExecuteFailover(ctx context.Context, req domain.TriggerFailoverRequest, newLeaseToken string) (sourceLease domain.RegionLease, targetLease domain.RegionLease, err error)
	VerifyFencingToken(ctx context.Context, ws contracts.WorkspaceID, region string, leaseToken string, minEpoch int64) (domain.FencingVerificationResult, error)
}

// TransactionalFailoverRepository enforces expected_epoch, active lease_token, and
// idempotency_key atomically inside a single database transaction (H3-05).
type TransactionalFailoverRepository interface {
	ExecuteFailoverAtomic(ctx context.Context, req domain.TriggerFailoverRequest, newLeaseToken string) (sourceLease domain.RegionLease, targetLease domain.RegionLease, replayed bool, err error)
}

// TopologyGraphProvider supplies workspace topology nodes for failover reroute planning.
// Both *app.Service and TopologyRepository implement this interface.
type TopologyGraphProvider interface {
	ListGraph(ctx context.Context, ws contracts.WorkspaceID) ([]domain.TopologyNode, []domain.TopologyEdge, error)
}

type failoverIdemEntry struct {
	fingerprint string
	result      domain.FailoverResult
}

// FailoverService coordinates multi-region lease election, fencing token verification,
// and active-active regional failover with topology reroute planning.
type FailoverService struct {
	repo              FailoverRepository
	topology          TopologyGraphProvider
	publisher         kernel.EventPublisher
	outboxStore       kernel.OutboxWriter
	outboxRelayActive bool
	mu                sync.Mutex
	idempotent        map[string]failoverIdemEntry
}

// NewFailoverService creates a FailoverService wired to repo, topology provider, and optional publisher.
// When repo is nil, an internal thread-safe in-memory failover store is used.
func NewFailoverService(
	repo FailoverRepository,
	topology TopologyGraphProvider,
	publisher kernel.EventPublisher,
) *FailoverService {
	if repo == nil {
		repo = newMemoryFailoverRepo()
	}
	return &FailoverService{
		repo:       repo,
		topology:   topology,
		publisher:  publisher,
		idempotent: make(map[string]failoverIdemEntry),
	}
}

// WithRepository replaces the backing FailoverRepository (e.g., when wiring pgxpool).
func (s *FailoverService) WithRepository(repo FailoverRepository) *FailoverService {
	if repo != nil {
		s.repo = repo
	}
	return s
}

// WithOutboxStore routes region.failover events through the configured outboxStore
// and suppresses direct publisher.Publish calls to avoid double-publishing (H3-04).
func (s *FailoverService) WithOutboxStore(store kernel.OutboxWriter) *FailoverService {
	if store != nil {
		s.outboxStore = store
		s.outboxRelayActive = true
	}
	return s
}

// WithOutboxRelayActive suppresses direct publisher.Publish calls when OutboxRelay is active.
func (s *FailoverService) WithOutboxRelayActive(active bool) *FailoverService {
	s.outboxRelayActive = active
	return s
}

func newFencingToken() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("generate fencing token: %w", err)
	}
	return "ftok_" + hex.EncodeToString(b[:]), nil
}

// AcquireLease acquires, renews (requiring valid proof token), or takes over a regional leadership lease.
// Fresh CSPRNG tokens are always generated server-side on acquisition/takeover.
func (s *FailoverService) AcquireLease(ctx context.Context, req domain.AcquireLeaseRequest) (domain.RegionLease, error) {
	if s == nil || s.repo == nil {
		return domain.RegionLease{}, errors.New("failover repository is nil")
	}
	norm, err := req.ValidateAndNormalize()
	if err != nil {
		return domain.RegionLease{}, err
	}
	return s.repo.AcquireLease(ctx, norm)
}

// GetLease returns the current regional lease for (ws, region).
func (s *FailoverService) GetLease(ctx context.Context, ws contracts.WorkspaceID, region string) (domain.RegionLease, error) {
	if s == nil || s.repo == nil {
		return domain.RegionLease{}, errors.New("failover repository is nil")
	}
	if err := ws.Validate(); err != nil {
		return domain.RegionLease{}, err
	}
	reg := strings.TrimSpace(region)
	if reg == "" {
		return domain.RegionLease{}, errors.New("region is required")
	}
	return s.repo.GetLease(ctx, ws, reg)
}

// ListLeases returns all regional leases for ws sorted by region.
func (s *FailoverService) ListLeases(ctx context.Context, ws contracts.WorkspaceID) ([]domain.RegionLease, error) {
	if s == nil || s.repo == nil {
		return nil, errors.New("failover repository is nil")
	}
	if err := ws.Validate(); err != nil {
		return nil, err
	}
	return s.repo.ListLeases(ctx, ws)
}

// VerifyFencingToken verifies that a presented fencing token and minEpoch (>= 1) remain authoritative.
func (s *FailoverService) VerifyFencingToken(
	ctx context.Context,
	ws contracts.WorkspaceID,
	region string,
	leaseToken string,
	minEpoch int64,
) (domain.FencingVerificationResult, error) {
	if s == nil || s.repo == nil {
		return domain.FencingVerificationResult{}, errors.New("failover repository is nil")
	}
	if err := ws.Validate(); err != nil {
		return domain.FencingVerificationResult{}, err
	}
	reg := strings.TrimSpace(region)
	if reg == "" {
		return domain.FencingVerificationResult{}, errors.New("region is required")
	}
	return s.repo.VerifyFencingToken(ctx, ws, reg, leaseToken, minEpoch)
}

func failoverFingerprint(req domain.TriggerFailoverRequest) string {
	return domain.FailoverRequestFingerprint(req)
}

// TriggerRegionFailover computes impacted clusters/services in SourceRegion from the topology graph
// and either previews the reroute plan (DryRun=true) or atomically fences SourceRegion and promotes
// TargetRegion with a strictly monotonic epoch (control-plane lease transition only).
func (s *FailoverService) TriggerRegionFailover(ctx context.Context, req domain.TriggerFailoverRequest) (domain.FailoverResult, error) {
	if s == nil || s.repo == nil {
		return domain.FailoverResult{}, errors.New("failover repository is nil")
	}
	norm, err := req.ValidateAndNormalize()
	if err != nil {
		return domain.FailoverResult{}, err
	}

	var nodes []domain.TopologyNode
	if s.topology != nil {
		var listErr error
		nodes, _, listErr = s.topology.ListGraph(ctx, norm.WorkspaceID)
		if listErr != nil {
			return domain.FailoverResult{}, fmt.Errorf("load workspace topology for failover plan: %w", listErr)
		}
	}
	impactedClusters, rerouteTargets := domain.BuildFailoverReroutePlan(nodes, norm.SourceRegion, norm.TargetRegion)

	if norm.DryRun {
		return s.previewFailover(ctx, norm, impactedClusters, rerouteTargets)
	}

	token, err := newFencingToken()
	if err != nil {
		return domain.FailoverResult{}, err
	}

	var (
		sourceLease domain.RegionLease
		targetLease domain.RegionLease
		replayed    bool
	)

	if txRepo, ok := s.repo.(TransactionalFailoverRepository); ok {
		// Transactional repository enforces idempotency_key, expected_epoch, and lease_token
		// inside a single SELECT ... FOR UPDATE transaction (H3-05).
		sourceLease, targetLease, replayed, err = txRepo.ExecuteFailoverAtomic(ctx, norm, token)
		if err != nil {
			return domain.FailoverResult{}, err
		}
	} else {
		s.mu.Lock()
		defer s.mu.Unlock()

		var idemCacheKey, fp string
		if norm.IdempotencyKey != "" {
			idemCacheKey = norm.WorkspaceID.String() + "|failover|" + norm.IdempotencyKey
			fp = failoverFingerprint(norm)
			if entry, exists := s.idempotent[idemCacheKey]; exists {
				if entry.fingerprint != fp {
					return domain.FailoverResult{}, fmt.Errorf("%w: key %q", domain.ErrIdempotencyConflict, norm.IdempotencyKey)
				}
				replayedRes := entry.result
				replayedRes.Replayed = true
				return replayedRes, nil
			}
		}

		srcLeaseCur, srcErr := s.repo.GetLease(ctx, norm.WorkspaceID, norm.SourceRegion)
		if srcErr == nil {
			if norm.ExpectedEpoch < 1 || norm.ExpectedEpoch != srcLeaseCur.Epoch {
				return domain.FailoverResult{}, fmt.Errorf("%w: expected %d, current source epoch is %d", domain.ErrEpochMismatch, norm.ExpectedEpoch, srcLeaseCur.Epoch)
			}
			if srcLeaseCur.HealthState == domain.RegionHealthFenced {
				if !norm.ForceFence {
					return domain.FailoverResult{}, fmt.Errorf("%w: source region %q is already fenced", domain.ErrFailoverAuthRequired, norm.SourceRegion)
				}
			} else if !srcLeaseCur.IsExpired(time.Now().UTC()) {
				if !norm.ForceFence && !srcLeaseCur.MatchesToken(norm.LeaseToken) {
					return domain.FailoverResult{}, domain.ErrFailoverAuthRequired
				}
			}
		} else if errors.Is(srcErr, domain.ErrLeaseNotFound) {
			if norm.ExpectedEpoch != 0 {
				return domain.FailoverResult{}, fmt.Errorf("%w: source region %q has no lease (expected_epoch=%d)", domain.ErrEpochMismatch, norm.SourceRegion, norm.ExpectedEpoch)
			}
			if !norm.ForceFence {
				return domain.FailoverResult{}, domain.ErrFailoverAuthRequired
			}
		} else {
			return domain.FailoverResult{}, srcErr
		}

		sourceLease, targetLease, err = s.repo.ExecuteFailover(ctx, norm, token)
		if err != nil {
			return domain.FailoverResult{}, err
		}

		res := domain.FailoverResult{
			WorkspaceID:           norm.WorkspaceID,
			SourceRegion:          norm.SourceRegion,
			TargetRegion:          norm.TargetRegion,
			DryRun:                false,
			ForceFenced:           norm.ForceFence,
			DataPlaneSwitched:     false,
			ControlPlaneLeaseOnly: true,
			Reason:                norm.Reason,
			PreviousEpoch:         sourceLease.Epoch,
			NewEpoch:              targetLease.Epoch,
			SourceLease:           &sourceLease,
			TargetLease:           targetLease,
			ImpactedClusters:      impactedClusters,
			ImpactedServices:      domain.RerouteServiceURNs(rerouteTargets),
			RerouteTargets:        rerouteTargets,
			ImpactedEntityCount:   len(rerouteTargets),
			ExecutedAt:            targetLease.UpdatedAt,
		}
		if err := s.emitFailoverEvent(ctx, norm, res); err != nil {
			return domain.FailoverResult{}, err
		}
		if idemCacheKey != "" {
			s.idempotent[idemCacheKey] = failoverIdemEntry{fingerprint: fp, result: res}
		}
		return res, nil
	}

	res := domain.FailoverResult{
		WorkspaceID:           norm.WorkspaceID,
		SourceRegion:          norm.SourceRegion,
		TargetRegion:          norm.TargetRegion,
		DryRun:                false,
		Replayed:              replayed,
		ForceFenced:           norm.ForceFence,
		DataPlaneSwitched:     false,
		ControlPlaneLeaseOnly: true,
		Reason:                norm.Reason,
		PreviousEpoch:         sourceLease.Epoch,
		NewEpoch:              targetLease.Epoch,
		SourceLease:           &sourceLease,
		TargetLease:           targetLease,
		ImpactedClusters:      impactedClusters,
		ImpactedServices:      domain.RerouteServiceURNs(rerouteTargets),
		RerouteTargets:        rerouteTargets,
		ImpactedEntityCount:   len(rerouteTargets),
		ExecutedAt:            targetLease.UpdatedAt,
	}

	if !replayed {
		if err := s.emitFailoverEvent(ctx, norm, res); err != nil {
			return domain.FailoverResult{}, err
		}
	}
	return res, nil
}

func (s *FailoverService) emitFailoverEvent(ctx context.Context, norm domain.TriggerFailoverRequest, res domain.FailoverResult) error {
	if s.outboxStore == nil && (s.publisher == nil || s.outboxRelayActive) {
		return nil
	}
	subject, err := kernel.BuildSubject(norm.WorkspaceID, "topology", "region_failover")
	if err != nil {
		return err
	}
	evt, err := kernel.NewCloudEvent(norm.WorkspaceID, EventSourceTopology, EventTypeRegionFailover, subject, map[string]any{
		"source_region":            res.SourceRegion,
		"target_region":            res.TargetRegion,
		"previous_epoch":           res.PreviousEpoch,
		"new_epoch":                res.NewEpoch,
		"target_instance_id":       res.TargetLease.LeaderInstanceID,
		"failover_count":           res.TargetLease.FailoverCount,
		"force_fenced":             res.ForceFenced,
		"data_plane_switched":      false,
		"control_plane_lease_only": true,
		"idempotency_key":          norm.IdempotencyKey,
		"impacted_clusters":        res.ImpactedClusters,
		"impacted_services":        res.ImpactedServices,
		"impacted_entity_count":    res.ImpactedEntityCount,
		"reason":                   res.Reason,
		"executed_at":              res.ExecutedAt.Format(time.RFC3339Nano),
	})
	if err != nil {
		return err
	}
	if s.outboxStore != nil {
		payload, err := json.Marshal(evt)
		if err != nil {
			return err
		}
		rec := kernel.OutboxRecord{
			ID:           evt.ID,
			WorkspaceID:  norm.WorkspaceID,
			EventType:    evt.Type,
			Subject:      evt.Subject,
			AggregateURN: fmt.Sprintf("urn:region:%s->%s", res.SourceRegion, res.TargetRegion),
			Payload:      payload,
			CreatedAt:    evt.Time,
		}
		if err := s.outboxStore.Append(ctx, rec); err != nil {
			return err
		}
	}
	// Only publish directly when OutboxRelay is NOT active (prevents double-publish).
	if s.publisher != nil && !s.outboxRelayActive {
		if err := s.publisher.Publish(ctx, evt); err != nil {
			return err
		}
	}
	return nil
}

func (s *FailoverService) previewFailover(
	ctx context.Context,
	norm domain.TriggerFailoverRequest,
	impactedClusters []string,
	rerouteTargets []domain.RerouteTarget,
) (domain.FailoverResult, error) {
	now := time.Now().UTC()

	var (
		srcLeasePtr   *domain.RegionLease
		srcEpoch      int64
		prevTgtEpoch  int64
		prevFailovers int64
	)

	if src, err := s.repo.GetLease(ctx, norm.WorkspaceID, norm.SourceRegion); err == nil {
		srcEpoch = src.Epoch
		projectedSrc := src
		projectedSrc.HealthState = domain.RegionHealthFenced
		if projectedSrc.ExpiresAt.After(now) {
			projectedSrc.ExpiresAt = now
		}
		projectedSrc.UpdatedAt = now
		srcLeasePtr = &projectedSrc
	} else if !errors.Is(err, domain.ErrLeaseNotFound) {
		return domain.FailoverResult{}, err
	}

	if dst, err := s.repo.GetLease(ctx, norm.WorkspaceID, norm.TargetRegion); err == nil {
		prevTgtEpoch = dst.Epoch
		prevFailovers = dst.FailoverCount
	} else if !errors.Is(err, domain.ErrLeaseNotFound) {
		return domain.FailoverResult{}, err
	}

	effectiveSrcEpoch := srcEpoch
	if effectiveSrcEpoch < 1 {
		effectiveSrcEpoch = 1
	}
	newEpoch := domain.NextFailoverEpoch(effectiveSrcEpoch, prevTgtEpoch)

	projectedTarget := domain.RegionLease{
		WorkspaceID:      norm.WorkspaceID,
		Region:           norm.TargetRegion,
		LeaderInstanceID: norm.TargetInstanceID,
		LeaseToken:       "dry-run-preview",
		Epoch:            newEpoch,
		HealthState:      domain.RegionHealthActive,
		FailoverCount:    prevFailovers + 1,
		AcquiredAt:       now,
		ExpiresAt:        now.Add(norm.TTL),
		UpdatedAt:        now,
	}

	return domain.FailoverResult{
		WorkspaceID:           norm.WorkspaceID,
		SourceRegion:          norm.SourceRegion,
		TargetRegion:          norm.TargetRegion,
		DryRun:                true,
		ForceFenced:           norm.ForceFence,
		DataPlaneSwitched:     false,
		ControlPlaneLeaseOnly: true,
		Reason:                norm.Reason,
		PreviousEpoch:         srcEpoch,
		NewEpoch:              newEpoch,
		SourceLease:           srcLeasePtr,
		TargetLease:           projectedTarget,
		ImpactedClusters:      impactedClusters,
		ImpactedServices:      domain.RerouteServiceURNs(rerouteTargets),
		RerouteTargets:        rerouteTargets,
		ImpactedEntityCount:   len(rerouteTargets),
		ExecutedAt:            now,
	}, nil
}

type memoryFailoverRepo struct {
	mu     sync.RWMutex
	leases map[contracts.WorkspaceID]map[string]domain.RegionLease
}

func newMemoryFailoverRepo() *memoryFailoverRepo {
	return &memoryFailoverRepo{
		leases: make(map[contracts.WorkspaceID]map[string]domain.RegionLease),
	}
}

func (r *memoryFailoverRepo) AcquireLease(_ context.Context, req domain.AcquireLeaseRequest) (domain.RegionLease, error) {
	norm, err := req.ValidateAndNormalize()
	if err != nil {
		return domain.RegionLease{}, err
	}
	freshToken, err := newFencingToken()
	if err != nil {
		return domain.RegionLease{}, err
	}

	r.mu.Lock()
	defer r.mu.Unlock()

	now := time.Now().UTC()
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

func (r *memoryFailoverRepo) GetLease(_ context.Context, ws contracts.WorkspaceID, region string) (domain.RegionLease, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	if wsMap, ok := r.leases[ws]; ok {
		if l, found := wsMap[strings.TrimSpace(region)]; found {
			return l, nil
		}
	}
	return domain.RegionLease{}, domain.ErrLeaseNotFound
}

func (r *memoryFailoverRepo) ListLeases(_ context.Context, ws contracts.WorkspaceID) ([]domain.RegionLease, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	wsMap := r.leases[ws]
	out := make([]domain.RegionLease, 0, len(wsMap))
	for _, l := range wsMap {
		out = append(out, l)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Region < out[j].Region })
	return out, nil
}

func (r *memoryFailoverRepo) ExecuteFailover(_ context.Context, req domain.TriggerFailoverRequest, _ string) (domain.RegionLease, domain.RegionLease, error) {
	norm, err := req.ValidateAndNormalize()
	if err != nil {
		return domain.RegionLease{}, domain.RegionLease{}, err
	}
	targetToken, err := newFencingToken()
	if err != nil {
		return domain.RegionLease{}, domain.RegionLease{}, err
	}
	fencedRand, err := newFencingToken()
	if err != nil {
		return domain.RegionLease{}, domain.RegionLease{}, err
	}

	r.mu.Lock()
	defer r.mu.Unlock()

	now := time.Now().UTC()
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
			LeaseToken:       "fenced_" + fencedRand,
			Epoch:            1,
			HealthState:      domain.RegionHealthFenced,
			FailoverCount:    0,
			AcquiredAt:       now,
			ExpiresAt:        now,
			UpdatedAt:        now,
		}
	} else {
		srcLease.HealthState = domain.RegionHealthFenced
		srcLease.LeaseToken = "fenced_" + fencedRand
		if srcLease.ExpiresAt.After(now) {
			srcLease.ExpiresAt = now
		}
		srcLease.UpdatedAt = now
	}
	wsMap[norm.SourceRegion] = srcLease

	var existingTargetEpoch, existingFailoverCount int64
	if prevTarget, exists := wsMap[norm.TargetRegion]; exists {
		existingTargetEpoch = prevTarget.Epoch
		existingFailoverCount = prevTarget.FailoverCount
	}

	targetLease := domain.RegionLease{
		WorkspaceID:      norm.WorkspaceID,
		Region:           norm.TargetRegion,
		LeaderInstanceID: norm.TargetInstanceID,
		LeaseToken:       targetToken,
		Epoch:            domain.NextFailoverEpoch(srcLease.Epoch, existingTargetEpoch),
		HealthState:      domain.RegionHealthActive,
		FailoverCount:    existingFailoverCount + 1,
		AcquiredAt:       now,
		ExpiresAt:        now.Add(norm.TTL),
		UpdatedAt:        now,
	}
	wsMap[norm.TargetRegion] = targetLease
	return srcLease, targetLease, nil
}

func (r *memoryFailoverRepo) VerifyFencingToken(_ context.Context, ws contracts.WorkspaceID, region string, leaseToken string, minEpoch int64) (domain.FencingVerificationResult, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	now := time.Now().UTC()
	var leasePtr *domain.RegionLease
	if wsMap, ok := r.leases[ws]; ok {
		if l, found := wsMap[strings.TrimSpace(region)]; found {
			copied := l
			leasePtr = &copied
		}
	}
	return domain.VerifyLeaseFencing(ws, strings.TrimSpace(region), leasePtr, leaseToken, minEpoch, now), nil
}
