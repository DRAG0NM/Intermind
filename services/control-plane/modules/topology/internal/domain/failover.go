package domain

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/DRAG0NM/Intermind/services/control-plane/pkg/contracts"
)

const (
	// MinLeaseTTL is the minimum clamped duration for a regional leadership lease.
	MinLeaseTTL = 5 * time.Second
	// DefaultLeaseTTL is the default lease duration when omitted by HTTP callers.
	DefaultLeaseTTL = 30 * time.Second
	// MaxLeaseTTL is the maximum clamped duration for a regional leadership lease.
	MaxLeaseTTL = 10 * time.Minute

	maxRegionNameLen     = 128
	maxLeaderInstanceLen = 256
)

var (
	// ErrLeaseNotFound is returned when a workspace region has no recorded lease.
	ErrLeaseNotFound = errors.New("region lease not found")
	// ErrLeaseHeldByOther is returned when another active, non-expired leader holds the region lease.
	ErrLeaseHeldByOther = errors.New("region lease is currently held by another active leader")
	// ErrStaleFencingToken is returned when a presented fencing token or epoch is stale or fenced.
	ErrStaleFencingToken = errors.New("stale fencing token or epoch")
	// ErrInvalidFailoverTarget is returned when source and target regions are identical.
	ErrInvalidFailoverTarget = errors.New("source and target regions must be distinct")
	// ErrEpochMismatch is returned when expected_epoch does not match the current source region epoch.
	ErrEpochMismatch = errors.New("expected_epoch does not match current source region epoch")
	// ErrFailoverAuthRequired is returned when live failover lacks a valid lease_token or explicit force_fence flag.
	ErrFailoverAuthRequired = errors.New("live failover requires active source lease_token or explicit force_fence=true")
	// ErrIdempotencyConflict is returned when an idempotency_key is reused with different failover parameters.
	ErrIdempotencyConflict = errors.New("idempotency_key reused with different failover parameters")
)

// LeaseTokenFingerprint returns the first 12 hex characters of SHA-256(token)
// so read endpoints can identify a lease generation without exposing raw secret tokens.
func LeaseTokenFingerprint(token string) string {
	trimmed := strings.TrimSpace(token)
	if trimmed == "" {
		return ""
	}
	sum := sha256.Sum256([]byte(trimmed))
	return hex.EncodeToString(sum[:])[:12]
}

// RegionHealthState describes the lifecycle state of a regional lease.
type RegionHealthState string

const (
	RegionHealthActive   RegionHealthState = "active"
	RegionHealthDegraded RegionHealthState = "degraded"
	RegionHealthDraining RegionHealthState = "draining"
	RegionHealthFenced   RegionHealthState = "fenced"
)

// IsValid reports whether s is one of the canonical RegionHealthState values.
func (s RegionHealthState) IsValid() bool {
	switch s {
	case RegionHealthActive, RegionHealthDegraded, RegionHealthDraining, RegionHealthFenced:
		return true
	default:
		return false
	}
}

// ParseRegionHealthState parses and validates a region health state string.
func ParseRegionHealthState(raw string) (RegionHealthState, error) {
	st := RegionHealthState(strings.ToLower(strings.TrimSpace(raw)))
	if !st.IsValid() {
		return "", fmt.Errorf("invalid region health_state %q", raw)
	}
	return st, nil
}

// ClampLeaseTTL clamps a positive lease TTL into [MinLeaseTTL, MaxLeaseTTL].
func ClampLeaseTTL(ttl time.Duration) (time.Duration, error) {
	if ttl <= 0 {
		return 0, errors.New("lease ttl must be positive")
	}
	if ttl < MinLeaseTTL {
		return MinLeaseTTL, nil
	}
	if ttl > MaxLeaseTTL {
		return MaxLeaseTTL, nil
	}
	return ttl, nil
}

func validateRegionName(field, raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", fmt.Errorf("%s is required", field)
	}
	if len(trimmed) > maxRegionNameLen {
		return "", fmt.Errorf("%s exceeds max length %d", field, maxRegionNameLen)
	}
	if strings.ContainsAny(trimmed, " \t\r\n") {
		return "", fmt.Errorf("%s %q must not contain whitespace", field, trimmed)
	}
	return trimmed, nil
}

func validateInstanceID(field, raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", fmt.Errorf("%s is required", field)
	}
	if len(trimmed) > maxLeaderInstanceLen {
		return "", fmt.Errorf("%s exceeds max length %d", field, maxLeaderInstanceLen)
	}
	if strings.ContainsAny(trimmed, " \t\r\n") {
		return "", fmt.Errorf("%s %q must not contain whitespace", field, trimmed)
	}
	return trimmed, nil
}

// RegionLease represents an active-active regional leadership lease with a monotonic fencing epoch.
type RegionLease struct {
	WorkspaceID      contracts.WorkspaceID `json:"workspace_id"`
	Region           string                `json:"region"`
	LeaderInstanceID string                `json:"leader_instance_id"`
	LeaseToken       string                `json:"lease_token"`
	Epoch            int64                 `json:"epoch"`
	HealthState      RegionHealthState     `json:"health_state"`
	FailoverCount    int64                 `json:"failover_count"`
	AcquiredAt       time.Time             `json:"acquired_at"`
	ExpiresAt        time.Time             `json:"expires_at"`
	UpdatedAt        time.Time             `json:"updated_at"`
}

// IsExpired reports whether the lease has expired at now.
func (l RegionLease) IsExpired(now time.Time) bool {
	return !now.Before(l.ExpiresAt)
}

// CanTakeOver reports whether candidateInstanceID is allowed to renew or take over this lease at now.
func (l RegionLease) CanTakeOver(candidateInstanceID string, now time.Time) bool {
	return l.LeaderInstanceID == candidateInstanceID ||
		l.HealthState == RegionHealthFenced ||
		l.IsExpired(now)
}

// MatchesToken checks whether presentedToken matches l.LeaseToken in constant time.
func (l RegionLease) MatchesToken(presentedToken string) bool {
	if l.LeaseToken == "" || presentedToken == "" {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(l.LeaseToken), []byte(presentedToken)) == 1
}

// Validate enforces structural invariants on a RegionLease.
func (l RegionLease) Validate() error {
	if err := l.WorkspaceID.Validate(); err != nil {
		return fmt.Errorf("invalid lease workspace_id: %w", err)
	}
	if _, err := validateRegionName("region", l.Region); err != nil {
		return err
	}
	if _, err := validateInstanceID("leader_instance_id", l.LeaderInstanceID); err != nil {
		return err
	}
	if strings.TrimSpace(l.LeaseToken) == "" {
		return errors.New("lease_token is required")
	}
	if l.Epoch < 1 {
		return fmt.Errorf("lease epoch must be >= 1, got %d", l.Epoch)
	}
	if !l.HealthState.IsValid() {
		return fmt.Errorf("invalid lease health_state %q", l.HealthState)
	}
	if l.FailoverCount < 0 {
		return fmt.Errorf("lease failover_count must be >= 0, got %d", l.FailoverCount)
	}
	if l.ExpiresAt.IsZero() {
		return errors.New("lease expires_at is required")
	}
	return nil
}

// AcquireLeaseRequest requests creation, renewal, or takeover of a regional leadership lease.
// LeaseToken is ONLY used as renewal proof by the current active leader and is ignored on new acquisitions/takeovers.
type AcquireLeaseRequest struct {
	WorkspaceID      contracts.WorkspaceID `json:"workspace_id"`
	Region           string                `json:"region"`
	LeaderInstanceID string                `json:"leader_instance_id"`
	TTL              time.Duration         `json:"ttl"`
	LeaseToken       string                `json:"lease_token,omitempty"`
}

// ValidateAndNormalize validates and normalizes an AcquireLeaseRequest, clamping TTL to safe bounds.
func (r AcquireLeaseRequest) ValidateAndNormalize() (AcquireLeaseRequest, error) {
	if err := r.WorkspaceID.Validate(); err != nil {
		return AcquireLeaseRequest{}, fmt.Errorf("invalid workspace_id: %w", err)
	}
	region, err := validateRegionName("region", r.Region)
	if err != nil {
		return AcquireLeaseRequest{}, err
	}
	instanceID, err := validateInstanceID("leader_instance_id", r.LeaderInstanceID)
	if err != nil {
		return AcquireLeaseRequest{}, err
	}
	ttl, err := ClampLeaseTTL(r.TTL)
	if err != nil {
		return AcquireLeaseRequest{}, err
	}
	return AcquireLeaseRequest{
		WorkspaceID:      r.WorkspaceID,
		Region:           region,
		LeaderInstanceID: instanceID,
		TTL:              ttl,
		LeaseToken:       strings.TrimSpace(r.LeaseToken),
	}, nil
}

// TriggerFailoverRequest initiates (or previews with DryRun) a regional control-plane lease failover.
type TriggerFailoverRequest struct {
	WorkspaceID      contracts.WorkspaceID `json:"workspace_id"`
	SourceRegion     string                `json:"source_region"`
	TargetRegion     string                `json:"target_region"`
	TargetInstanceID string                `json:"target_instance_id"`
	Reason           string                `json:"reason,omitempty"`
	TTL              time.Duration         `json:"ttl,omitempty"`
	DryRun           bool                  `json:"dry_run"`
	LeaseToken       string                `json:"lease_token,omitempty"`
	ExpectedEpoch    int64                 `json:"expected_epoch,omitempty"`
	IdempotencyKey   string                `json:"idempotency_key,omitempty"`
	ForceFence       bool                  `json:"force_fence,omitempty"`
}

// ValidateAndNormalize validates and normalizes a TriggerFailoverRequest.
func (r TriggerFailoverRequest) ValidateAndNormalize() (TriggerFailoverRequest, error) {
	if err := r.WorkspaceID.Validate(); err != nil {
		return TriggerFailoverRequest{}, fmt.Errorf("invalid workspace_id: %w", err)
	}
	src, err := validateRegionName("source_region", r.SourceRegion)
	if err != nil {
		return TriggerFailoverRequest{}, err
	}
	dst, err := validateRegionName("target_region", r.TargetRegion)
	if err != nil {
		return TriggerFailoverRequest{}, err
	}
	if src == dst {
		return TriggerFailoverRequest{}, ErrInvalidFailoverTarget
	}
	targetInst := strings.TrimSpace(r.TargetInstanceID)
	if targetInst == "" && r.DryRun {
		targetInst = "dry-run-standby"
	}
	targetInst, err = validateInstanceID("target_instance_id", targetInst)
	if err != nil {
		return TriggerFailoverRequest{}, err
	}
	ttl := r.TTL
	if ttl == 0 {
		ttl = DefaultLeaseTTL
	}
	ttl, err = ClampLeaseTTL(ttl)
	if err != nil {
		return TriggerFailoverRequest{}, err
	}
	if r.ExpectedEpoch < 0 {
		return TriggerFailoverRequest{}, errors.New("expected_epoch must be >= 0")
	}
	return TriggerFailoverRequest{
		WorkspaceID:      r.WorkspaceID,
		SourceRegion:     src,
		TargetRegion:     dst,
		TargetInstanceID: targetInst,
		Reason:           strings.TrimSpace(r.Reason),
		TTL:              ttl,
		DryRun:           r.DryRun,
		LeaseToken:       strings.TrimSpace(r.LeaseToken),
		ExpectedEpoch:    r.ExpectedEpoch,
		IdempotencyKey:   strings.TrimSpace(r.IdempotencyKey),
		ForceFence:       r.ForceFence,
	}, nil
}

// RerouteTarget describes a single topology service/entity affected by draining a region.
type RerouteTarget struct {
	URN          string `json:"urn"`
	EntityKind   string `json:"entity_kind"`
	Name         string `json:"name"`
	ClusterID    string `json:"cluster_id"`
	SourceRegion string `json:"source_region"`
	TargetRegion string `json:"target_region"`
	Action       string `json:"action"`
}

// RerouteServiceURNs extracts deterministic service/entity URN strings from reroute targets.
func RerouteServiceURNs(targets []RerouteTarget) []string {
	urns := make([]string, 0, len(targets))
	for _, t := range targets {
		urns = append(urns, t.URN)
	}
	return urns
}

// FailoverResult summarizes the outcome (or dry-run preview) of a regional failover.
type FailoverResult struct {
	WorkspaceID           contracts.WorkspaceID `json:"workspace_id"`
	SourceRegion          string                `json:"source_region"`
	TargetRegion          string                `json:"target_region"`
	DryRun                bool                  `json:"dry_run"`
	Replayed              bool                  `json:"replayed,omitempty"`
	ForceFenced           bool                  `json:"force_fenced,omitempty"`
	DataPlaneSwitched     bool                  `json:"data_plane_switched"`
	ControlPlaneLeaseOnly bool                  `json:"control_plane_lease_only"`
	Reason                string                `json:"reason,omitempty"`
	PreviousEpoch         int64                 `json:"previous_epoch"`
	NewEpoch              int64                 `json:"new_epoch"`
	SourceLease           *RegionLease          `json:"source_lease,omitempty"`
	TargetLease           RegionLease           `json:"target_lease"`
	ImpactedClusters      []string              `json:"impacted_clusters"`
	ImpactedServices      []string              `json:"impacted_services"`
	RerouteTargets        []RerouteTarget       `json:"reroute_targets"`
	ImpactedEntityCount   int                   `json:"impacted_entity_count"`
	ExecutedAt            time.Time             `json:"executed_at"`
}

// FencingVerificationResult reports whether a presented fencing token & epoch are valid for a region.
type FencingVerificationResult struct {
	Valid           bool                  `json:"valid"`
	WorkspaceID     contracts.WorkspaceID `json:"workspace_id"`
	Region          string                `json:"region"`
	PresentedToken  string                `json:"presented_token"`
	MinEpoch        int64                 `json:"min_epoch"`
	CurrentEpoch    int64                 `json:"current_epoch"`
	CurrentLeaderID string                `json:"current_leader_id,omitempty"`
	HealthState     RegionHealthState     `json:"health_state,omitempty"`
	Reason          string                `json:"reason,omitempty"`
	VerifiedAt      time.Time             `json:"verified_at"`
}

// VerifyLeaseFencing checks whether a presented token and minimum epoch (>= 1) are still valid
// against the authoritative regional lease at now, rejecting split-brain stale leaders.
func VerifyLeaseFencing(
	ws contracts.WorkspaceID,
	region string,
	lease *RegionLease,
	presentedToken string,
	minEpoch int64,
	now time.Time,
) FencingVerificationResult {
	res := FencingVerificationResult{
		Valid:          false,
		WorkspaceID:    ws,
		Region:         region,
		PresentedToken: LeaseTokenFingerprint(presentedToken),
		MinEpoch:       minEpoch,
		VerifiedAt:     now.UTC(),
	}
	if minEpoch < 1 {
		res.Reason = fmt.Sprintf("min_epoch must be >= 1, got %d", minEpoch)
		return res
	}
	if lease == nil {
		res.Reason = "lease not found"
		return res
	}
	res.CurrentEpoch = lease.Epoch
	res.CurrentLeaderID = lease.LeaderInstanceID
	res.HealthState = lease.HealthState

	if lease.HealthState == RegionHealthFenced {
		res.Reason = "region is fenced"
		return res
	}
	if lease.IsExpired(now) {
		res.Reason = "lease expired"
		return res
	}
	if lease.Epoch < minEpoch {
		res.Reason = fmt.Sprintf("current epoch %d is below minimum fencing epoch %d", lease.Epoch, minEpoch)
		return res
	}
	if !lease.MatchesToken(presentedToken) {
		res.Reason = "fencing token mismatch (stale leader)"
		return res
	}
	res.Valid = true
	res.Reason = "ok"
	return res
}

// FailoverRequestFingerprint computes a deterministic SHA-256 fingerprint over the
// normalized parameters of a TriggerFailoverRequest for idempotency conflict detection.
func FailoverRequestFingerprint(req TriggerFailoverRequest) string {
	raw := fmt.Sprintf("%s|%s|%s|%s|%d|%t",
		req.WorkspaceID.String(),
		req.SourceRegion,
		req.TargetRegion,
		req.TargetInstanceID,
		req.ExpectedEpoch,
		req.ForceFence,
	)
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}

// NextFailoverEpoch computes the strictly monotonic epoch for promoting targetRegion over sourceRegion.
func NextFailoverEpoch(sourceEpoch, targetEpoch int64) int64 {
	base := sourceEpoch
	if targetEpoch > base {
		base = targetEpoch
	}
	if base < 1 {
		base = 1
	}
	return base + 1
}

// BuildFailoverReroutePlan computes the deterministic list of impacted clusters and services
// located in sourceRegion that must be rerouted to targetRegion.
func BuildFailoverReroutePlan(nodes []TopologyNode, sourceRegion, targetRegion string) ([]string, []RerouteTarget) {
	clusterSet := make(map[string]struct{})
	reroutes := make([]RerouteTarget, 0)
	for _, n := range nodes {
		cid, reg := NormalizeCluster(n.ClusterID, n.Region)
		if reg != sourceRegion {
			continue
		}
		clusterSet[cid] = struct{}{}
		action := "reroute_traffic"
		if strings.EqualFold(n.EntityKind, "database") {
			action = "promote_replica_and_reroute"
		}
		reroutes = append(reroutes, RerouteTarget{
			URN:          n.URN,
			EntityKind:   n.EntityKind,
			Name:         n.Name,
			ClusterID:    cid,
			SourceRegion: reg,
			TargetRegion: targetRegion,
			Action:       action,
		})
	}
	clusters := make([]string, 0, len(clusterSet))
	for cid := range clusterSet {
		clusters = append(clusters, cid)
	}
	sort.Strings(clusters)
	sort.Slice(reroutes, func(i, j int) bool {
		if reroutes[i].ClusterID != reroutes[j].ClusterID {
			return reroutes[i].ClusterID < reroutes[j].ClusterID
		}
		return reroutes[i].URN < reroutes[j].URN
	})
	return clusters, reroutes
}
