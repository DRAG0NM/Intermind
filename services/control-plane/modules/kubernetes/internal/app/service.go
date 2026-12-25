// Package app implements Kubernetes inventory, rollout inspection, and TNR-guarded actions.
package app

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/DRAG0NM/Intermind/services/control-plane/kernel"
	"github.com/DRAG0NM/Intermind/services/control-plane/modules/kubernetes/internal/domain"
	"github.com/DRAG0NM/Intermind/services/control-plane/pkg/contracts"
)

const (
	// DefaultMaxInMemoryDeployments caps the in-memory Kubernetes deployment store to prevent OOM.
	DefaultMaxInMemoryDeployments = 2048
	// DefaultMaxSnapshots caps in-memory PreSnapshots to prevent OOM (M2-09).
	DefaultMaxSnapshots = 2048
	// DefaultMaxIdempotencyEntries caps in-memory idempotency cache entries to prevent OOM (M2-09).
	DefaultMaxIdempotencyEntries = 2048
	// EnvKubeAllowedNamespaces binds explicit Kubernetes namespaces to workspace IDs
	// using the format "ws_id:ns1,ns2;ws_id2:ns3" (H3-02).
	EnvKubeAllowedNamespaces = "KUBE_ALLOWED_NAMESPACES"
)

// Re-export domain sentinel errors for callers of app.
var (
	ErrDeploymentNotFound     = domain.ErrDeploymentNotFound
	ErrRevisionNotFound       = domain.ErrRevisionNotFound
	ErrVersionConflict        = domain.ErrVersionConflict
	ErrSnapshotInvalid        = domain.ErrSnapshotInvalid
	ErrIdempotencyConflict    = domain.ErrIdempotencyConflict
	ErrTargetMismatch         = errors.New("requested kubernetes namespace/name does not match registered workspace deployment inventory")
	ErrNamespaceNotAuthorized = errors.New("kubernetes namespace is not authorized for workspace")
)

// DeploymentRepository defines the persistence port for Kubernetes deployments.
type DeploymentRepository interface {
	Upsert(ctx context.Context, dep domain.Deployment) error
	GetByURN(ctx context.Context, ws contracts.WorkspaceID, urn string) (domain.Deployment, error)
	ListByWorkspace(ctx context.Context, ws contracts.WorkspaceID) ([]domain.Deployment, error)
}

// SnapshotRepository defines the persistence port for Kubernetes TNR PreSnapshots.
type SnapshotRepository interface {
	SaveSnapshot(ctx context.Context, snap domain.PreSnapshot) error
	GetSnapshot(ctx context.Context, ws contracts.WorkspaceID, snapshotID string) (domain.PreSnapshot, error)
}

// UpsertDeploymentInput carries attributes to create or update a deployment record.
type UpsertDeploymentInput struct {
	WorkspaceID       contracts.WorkspaceID
	URN               string
	Cluster           string
	Namespace         string
	Name              string
	Image             string
	Replicas          int32
	AvailableReplicas int32
	Status            domain.DeploymentStatus
	Labels            map[string]string
	Pods              []domain.PodSummary
}

// ScaleInput carries TNR-guarded inputs for scaling a deployment.
type ScaleInput struct {
	WorkspaceID    contracts.WorkspaceID
	URN            string
	Namespace      string // optional caller hint; if supplied, must match registered inventory
	Name           string // optional caller hint; if supplied, must match registered inventory
	TargetReplicas int32
	IdempotencyKey string
	TargetVersion  string
	PreSnapshotID  string
	DryRun         bool
}

// RollbackInput carries TNR-guarded inputs for rolling back a deployment.
type RollbackInput struct {
	WorkspaceID    contracts.WorkspaceID
	URN            string
	Namespace      string // optional caller hint; if supplied, must match registered inventory
	Name           string // optional caller hint; if supplied, must match registered inventory
	TargetRevision int64
	IdempotencyKey string
	TargetVersion  string
	PreSnapshotID  string
	DryRun         bool
}

// RollbackTargetSpec carries the exact pod template image and replica count for a target revision.
type RollbackTargetSpec struct {
	Revision int64
	Image    string
	Replicas int32
}

// MutationResult captures the output of a TNR-guarded Kubernetes action.
type MutationResult struct {
	Status      string             `json:"status"` // "ok" | "dry_run_ok"
	DryRun      bool               `json:"dry_run"`
	Replayed    bool               `json:"replayed"`
	Simulated   bool               `json:"simulated"`
	PreSnapshot domain.PreSnapshot `json:"pre_snapshot"`
	Diff        domain.DryRunDiff  `json:"diff"`
	Deployment  domain.Deployment  `json:"deployment"`
}

type idempotencyEntry struct {
	fingerprint string
	result      MutationResult
}

// ClusterDriver executes live Kubernetes deployment mutations when configured.
type ClusterDriver interface {
	ScaleDeployment(ctx context.Context, namespace, name string, replicas int32) error
	RollbackDeployment(ctx context.Context, namespace, name string, target RollbackTargetSpec) error
}

// Service coordinates Kubernetes inventory and TNR-guarded remediation operations.
type Service struct {
	repo                         DeploymentRepository
	snapRepo                     SnapshotRepository
	driver                       ClusterDriver
	opMu                         sync.Mutex // serializes Get -> Validate -> Mutate -> Upsert CAS sections
	mu                           sync.RWMutex
	maxSnapshots                 int
	maxIdempotent                int
	snapshotOrder                []string
	snapshots                    map[string]domain.PreSnapshot
	idemOrder                    []string
	idempotent                   map[string]idempotencyEntry
	allowedNamespaces            map[contracts.WorkspaceID]map[string]struct{}
	allowAnyNamespaceInSimulator bool
}

func NewService(repo DeploymentRepository) *Service {
	if repo == nil {
		repo = newMemoryRepo(DefaultMaxInMemoryDeployments)
	}
	return &Service{
		repo:              repo,
		maxSnapshots:      DefaultMaxSnapshots,
		maxIdempotent:     DefaultMaxIdempotencyEntries,
		snapshots:         make(map[string]domain.PreSnapshot),
		idempotent:        make(map[string]idempotencyEntry),
		allowedNamespaces: make(map[contracts.WorkspaceID]map[string]struct{}),
	}
}

// WithMaxInMemoryDeployments overrides the bounded deployment limit when using the in-memory repository.
func (s *Service) WithMaxInMemoryDeployments(maxDeployments int) *Service {
	if mr, ok := s.repo.(*memoryRepo); ok && maxDeployments > 0 {
		mr.setMaxDeployments(maxDeployments)
	}
	return s
}

// WithCapacityLimits overrides bounded snapshot and idempotency map capacities.
func (s *Service) WithCapacityLimits(maxSnapshots, maxIdempotent int) *Service {
	s.mu.Lock()
	defer s.mu.Unlock()
	if maxSnapshots > 0 {
		s.maxSnapshots = maxSnapshots
	}
	if maxIdempotent > 0 {
		s.maxIdempotent = maxIdempotent
	}
	return s
}

func (s *Service) storeSnapshotLocked(key string, snap domain.PreSnapshot) {
	limit := s.maxSnapshots
	if limit <= 0 {
		limit = DefaultMaxSnapshots
	}
	if _, exists := s.snapshots[key]; !exists {
		for len(s.snapshots) >= limit && len(s.snapshotOrder) > 0 {
			oldest := s.snapshotOrder[0]
			s.snapshotOrder[0] = ""
			s.snapshotOrder = s.snapshotOrder[1:]
			delete(s.snapshots, oldest)
		}
		s.snapshotOrder = append(s.snapshotOrder, key)
	}
	s.snapshots[key] = snap
}

func (s *Service) storeIdempotentLocked(key string, entry idempotencyEntry) {
	limit := s.maxIdempotent
	if limit <= 0 {
		limit = DefaultMaxIdempotencyEntries
	}
	if _, exists := s.idempotent[key]; !exists {
		for len(s.idempotent) >= limit && len(s.idemOrder) > 0 {
			oldest := s.idemOrder[0]
			s.idemOrder[0] = ""
			s.idemOrder = s.idemOrder[1:]
			delete(s.idempotent, oldest)
		}
		s.idemOrder = append(s.idemOrder, key)
	}
	s.idempotent[key] = entry
}

// WithClusterDriver attaches an optional live Kubernetes cluster driver.
// When nil, mutations operate against the repository/simulator state only and report simulated=true.
func (s *Service) WithClusterDriver(driver ClusterDriver) *Service {
	s.driver = driver
	return s
}

// WithSnapshotRepository attaches a persistent snapshot store (e.g. pgxpool-backed FORCE RLS repo).
func (s *Service) WithSnapshotRepository(repo SnapshotRepository) *Service {
	if repo != nil {
		s.snapRepo = repo
	}
	return s
}

// WithAllowAnyNamespaceInSimulator optionally disables workspace namespace allowlist
// enforcement ONLY when no live ClusterDriver is attached (legacy simulator tests).
// By default this is false (fail-closed in both simulator and live modes) (H3-02).
func (s *Service) WithAllowAnyNamespaceInSimulator(allow bool) *Service {
	s.mu.Lock()
	s.allowAnyNamespaceInSimulator = allow
	s.mu.Unlock()
	return s
}

// DefaultWorkspaceNamespace returns the default strict Kubernetes DNS-1123 namespace for ws
// ("ws-<sanitized-full-workspace-id>", max 63 chars, preserving full 128-bit UUID entropy
// to eliminate 32-bit birthday collisions) (H3-02).
func DefaultWorkspaceNamespace(ws contracts.WorkspaceID) string {
	raw := strings.ToLower(strings.TrimSpace(ws.String()))
	if raw == "" {
		return ""
	}
	var b strings.Builder
	b.Grow(len(raw))
	lastDash := false
	for i := 0; i < len(raw); i++ {
		ch := raw[i]
		if (ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') {
			b.WriteByte(ch)
			lastDash = false
		} else if !lastDash && b.Len() > 0 {
			b.WriteByte('-')
			lastDash = true
		}
	}
	sanitized := strings.Trim(b.String(), "-")
	if sanitized == "" {
		return ""
	}
	const maxSuffixLen = 60 // "ws-" (3) + 60 = 63 max RFC 1123 DNS label length
	if len(sanitized) > maxSuffixLen {
		sanitized = strings.TrimRight(sanitized[:maxSuffixLen], "-")
	}
	if sanitized == "" {
		return ""
	}
	return "ws-" + sanitized
}

// AllowWorkspaceNamespace explicitly authorizes namespace for workspaceID (H3-02).
func (s *Service) AllowWorkspaceNamespace(workspaceID contracts.WorkspaceID, namespace string) *Service {
	ws := contracts.WorkspaceID(strings.TrimSpace(workspaceID.String()))
	ns := strings.TrimSpace(namespace)
	if ws == "" || ns == "" {
		return s
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.allowedNamespaces == nil {
		s.allowedNamespaces = make(map[contracts.WorkspaceID]map[string]struct{})
	}
	wsSet, ok := s.allowedNamespaces[ws]
	if !ok {
		wsSet = make(map[string]struct{})
		s.allowedNamespaces[ws] = wsSet
	}
	wsSet[ns] = struct{}{}
	return s
}

// ParseAllowedNamespaces parses KUBE_ALLOWED_NAMESPACES ("ws_id:ns1,ns2;ws_id2:ns3") (H3-02).
func ParseAllowedNamespaces(raw string) (map[contracts.WorkspaceID][]string, error) {
	trimmed := strings.TrimSpace(raw)
	result := make(map[contracts.WorkspaceID][]string)
	if trimmed == "" {
		return result, nil
	}
	for _, entry := range strings.Split(trimmed, ";") {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		parts := strings.SplitN(entry, ":", 2)
		if len(parts) != 2 {
			return nil, fmt.Errorf("invalid %s entry %q (expected ws_id:ns1,ns2)", EnvKubeAllowedNamespaces, entry)
		}
		ws := contracts.WorkspaceID(strings.TrimSpace(parts[0]))
		if err := ws.Validate(); err != nil {
			return nil, fmt.Errorf("invalid workspace in %s entry %q: %w", EnvKubeAllowedNamespaces, entry, err)
		}
		nsList := strings.Split(parts[1], ",")
		added := 0
		for _, rawNS := range nsList {
			ns := strings.TrimSpace(rawNS)
			if ns == "" {
				continue
			}
			result[ws] = append(result[ws], ns)
			added++
		}
		if added == 0 {
			return nil, fmt.Errorf("invalid %s entry %q: at least one namespace is required", EnvKubeAllowedNamespaces, entry)
		}
	}
	return result, nil
}

// ConfigureAllowedNamespacesFromEnv loads per-workspace namespace bindings from KUBE_ALLOWED_NAMESPACES (H3-02).
func (s *Service) ConfigureAllowedNamespacesFromEnv(getenv func(string) string) error {
	if getenv == nil {
		return nil
	}
	parsed, err := ParseAllowedNamespaces(getenv(EnvKubeAllowedNamespaces))
	if err != nil {
		return err
	}
	for ws, namespaces := range parsed {
		for _, ns := range namespaces {
			s.AllowWorkspaceNamespace(ws, ns)
		}
	}
	return nil
}

func (s *Service) authorizeWorkspaceNamespace(ws contracts.WorkspaceID, namespace string) error {
	s.mu.RLock()
	bypassInSimulator := s.driver == nil && s.allowAnyNamespaceInSimulator
	s.mu.RUnlock()
	if bypassInSimulator {
		return nil
	}
	ns := strings.TrimSpace(namespace)
	if ns == "" {
		return fmt.Errorf("%w: namespace is required for workspace %q", ErrNamespaceNotAuthorized, ws)
	}
	if defaultNS := DefaultWorkspaceNamespace(ws); defaultNS != "" && ns == defaultNS {
		return nil
	}
	s.mu.RLock()
	allowed := false
	if wsSet, ok := s.allowedNamespaces[ws]; ok {
		_, allowed = wsSet[ns]
	}
	s.mu.RUnlock()
	if !allowed {
		return fmt.Errorf("%w: workspace %q cannot access namespace %q", ErrNamespaceNotAuthorized, ws, ns)
	}
	return nil
}

func verifyRegisteredTarget(ws contracts.WorkspaceID, dep domain.Deployment, reqURN, reqNS, reqName string) error {
	if dep.WorkspaceID != ws || dep.URN != reqURN {
		return fmt.Errorf("%w: deployment %q not owned by workspace %q", ErrTargetMismatch, reqURN, ws)
	}
	if strings.TrimSpace(dep.Namespace) == "" || strings.TrimSpace(dep.Name) == "" {
		return fmt.Errorf("%w: registered deployment %q is missing namespace or name", ErrTargetMismatch, dep.URN)
	}
	if ns := strings.TrimSpace(reqNS); ns != "" && ns != dep.Namespace {
		return fmt.Errorf("%w: namespace %q does not match registered %q", ErrTargetMismatch, ns, dep.Namespace)
	}
	if nm := strings.TrimSpace(reqName); nm != "" && nm != dep.Name {
		return fmt.Errorf("%w: name %q does not match registered %q", ErrTargetMismatch, nm, dep.Name)
	}
	return nil
}

func (s *Service) UpsertDeployment(ctx context.Context, in UpsertDeploymentInput) (domain.Deployment, error) {
	if err := in.WorkspaceID.Validate(); err != nil {
		return domain.Deployment{}, err
	}
	if err := s.authorizeWorkspaceNamespace(in.WorkspaceID, in.Namespace); err != nil {
		return domain.Deployment{}, err
	}

	s.opMu.Lock()
	defer s.opMu.Unlock()

	now := time.Now().UTC()
	id, err := newUUID()
	if err != nil {
		return domain.Deployment{}, err
	}
	version := int64(1)
	revision := int64(1)
	var history []domain.RolloutRevision
	if existing, err := s.repo.GetByURN(ctx, in.WorkspaceID, in.URN); err == nil {
		id = existing.ID
		version = existing.Version + 1
		revision = existing.Revision + 1
		history = append(history, existing.RolloutHistory...)
		history = domain.AppendRolloutRevision(history, domain.RolloutRevision{
			Revision:   revision,
			Image:      in.Image,
			Replicas:   in.Replicas,
			Reason:     "upsert",
			RecordedAt: now,
		})
	}
	dep, err := domain.NewDeployment(
		id,
		in.WorkspaceID,
		in.URN,
		in.Cluster,
		in.Namespace,
		in.Name,
		in.Image,
		in.Replicas,
		in.AvailableReplicas,
		revision,
		in.Status,
		in.Labels,
		history,
		in.Pods,
		version,
		now,
	)
	if err != nil {
		return domain.Deployment{}, err
	}
	if err := s.repo.Upsert(ctx, dep); err != nil {
		return domain.Deployment{}, err
	}
	return dep, nil
}

func (s *Service) GetDeployment(ctx context.Context, ws contracts.WorkspaceID, urn string) (domain.Deployment, error) {
	if err := ws.Validate(); err != nil {
		return domain.Deployment{}, err
	}
	return s.repo.GetByURN(ctx, ws, urn)
}

func (s *Service) ListDeployments(ctx context.Context, ws contracts.WorkspaceID) ([]domain.Deployment, error) {
	if err := ws.Validate(); err != nil {
		return nil, err
	}
	items, err := s.repo.ListByWorkspace(ctx, ws)
	if err != nil {
		return nil, err
	}
	sort.Slice(items, func(i, j int) bool {
		return items[i].URN < items[j].URN
	})
	return items, nil
}

func (s *Service) ListClusters(ctx context.Context, ws contracts.WorkspaceID) ([]domain.ClusterSummary, error) {
	deps, err := s.ListDeployments(ctx, ws)
	if err != nil {
		return nil, err
	}
	type agg struct {
		summary domain.ClusterSummary
		ns      map[string]struct{}
	}
	byCluster := make(map[string]*agg)
	for _, d := range deps {
		entry, ok := byCluster[d.Cluster]
		if !ok {
			entry = &agg{
				summary: domain.ClusterSummary{Cluster: d.Cluster},
				ns:      make(map[string]struct{}),
			}
			byCluster[d.Cluster] = entry
		}
		entry.summary.DeploymentCount++
		entry.summary.TotalReplicas += d.Replicas
		entry.summary.ReadyReplicas += d.AvailableReplicas
		entry.ns[d.Namespace] = struct{}{}
	}
	out := make([]domain.ClusterSummary, 0, len(byCluster))
	for _, entry := range byCluster {
		entry.summary.NamespaceCount = len(entry.ns)
		out = append(out, entry.summary)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Cluster < out[j].Cluster })
	return out, nil
}

func (s *Service) ListPods(ctx context.Context, ws contracts.WorkspaceID, deploymentURN string) ([]domain.PodSummary, error) {
	if deploymentURN != "" {
		dep, err := s.GetDeployment(ctx, ws, deploymentURN)
		if err != nil {
			return nil, err
		}
		out := make([]domain.PodSummary, len(dep.Pods))
		for i, p := range dep.Pods {
			p.DeploymentURN = dep.URN
			out[i] = p
		}
		return out, nil
	}
	deps, err := s.ListDeployments(ctx, ws)
	if err != nil {
		return nil, err
	}
	out := make([]domain.PodSummary, 0)
	for _, d := range deps {
		for _, p := range d.Pods {
			p.DeploymentURN = d.URN
			out = append(out, p)
		}
	}
	return out, nil
}

func (s *Service) GetRolloutHistory(ctx context.Context, ws contracts.WorkspaceID, urn string) ([]domain.RolloutRevision, error) {
	dep, err := s.GetDeployment(ctx, ws, urn)
	if err != nil {
		return nil, err
	}
	out := make([]domain.RolloutRevision, len(dep.RolloutHistory))
	copy(out, dep.RolloutHistory)
	return out, nil
}

// CreateSnapshot captures and stores a PreSnapshot for a deployment.
func (s *Service) CreateSnapshot(ctx context.Context, ws contracts.WorkspaceID, urn string) (domain.PreSnapshot, error) {
	s.opMu.Lock()
	defer s.opMu.Unlock()

	dep, err := s.GetDeployment(ctx, ws, urn)
	if err != nil {
		return domain.PreSnapshot{}, err
	}
	id, err := newUUID()
	if err != nil {
		return domain.PreSnapshot{}, err
	}
	snap := dep.Snapshot("snap-"+id, time.Now().UTC())
	if s.snapRepo != nil {
		if err := s.snapRepo.SaveSnapshot(ctx, snap); err != nil {
			return domain.PreSnapshot{}, err
		}
	}
	s.mu.Lock()
	s.storeSnapshotLocked(snapKey(ws, snap.SnapshotID), snap)
	s.mu.Unlock()
	return snap, nil
}

func (s *Service) resolvePreSnapshot(ctx context.Context, ws contracts.WorkspaceID, dep domain.Deployment, snapID string, dryRun bool) (domain.PreSnapshot, string, error) {
	if snapID == "" {
		if dryRun {
			snap := dep.Snapshot("dryrun-preview", time.Now().UTC())
			return snap, snap.SnapshotID, nil
		}
		return domain.PreSnapshot{}, "", fmt.Errorf("%w: pre_snapshot_id is required", ErrSnapshotInvalid)
	}
	var (
		existingSnap domain.PreSnapshot
		ok           bool
	)
	if s.snapRepo != nil {
		loaded, err := s.snapRepo.GetSnapshot(ctx, ws, snapID)
		if err == nil {
			existingSnap = loaded
			ok = true
		} else if !errors.Is(err, domain.ErrSnapshotInvalid) {
			return domain.PreSnapshot{}, "", err
		}
	}
	if !ok {
		s.mu.RLock()
		existingSnap, ok = s.snapshots[snapKey(ws, snapID)]
		s.mu.RUnlock()
	}
	if !ok {
		return domain.PreSnapshot{}, "", fmt.Errorf("%w: unknown snapshot %q", ErrSnapshotInvalid, snapID)
	}
	if existingSnap.WorkspaceID != ws || existingSnap.DeploymentURN != dep.URN {
		return domain.PreSnapshot{}, "", fmt.Errorf("%w: snapshot %q does not belong to deployment %q", ErrSnapshotInvalid, snapID, dep.URN)
	}
	if existingSnap.Version != dep.Version || existingSnap.ConfigHash != dep.ConfigHash() {
		return domain.PreSnapshot{}, "", fmt.Errorf("%w: snapshot %q is stale (snap v%d != current v%d)", ErrSnapshotInvalid, snapID, existingSnap.Version, dep.Version)
	}
	return existingSnap, snapID, nil
}

func (s *Service) ScaleDeployment(ctx context.Context, in ScaleInput) (MutationResult, error) {
	if err := in.WorkspaceID.Validate(); err != nil {
		return MutationResult{}, err
	}
	s.opMu.Lock()
	defer s.opMu.Unlock()

	idemKey := idemCacheKey(in.WorkspaceID, "scale", in.IdempotencyKey)
	fp := requestFingerprint(in.WorkspaceID, "scale", in.URN, in.TargetVersion, fmt.Sprintf("replicas=%d|snap=%s", in.TargetReplicas, in.PreSnapshotID))
	if !in.DryRun && in.IdempotencyKey != "" {
		s.mu.RLock()
		entry, ok := s.idempotent[idemKey]
		s.mu.RUnlock()
		if ok {
			if entry.fingerprint != fp {
				return MutationResult{}, fmt.Errorf("%w: key %q", ErrIdempotencyConflict, in.IdempotencyKey)
			}
			prev := entry.result
			prev.Replayed = true
			return prev, nil
		}
	}

	dep, err := s.repo.GetByURN(ctx, in.WorkspaceID, in.URN)
	if err != nil {
		return MutationResult{}, err
	}
	if err := verifyRegisteredTarget(in.WorkspaceID, dep, in.URN, in.Namespace, in.Name); err != nil {
		return MutationResult{}, err
	}
	if err := s.authorizeWorkspaceNamespace(in.WorkspaceID, dep.Namespace); err != nil {
		return MutationResult{}, err
	}

	snap, snapID, err := s.resolvePreSnapshot(ctx, in.WorkspaceID, dep, in.PreSnapshotID, in.DryRun)
	if err != nil {
		return MutationResult{}, err
	}

	diff, err := domain.ValidateScaleGuards(dep, in.TargetReplicas, in.IdempotencyKey, in.TargetVersion, snapID)
	if err != nil {
		return MutationResult{}, err
	}

	simulated := s.driver == nil
	if in.DryRun {
		return MutationResult{
			Status:      "dry_run_ok",
			DryRun:      true,
			Simulated:   simulated,
			PreSnapshot: snap,
			Diff:        diff,
			Deployment:  dep,
		}, nil
	}

	if s.driver != nil {
		driverCtx := kernel.WithWorkspaceID(ctx, in.WorkspaceID)
		if err := s.driver.ScaleDeployment(driverCtx, dep.Namespace, dep.Name, in.TargetReplicas); err != nil {
			return MutationResult{}, fmt.Errorf("live kubernetes scale deployment: %w", err)
		}
	}

	now := time.Now().UTC()
	dep.Replicas = in.TargetReplicas
	dep.AvailableReplicas = in.TargetReplicas
	dep.Revision++
	dep.Version++
	if in.TargetReplicas == 0 {
		dep.Status = domain.StatusScaledZero
	} else {
		dep.Status = domain.StatusHealthy
	}
	dep.RolloutHistory = domain.AppendRolloutRevision(dep.RolloutHistory, domain.RolloutRevision{
		Revision:   dep.Revision,
		Image:      dep.Image,
		Replicas:   dep.Replicas,
		Reason:     fmt.Sprintf("scale:%s", in.IdempotencyKey),
		RecordedAt: now,
	})
	dep.UpdatedAt = now
	if err := s.repo.Upsert(ctx, dep); err != nil {
		return MutationResult{}, err
	}

	res := MutationResult{
		Status:      "ok",
		DryRun:      false,
		Simulated:   simulated,
		PreSnapshot: snap,
		Diff:        diff,
		Deployment:  dep,
	}
	s.mu.Lock()
	s.storeIdempotentLocked(idemKey, idempotencyEntry{fingerprint: fp, result: res})
	s.mu.Unlock()
	return res, nil
}

func (s *Service) RollbackDeployment(ctx context.Context, in RollbackInput) (MutationResult, error) {
	if err := in.WorkspaceID.Validate(); err != nil {
		return MutationResult{}, err
	}
	s.opMu.Lock()
	defer s.opMu.Unlock()

	idemKey := idemCacheKey(in.WorkspaceID, "rollback", in.IdempotencyKey)
	fp := requestFingerprint(in.WorkspaceID, "rollback", in.URN, in.TargetVersion, fmt.Sprintf("rev=%d|snap=%s", in.TargetRevision, in.PreSnapshotID))
	if !in.DryRun && in.IdempotencyKey != "" {
		s.mu.RLock()
		entry, ok := s.idempotent[idemKey]
		s.mu.RUnlock()
		if ok {
			if entry.fingerprint != fp {
				return MutationResult{}, fmt.Errorf("%w: key %q", ErrIdempotencyConflict, in.IdempotencyKey)
			}
			prev := entry.result
			prev.Replayed = true
			return prev, nil
		}
	}

	dep, err := s.repo.GetByURN(ctx, in.WorkspaceID, in.URN)
	if err != nil {
		return MutationResult{}, err
	}
	if err := verifyRegisteredTarget(in.WorkspaceID, dep, in.URN, in.Namespace, in.Name); err != nil {
		return MutationResult{}, err
	}
	if err := s.authorizeWorkspaceNamespace(in.WorkspaceID, dep.Namespace); err != nil {
		return MutationResult{}, err
	}

	snap, snapID, err := s.resolvePreSnapshot(ctx, in.WorkspaceID, dep, in.PreSnapshotID, in.DryRun)
	if err != nil {
		return MutationResult{}, err
	}

	rev, diff, err := domain.ValidateRollbackGuards(dep, in.TargetRevision, in.IdempotencyKey, in.TargetVersion, snapID)
	if err != nil {
		return MutationResult{}, err
	}

	simulated := s.driver == nil
	if in.DryRun {
		return MutationResult{
			Status:      "dry_run_ok",
			DryRun:      true,
			Simulated:   simulated,
			PreSnapshot: snap,
			Diff:        diff,
			Deployment:  dep,
		}, nil
	}

	if s.driver != nil {
		driverCtx := kernel.WithWorkspaceID(ctx, in.WorkspaceID)
		if err := s.driver.RollbackDeployment(driverCtx, dep.Namespace, dep.Name, RollbackTargetSpec{
			Revision: rev.Revision,
			Image:    rev.Image,
			Replicas: rev.Replicas,
		}); err != nil {
			return MutationResult{}, fmt.Errorf("live kubernetes rollback deployment: %w", err)
		}
	}

	now := time.Now().UTC()
	dep.Image = rev.Image
	dep.Replicas = rev.Replicas
	dep.AvailableReplicas = rev.Replicas
	dep.Revision++
	dep.Version++
	if rev.Replicas == 0 {
		dep.Status = domain.StatusScaledZero
	} else {
		dep.Status = domain.StatusHealthy
	}
	dep.RolloutHistory = domain.AppendRolloutRevision(dep.RolloutHistory, domain.RolloutRevision{
		Revision:   dep.Revision,
		Image:      dep.Image,
		Replicas:   dep.Replicas,
		Reason:     fmt.Sprintf("rollback_to_rev:%d", rev.Revision),
		RecordedAt: now,
	})
	dep.UpdatedAt = now
	if err := s.repo.Upsert(ctx, dep); err != nil {
		return MutationResult{}, err
	}

	res := MutationResult{
		Status:      "ok",
		DryRun:      false,
		Simulated:   simulated,
		PreSnapshot: snap,
		Diff:        diff,
		Deployment:  dep,
	}
	s.mu.Lock()
	s.storeIdempotentLocked(idemKey, idempotencyEntry{fingerprint: fp, result: res})
	s.mu.Unlock()
	return res, nil
}

func requestFingerprint(ws contracts.WorkspaceID, op, targetURN, targetVersion, params string) string {
	sum := sha256.Sum256([]byte(ws.String() + "|" + op + "|" + targetURN + "|" + targetVersion + "|" + params))
	return hex.EncodeToString(sum[:])
}

func snapKey(ws contracts.WorkspaceID, id string) string {
	return ws.String() + "|" + id
}

func idemCacheKey(ws contracts.WorkspaceID, op, key string) string {
	return ws.String() + "|" + op + "|" + key
}

type deploymentOrderKey struct {
	ws  contracts.WorkspaceID
	urn string
}

type memoryRepo struct {
	mu             sync.RWMutex
	maxDeployments int
	totalCount     int
	order          []deploymentOrderKey
	deps           map[contracts.WorkspaceID]map[string]domain.Deployment
}

func newMemoryRepo(maxDeployments int) *memoryRepo {
	if maxDeployments <= 0 {
		maxDeployments = DefaultMaxInMemoryDeployments
	}
	return &memoryRepo{
		maxDeployments: maxDeployments,
		deps:           make(map[contracts.WorkspaceID]map[string]domain.Deployment),
	}
}

func (m *memoryRepo) setMaxDeployments(maxDeployments int) {
	if maxDeployments <= 0 {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.maxDeployments = maxDeployments
	m.evictExcessLocked()
}

func (m *memoryRepo) evictExcessLocked() {
	limit := m.maxDeployments
	if limit <= 0 {
		limit = DefaultMaxInMemoryDeployments
	}
	for m.totalCount > limit && len(m.order) > 0 {
		oldest := m.order[0]
		m.order[0] = deploymentOrderKey{}
		m.order = m.order[1:]
		if wsMap, ok := m.deps[oldest.ws]; ok {
			if _, exists := wsMap[oldest.urn]; exists {
				delete(wsMap, oldest.urn)
				m.totalCount--
				if len(wsMap) == 0 {
					delete(m.deps, oldest.ws)
				}
			}
		}
	}
}

func (m *memoryRepo) Upsert(_ context.Context, dep domain.Deployment) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	wsMap, ok := m.deps[dep.WorkspaceID]
	if !ok {
		wsMap = make(map[string]domain.Deployment)
		m.deps[dep.WorkspaceID] = wsMap
	}
	if _, exists := wsMap[dep.URN]; !exists {
		m.order = append(m.order, deploymentOrderKey{ws: dep.WorkspaceID, urn: dep.URN})
		m.totalCount++
	}
	wsMap[dep.URN] = dep
	m.evictExcessLocked()
	return nil
}

func (m *memoryRepo) GetByURN(_ context.Context, ws contracts.WorkspaceID, urn string) (domain.Deployment, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if wsMap, ok := m.deps[ws]; ok {
		if d, found := wsMap[urn]; found {
			return d, nil
		}
	}
	return domain.Deployment{}, ErrDeploymentNotFound
}

func (m *memoryRepo) ListByWorkspace(_ context.Context, ws contracts.WorkspaceID) ([]domain.Deployment, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	wsMap := m.deps[ws]
	out := make([]domain.Deployment, 0, len(wsMap))
	for _, d := range wsMap {
		out = append(out, d)
	}
	return out, nil
}

func newUUID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("generate uuid: %w", err)
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	h := hex.EncodeToString(b[:])
	return fmt.Sprintf("%s-%s-%s-%s-%s", h[0:8], h[8:12], h[12:16], h[16:20], h[20:32]), nil
}
