// Package domain holds pure entities, TNR guards, and invariants for Kubernetes workloads.
package domain

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/DRAG0NM/Intermind/services/control-plane/pkg/contracts"
)

// ErrDeploymentNotFound is returned when a deployment does not exist in the workspace.
var ErrDeploymentNotFound = errors.New("kubernetes deployment not found")

// ErrRevisionNotFound is returned when a requested rollout revision is absent from history.
var ErrRevisionNotFound = errors.New("rollout revision not found")

// ErrVersionConflict is returned when target_version does not match the current deployment version.
var ErrVersionConflict = errors.New("deployment target_version conflict")

// ErrSnapshotInvalid is returned when pre_snapshot_id is unknown or does not match workspace/target/version.
var ErrSnapshotInvalid = errors.New("pre_snapshot is invalid, unknown, or does not match target deployment/version")

// ErrIdempotencyConflict is returned when an idempotency_key is replayed with a different request fingerprint.
var ErrIdempotencyConflict = errors.New("idempotency_key reused with different request parameters")

// DeploymentStatus represents the runtime health state of a Kubernetes deployment.
type DeploymentStatus string

const (
	StatusHealthy     DeploymentStatus = "healthy"
	StatusProgressing DeploymentStatus = "progressing"
	StatusDegraded    DeploymentStatus = "degraded"
	StatusScaledZero  DeploymentStatus = "scaled_zero"
)

func (s DeploymentStatus) Valid() bool {
	switch s {
	case StatusHealthy, StatusProgressing, StatusDegraded, StatusScaledZero:
		return true
	default:
		return false
	}
}

// PodSummary describes a pod belonging to a deployment.
type PodSummary struct {
	Name         string `json:"name"`
	Phase        string `json:"phase"`
	Ready        bool   `json:"ready"`
	Restarts     int32  `json:"restarts"`
	NodeName     string `json:"node_name"`
	Image        string `json:"image"`
	DeploymentURN string `json:"deployment_urn,omitempty"`
}

// RolloutRevision captures an immutable revision entry for rollback safety.
type RolloutRevision struct {
	Revision   int64     `json:"revision"`
	Image      string    `json:"image"`
	Replicas   int32     `json:"replicas"`
	Reason     string    `json:"reason,omitempty"`
	RecordedAt time.Time `json:"recorded_at"`
}

// ClusterSummary aggregates deployments by cluster name.
type ClusterSummary struct {
	Cluster         string `json:"cluster"`
	DeploymentCount int    `json:"deployment_count"`
	TotalReplicas   int32  `json:"total_replicas"`
	ReadyReplicas   int32  `json:"ready_replicas"`
	NamespaceCount  int    `json:"namespace_count"`
}

// PreSnapshot captures pre-mutation state for STRATUS TNR rollback contracts.
type PreSnapshot struct {
	SnapshotID    string                `json:"snapshot_id"`
	WorkspaceID   contracts.WorkspaceID `json:"workspace_id"`
	DeploymentURN string                `json:"deployment_urn"`
	Cluster       string                `json:"cluster"`
	Namespace     string                `json:"namespace"`
	Name          string                `json:"name"`
	Image         string                `json:"image"`
	Replicas      int32                 `json:"replicas"`
	Revision      int64                 `json:"revision"`
	Version       int64                 `json:"version"`
	ConfigHash    string                `json:"config_hash"`
	CapturedAt    time.Time             `json:"captured_at"`
}

// FieldDiff represents a single changed field in a dry-run preview.
type FieldDiff struct {
	Field  string `json:"field"`
	Before any    `json:"before"`
	After  any    `json:"after"`
}

// DryRunDiff describes the planned changes of a TNR-guarded Kubernetes mutation.
type DryRunDiff struct {
	Action        string      `json:"action"`
	DeploymentURN string      `json:"deployment_urn"`
	Changes       []FieldDiff `json:"changes"`
}

// Deployment is the aggregate root scoped by (workspace_id, urn).
type Deployment struct {
	ID                string
	WorkspaceID       contracts.WorkspaceID
	URN               string
	Cluster           string
	Namespace         string
	Name              string
	Image             string
	Replicas          int32
	AvailableReplicas int32
	Revision          int64
	Status            DeploymentStatus
	Labels            map[string]string
	RolloutHistory    []RolloutRevision
	Pods              []PodSummary
	Version           int64
	UpdatedAt         time.Time
}

const (
	MaxReplicas          int32 = 1000
	MaxDeploymentLabels        = 64
	MaxPodsPerDeployment       = 512
	MaxRolloutHistory          = 64
)

// NewDeployment constructs a Deployment while enforcing all domain invariants.
func NewDeployment(
	id string,
	ws contracts.WorkspaceID,
	urn string,
	cluster string,
	namespace string,
	name string,
	image string,
	replicas int32,
	availableReplicas int32,
	revision int64,
	status DeploymentStatus,
	labels map[string]string,
	history []RolloutRevision,
	pods []PodSummary,
	version int64,
	updatedAt time.Time,
) (Deployment, error) {
	if strings.TrimSpace(id) == "" {
		return Deployment{}, errors.New("deployment id is required")
	}
	if err := ws.Validate(); err != nil {
		return Deployment{}, fmt.Errorf("invalid deployment workspace_id: %w", err)
	}
	if !strings.HasPrefix(urn, "urn:") {
		return Deployment{}, fmt.Errorf("deployment urn %q must start with 'urn:'", urn)
	}
	if strings.TrimSpace(cluster) == "" {
		return Deployment{}, errors.New("deployment cluster is required")
	}
	if strings.TrimSpace(namespace) == "" {
		return Deployment{}, errors.New("deployment namespace is required")
	}
	if strings.TrimSpace(name) == "" {
		return Deployment{}, errors.New("deployment name is required")
	}
	if strings.TrimSpace(image) == "" {
		return Deployment{}, errors.New("deployment image is required")
	}
	if replicas < 0 || replicas > MaxReplicas {
		return Deployment{}, fmt.Errorf("deployment replicas %d must be between 0 and %d", replicas, MaxReplicas)
	}
	if availableReplicas < 0 || availableReplicas > MaxReplicas {
		return Deployment{}, fmt.Errorf("deployment available_replicas %d must be between 0 and %d", availableReplicas, MaxReplicas)
	}
	if revision <= 0 {
		revision = 1
	}
	if status == "" {
		status = deriveStatus(replicas, availableReplicas)
	}
	if !status.Valid() {
		return Deployment{}, fmt.Errorf("invalid deployment status %q", status)
	}
	if version <= 0 {
		version = 1
	}
	if updatedAt.IsZero() {
		updatedAt = time.Now().UTC()
	}

	if len(labels) > MaxDeploymentLabels {
		return Deployment{}, fmt.Errorf("deployment labels count %d exceeds maximum %d", len(labels), MaxDeploymentLabels)
	}
	if len(history) > MaxRolloutHistory {
		return Deployment{}, fmt.Errorf("deployment rollout history count %d exceeds maximum %d", len(history), MaxRolloutHistory)
	}
	if len(pods) > MaxPodsPerDeployment {
		return Deployment{}, fmt.Errorf("deployment pods count %d exceeds maximum %d", len(pods), MaxPodsPerDeployment)
	}

	var copiedLabels map[string]string
	if len(labels) > 0 {
		copiedLabels = make(map[string]string, len(labels))
		for k, v := range labels {
			copiedLabels[k] = v
		}
	}

	copiedHistory := make([]RolloutRevision, len(history))
	copy(copiedHistory, history)
	if len(copiedHistory) == 0 {
		copiedHistory = append(copiedHistory, RolloutRevision{
			Revision:   revision,
			Image:      image,
			Replicas:   replicas,
			Reason:     "initial",
			RecordedAt: updatedAt.UTC(),
		})
	}

	copiedPods := make([]PodSummary, len(pods))
	copy(copiedPods, pods)

	return Deployment{
		ID:                id,
		WorkspaceID:       ws,
		URN:               urn,
		Cluster:           cluster,
		Namespace:         namespace,
		Name:              name,
		Image:             image,
		Replicas:          replicas,
		AvailableReplicas: availableReplicas,
		Revision:          revision,
		Status:            status,
		Labels:            copiedLabels,
		RolloutHistory:    copiedHistory,
		Pods:              copiedPods,
		Version:           version,
		UpdatedAt:         updatedAt.UTC(),
	}, nil
}

// VersionTag returns the canonical optimistic-concurrency tag for TNR target_version checks.
func (d Deployment) VersionTag() string {
	return fmt.Sprintf("v%d", d.Version)
}

// MatchesTargetVersion accepts either "v<N>" or "<N>".
func (d Deployment) MatchesTargetVersion(targetVersion string) bool {
	trimmed := strings.TrimSpace(targetVersion)
	return trimmed == d.VersionTag() || trimmed == fmt.Sprintf("%d", d.Version)
}

// Snapshot builds a PreSnapshot representing the current deployment state.
func (d Deployment) Snapshot(snapshotID string, now time.Time) PreSnapshot {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	return PreSnapshot{
		SnapshotID:    snapshotID,
		WorkspaceID:   d.WorkspaceID,
		DeploymentURN: d.URN,
		Cluster:       d.Cluster,
		Namespace:     d.Namespace,
		Name:          d.Name,
		Image:         d.Image,
		Replicas:      d.Replicas,
		Revision:      d.Revision,
		Version:       d.Version,
		ConfigHash:    d.ConfigHash(),
		CapturedAt:    now.UTC(),
	}
}

// ConfigHash returns a deterministic SHA-256 digest of the deployment's mutable config state.
func (d Deployment) ConfigHash() string {
	payload := fmt.Sprintf("%s|%s|%s|%s|%s|%s|%d|%d|%d",
		d.WorkspaceID, d.URN, d.Cluster, d.Namespace, d.Name, d.Image, d.Replicas, d.Revision, d.Version)
	sum := sha256.Sum256([]byte(payload))
	return hex.EncodeToString(sum[:])
}

// FindRevision returns a rollout revision by revision number, or the previous revision if target == 0.
func (d Deployment) FindRevision(target int64) (RolloutRevision, error) {
	if target < 0 {
		return RolloutRevision{}, fmt.Errorf("target_revision %d must be >= 0", target)
	}
	if target == 0 {
		var prev *RolloutRevision
		for i := range d.RolloutHistory {
			rev := d.RolloutHistory[i]
			if rev.Revision < d.Revision && (prev == nil || rev.Revision > prev.Revision) {
				cp := rev
				prev = &cp
			}
		}
		if prev == nil {
			return RolloutRevision{}, fmt.Errorf("%w: no previous revision available before %d", ErrRevisionNotFound, d.Revision)
		}
		return *prev, nil
	}
	for _, rev := range d.RolloutHistory {
		if rev.Revision == target {
			return rev, nil
		}
	}
	return RolloutRevision{}, fmt.Errorf("%w: revision %d", ErrRevisionNotFound, target)
}

// ValidateScaleGuards enforces TNR preconditions and computes a DryRunDiff for scaling.
func ValidateScaleGuards(dep Deployment, targetReplicas int32, idempotencyKey, targetVersion string, preSnapshotID string) (DryRunDiff, error) {
	if strings.TrimSpace(idempotencyKey) == "" {
		return DryRunDiff{}, errors.New("idempotency_key is required for k8s.scale_deployment")
	}
	if strings.TrimSpace(targetVersion) == "" {
		return DryRunDiff{}, errors.New("target_version is required for k8s.scale_deployment")
	}
	if !dep.MatchesTargetVersion(targetVersion) {
		return DryRunDiff{}, fmt.Errorf("%w: expected %s, got %s", ErrVersionConflict, dep.VersionTag(), targetVersion)
	}
	if strings.TrimSpace(preSnapshotID) == "" {
		return DryRunDiff{}, errors.New("pre_snapshot is required for k8s.scale_deployment")
	}
	if targetReplicas < 0 || targetReplicas > MaxReplicas {
		return DryRunDiff{}, fmt.Errorf("target_replicas %d must be between 0 and %d", targetReplicas, MaxReplicas)
	}
	return DryRunDiff{
		Action:        "k8s.scale_deployment",
		DeploymentURN: dep.URN,
		Changes: []FieldDiff{
			{Field: "replicas", Before: dep.Replicas, After: targetReplicas},
			{Field: "revision", Before: dep.Revision, After: dep.Revision + 1},
			{Field: "version", Before: dep.VersionTag(), After: fmt.Sprintf("v%d", dep.Version+1)},
		},
	}, nil
}

// ValidateRollbackGuards enforces TNR preconditions and computes a DryRunDiff for rollback.
func ValidateRollbackGuards(dep Deployment, targetRevision int64, idempotencyKey, targetVersion string, preSnapshotID string) (RolloutRevision, DryRunDiff, error) {
	if strings.TrimSpace(idempotencyKey) == "" {
		return RolloutRevision{}, DryRunDiff{}, errors.New("idempotency_key is required for k8s.rollout_rollback")
	}
	if strings.TrimSpace(targetVersion) == "" {
		return RolloutRevision{}, DryRunDiff{}, errors.New("target_version is required for k8s.rollout_rollback")
	}
	if !dep.MatchesTargetVersion(targetVersion) {
		return RolloutRevision{}, DryRunDiff{}, fmt.Errorf("%w: expected %s, got %s", ErrVersionConflict, dep.VersionTag(), targetVersion)
	}
	if strings.TrimSpace(preSnapshotID) == "" {
		return RolloutRevision{}, DryRunDiff{}, errors.New("pre_snapshot is required for k8s.rollout_rollback")
	}
	rev, err := dep.FindRevision(targetRevision)
	if err != nil {
		return RolloutRevision{}, DryRunDiff{}, err
	}
	diff := DryRunDiff{
		Action:        "k8s.rollout_rollback",
		DeploymentURN: dep.URN,
		Changes: []FieldDiff{
			{Field: "image", Before: dep.Image, After: rev.Image},
			{Field: "replicas", Before: dep.Replicas, After: rev.Replicas},
			{Field: "revision", Before: dep.Revision, After: dep.Revision + 1},
			{Field: "restored_from_revision", Before: dep.Revision, After: rev.Revision},
			{Field: "version", Before: dep.VersionTag(), After: fmt.Sprintf("v%d", dep.Version+1)},
		},
	}
	return rev, diff, nil
}

// AppendRolloutRevision appends rev to history and trims oldest entries so
// len(history) never exceeds MaxRolloutHistory.
func AppendRolloutRevision(history []RolloutRevision, rev RolloutRevision) []RolloutRevision {
	next := append(history, rev)
	if len(next) > MaxRolloutHistory {
		trimmed := make([]RolloutRevision, MaxRolloutHistory)
		copy(trimmed, next[len(next)-MaxRolloutHistory:])
		return trimmed
	}
	return next
}

func deriveStatus(replicas, available int32) DeploymentStatus {
	if replicas == 0 {
		return StatusScaledZero
	}
	if available >= replicas {
		return StatusHealthy
	}
	if available > 0 {
		return StatusProgressing
	}
	return StatusDegraded
}
