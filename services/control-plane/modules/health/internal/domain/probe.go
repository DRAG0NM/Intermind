// Package domain holds pure business entities and invariants for the health module.
// It must never import ORM, HTTP, or transport frameworks.
package domain

import (
	"errors"
	"fmt"
	"time"

	"github.com/intermind-ai/intermind/v2/services/control-plane/pkg/contracts"
)

// ProbeStatus represents the health state of a control-plane component.
type ProbeStatus string

const (
	ProbeHealthy   ProbeStatus = "healthy"
	ProbeDegraded  ProbeStatus = "degraded"
	ProbeUnhealthy ProbeStatus = "unhealthy"
)

// Valid reports whether s is a recognized probe status.
func (s ProbeStatus) Valid() bool {
	switch s {
	case ProbeHealthy, ProbeDegraded, ProbeUnhealthy:
		return true
	default:
		return false
	}
}

// Probe is a pure domain entity capturing a single component health observation.
type Probe struct {
	ID          string
	WorkspaceID contracts.WorkspaceID
	Component   string
	Status      ProbeStatus
	LatencyMs   int64
	CheckedAt   time.Time
}

// NewProbe constructs a Probe while enforcing all domain invariants.
func NewProbe(
	id string,
	workspaceID contracts.WorkspaceID,
	component string,
	status ProbeStatus,
	latencyMs int64,
	checkedAt time.Time,
) (Probe, error) {
	if id == "" {
		return Probe{}, errors.New("probe id is required")
	}
	if err := workspaceID.Validate(); err != nil {
		return Probe{}, fmt.Errorf("invalid probe workspace_id: %w", err)
	}
	if component == "" {
		return Probe{}, errors.New("probe component is required")
	}
	if !status.Valid() {
		return Probe{}, fmt.Errorf("invalid probe status %q", status)
	}
	if latencyMs < 0 {
		return Probe{}, fmt.Errorf("probe latency_ms must be >= 0, got %d", latencyMs)
	}
	if checkedAt.IsZero() {
		checkedAt = time.Now().UTC()
	}
	return Probe{
		ID:          id,
		WorkspaceID: workspaceID,
		Component:   component,
		Status:      status,
		LatencyMs:   latencyMs,
		CheckedAt:   checkedAt.UTC(),
	}, nil
}

// IsHealthy reports whether the probe observed a healthy component.
func (p Probe) IsHealthy() bool {
	return p.Status == ProbeHealthy
}
