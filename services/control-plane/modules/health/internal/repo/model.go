// Package repo implements PostgreSQL persistence using explicit PO <-> Domain mapping.
package repo

import (
	"time"

	"github.com/intermind-ai/intermind/v2/services/control-plane/modules/health/internal/domain"
	"github.com/intermind-ai/intermind/v2/services/control-plane/pkg/contracts"
)

// WorkspaceModel is the GORM persistence object for cp.workspaces.
type WorkspaceModel struct {
	ID        string    `gorm:"column:id;type:uuid;primaryKey"`
	Slug      string    `gorm:"column:slug;not null;uniqueIndex"`
	Name      string    `gorm:"column:name;not null"`
	CreatedAt time.Time `gorm:"column:created_at;not null"`
}

// TableName pins the GORM model to the isolated cp schema.
func (WorkspaceModel) TableName() string {
	return "cp.workspaces"
}

// ProbeModel is the GORM persistence object for cp.health_probes.
type ProbeModel struct {
	ID          string    `gorm:"column:id;type:uuid;primaryKey"`
	WorkspaceID string    `gorm:"column:workspace_id;type:uuid;not null;index"`
	Component   string    `gorm:"column:component;not null"`
	Status      string    `gorm:"column:status;not null"`
	LatencyMs   int64     `gorm:"column:latency_ms;not null"`
	CheckedAt   time.Time `gorm:"column:checked_at;not null"`
}

// TableName pins the GORM model to the isolated cp schema.
func (ProbeModel) TableName() string {
	return "cp.health_probes"
}

// ToDomain explicitly maps a ProbeModel PO to a pure domain.Probe entity.
func (m ProbeModel) ToDomain() (domain.Probe, error) {
	return domain.NewProbe(
		m.ID,
		contracts.WorkspaceID(m.WorkspaceID),
		m.Component,
		domain.ProbeStatus(m.Status),
		m.LatencyMs,
		m.CheckedAt,
	)
}

// FromDomain explicitly maps a pure domain.Probe entity to a ProbeModel PO.
func FromDomain(p domain.Probe) ProbeModel {
	return ProbeModel{
		ID:          p.ID,
		WorkspaceID: p.WorkspaceID.String(),
		Component:   p.Component,
		Status:      string(p.Status),
		LatencyMs:   p.LatencyMs,
		CheckedAt:   p.CheckedAt.UTC(),
	}
}
