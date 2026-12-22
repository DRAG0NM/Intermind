// Package repo implements PostgreSQL persistence for dual-tier plugin registrations.
package repo

import (
	"encoding/json"
	"time"

	"github.com/DRAG0NM/Intermind/services/control-plane/modules/plugin/internal/domain"
	"github.com/DRAG0NM/Intermind/services/control-plane/pkg/contracts"
)

// PluginRegistrationModel is the GORM PO for cp.plugin_registrations.
type PluginRegistrationModel struct {
	ID            string          `gorm:"column:id;type:uuid;primaryKey"`
	WorkspaceID   string          `gorm:"column:workspace_id;type:uuid;not null;uniqueIndex:ux_plugin_ws_pid"`
	PluginID      string          `gorm:"column:plugin_id;not null;uniqueIndex:ux_plugin_ws_pid"`
	Name          string          `gorm:"column:name;not null"`
	Version       string          `gorm:"column:version;not null"`
	Tier          string          `gorm:"column:tier;not null"`
	ManifestJSON  json.RawMessage `gorm:"column:manifest;type:jsonb;not null"`
	Enabled       bool            `gorm:"column:enabled;not null"`
	HealthStatus  string          `gorm:"column:health_status;not null"`
	LastHealthAt  *time.Time      `gorm:"column:last_health_at"`
	LastHealthMsg string          `gorm:"column:last_health_msg;not null"`
	RegisteredAt  time.Time       `gorm:"column:registered_at;not null"`
	UpdatedAt     time.Time       `gorm:"column:updated_at;not null"`
}

func (PluginRegistrationModel) TableName() string { return "cp.plugin_registrations" }

func (m PluginRegistrationModel) ToDomain() (domain.PluginRegistration, error) {
	var manifest domain.PluginManifest
	if err := json.Unmarshal(m.ManifestJSON, &manifest); err != nil {
		return domain.PluginRegistration{}, err
	}
	return domain.NewPluginRegistration(
		m.ID,
		contracts.WorkspaceID(m.WorkspaceID),
		manifest,
		m.Enabled,
		domain.HealthStatus(m.HealthStatus),
		m.LastHealthAt,
		m.LastHealthMsg,
		m.RegisteredAt,
		m.UpdatedAt,
	)
}

func FromDomain(r domain.PluginRegistration) (PluginRegistrationModel, error) {
	manifestRaw, err := json.Marshal(r.Manifest)
	if err != nil {
		return PluginRegistrationModel{}, err
	}
	return PluginRegistrationModel{
		ID:            r.ID,
		WorkspaceID:   r.WorkspaceID.String(),
		PluginID:      r.PluginID,
		Name:          r.Name,
		Version:       r.Version,
		Tier:          string(r.Tier),
		ManifestJSON:  manifestRaw,
		Enabled:       r.Enabled,
		HealthStatus:  string(r.HealthStatus),
		LastHealthAt:  r.LastHealthAt,
		LastHealthMsg: r.LastHealthMsg,
		RegisteredAt:  r.RegisteredAt.UTC(),
		UpdatedAt:     r.UpdatedAt.UTC(),
	}, nil
}
