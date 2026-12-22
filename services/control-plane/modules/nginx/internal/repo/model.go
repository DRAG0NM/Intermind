// Package repo implements PostgreSQL persistence for Nginx upstreams.
package repo

import (
	"encoding/json"
	"time"

	"github.com/DRAG0NM/Intermind/services/control-plane/modules/nginx/internal/domain"
	"github.com/DRAG0NM/Intermind/services/control-plane/pkg/contracts"
)

// NginxUpstreamModel is the GORM PO for cp.nginx_upstreams.
type NginxUpstreamModel struct {
	ID             string          `gorm:"column:id;type:uuid;primaryKey"`
	WorkspaceID    string          `gorm:"column:workspace_id;type:uuid;not null;uniqueIndex:ux_nginx_ws_urn"`
	URN            string          `gorm:"column:urn;not null;uniqueIndex:ux_nginx_ws_urn"`
	Name           string          `gorm:"column:name;not null"`
	Cluster        string          `gorm:"column:cluster;not null"`
	HostURN        string          `gorm:"column:host_urn;not null"`
	BackendsJSON   json.RawMessage `gorm:"column:backends;type:jsonb;not null"`
	VHostsJSON     json.RawMessage `gorm:"column:vhosts;type:jsonb;not null"`
	ConfigHash     string          `gorm:"column:config_hash;not null"`
	LastTestPassed bool            `gorm:"column:last_test_passed;not null"`
	Status         string          `gorm:"column:status;not null"`
	Version        int64           `gorm:"column:version;not null"`
	UpdatedAt      time.Time       `gorm:"column:updated_at;not null"`
}

func (NginxUpstreamModel) TableName() string { return "cp.nginx_upstreams" }

func (m NginxUpstreamModel) ToDomain() (domain.NginxUpstream, error) {
	var backends []domain.BackendServer
	if len(m.BackendsJSON) > 0 {
		if err := json.Unmarshal(m.BackendsJSON, &backends); err != nil {
			return domain.NginxUpstream{}, err
		}
	}
	var vhosts []domain.VHost
	if len(m.VHostsJSON) > 0 {
		if err := json.Unmarshal(m.VHostsJSON, &vhosts); err != nil {
			return domain.NginxUpstream{}, err
		}
	}
	return domain.NewNginxUpstream(
		m.ID,
		contracts.WorkspaceID(m.WorkspaceID),
		m.URN,
		m.Name,
		m.Cluster,
		m.HostURN,
		backends,
		vhosts,
		m.ConfigHash,
		m.LastTestPassed,
		domain.UpstreamStatus(m.Status),
		m.Version,
		m.UpdatedAt,
	)
}

func FromDomain(u domain.NginxUpstream) (NginxUpstreamModel, error) {
	backendsRaw := json.RawMessage(`[]`)
	if len(u.Backends) > 0 {
		b, err := json.Marshal(u.Backends)
		if err != nil {
			return NginxUpstreamModel{}, err
		}
		backendsRaw = b
	}
	vhostsRaw := json.RawMessage(`[]`)
	if len(u.VHosts) > 0 {
		b, err := json.Marshal(u.VHosts)
		if err != nil {
			return NginxUpstreamModel{}, err
		}
		vhostsRaw = b
	}
	return NginxUpstreamModel{
		ID:             u.ID,
		WorkspaceID:    u.WorkspaceID.String(),
		URN:            u.URN,
		Name:           u.Name,
		Cluster:        u.Cluster,
		HostURN:        u.HostURN,
		BackendsJSON:   backendsRaw,
		VHostsJSON:     vhostsRaw,
		ConfigHash:     u.ConfigHash,
		LastTestPassed: u.LastTestPassed,
		Status:         string(u.Status),
		Version:        u.Version,
		UpdatedAt:      u.UpdatedAt.UTC(),
	}, nil
}
