// Package repo implements PostgreSQL persistence for managed hosts with explicit PO <-> Domain mapping.
package repo

import (
	"encoding/json"
	"time"

	"github.com/DRAG0NM/Intermind/services/control-plane/modules/asset/internal/domain"
	"github.com/DRAG0NM/Intermind/services/control-plane/pkg/contracts"
)

// ManagedHostModel is the GORM PO for cp.managed_hosts.
type ManagedHostModel struct {
	ID            string          `gorm:"column:id;type:uuid;primaryKey"`
	WorkspaceID   string          `gorm:"column:workspace_id;type:uuid;not null;uniqueIndex:ux_host_ws_urn"`
	URN           string          `gorm:"column:urn;not null;uniqueIndex:ux_host_ws_urn"`
	Hostname      string          `gorm:"column:hostname;not null"`
	Address       string          `gorm:"column:address;not null"`
	OS            string          `gorm:"column:os;not null"`
	Arch          string          `gorm:"column:arch;not null"`
	CredentialRef string          `gorm:"column:credential_ref;not null"`
	LabelsJSON    json.RawMessage `gorm:"column:labels;type:jsonb;not null"`
	ClusterID     string          `gorm:"column:cluster_id;not null;default:'default'"`
	Region        string          `gorm:"column:region;not null;default:'us-east-1'"`
	Status        string          `gorm:"column:status;not null"`
	Version       int64           `gorm:"column:version;not null"`
	UpdatedAt     time.Time       `gorm:"column:updated_at;not null"`
}

func (ManagedHostModel) TableName() string { return "cp.managed_hosts" }

func (m ManagedHostModel) ToDomain() (domain.ManagedHost, error) {
	var labels map[string]string
	if len(m.LabelsJSON) > 0 {
		if err := json.Unmarshal(m.LabelsJSON, &labels); err != nil {
			return domain.ManagedHost{}, err
		}
	}
	host, err := domain.NewManagedHost(
		m.ID,
		contracts.WorkspaceID(m.WorkspaceID),
		m.URN,
		m.Hostname,
		m.Address,
		m.OS,
		m.Arch,
		m.CredentialRef,
		labels,
		domain.HostStatus(m.Status),
		m.Version,
		m.UpdatedAt,
	)
	if err != nil {
		return domain.ManagedHost{}, err
	}
	return host.WithCluster(m.ClusterID, m.Region), nil
}

func FromDomain(h domain.ManagedHost) (ManagedHostModel, error) {
	labelsRaw := json.RawMessage(`{}`)
	if len(h.Labels) > 0 {
		b, err := json.Marshal(h.Labels)
		if err != nil {
			return ManagedHostModel{}, err
		}
		labelsRaw = b
	}
	cid, reg := domain.NormalizeCluster(h.ClusterID, h.Region)
	return ManagedHostModel{
		ID:            h.ID,
		WorkspaceID:   h.WorkspaceID.String(),
		URN:           h.URN,
		Hostname:      h.Hostname,
		Address:       h.Address,
		OS:            h.OS,
		Arch:          h.Arch,
		CredentialRef: h.CredentialRef,
		LabelsJSON:    labelsRaw,
		ClusterID:     cid,
		Region:        reg,
		Status:        string(h.Status),
		Version:       h.Version,
		UpdatedAt:     h.UpdatedAt.UTC(),
	}, nil
}
