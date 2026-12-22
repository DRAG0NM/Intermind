// Package repo implements PostgreSQL persistence for site tunnels with explicit PO <-> Domain mapping.
package repo

import (
	"time"

	"github.com/intermind-ai/intermind/v2/services/control-plane/modules/gateway/internal/domain"
	"github.com/intermind-ai/intermind/v2/services/control-plane/pkg/contracts"
)

type SiteTunnelModel struct {
	ID              string    `gorm:"column:id;type:uuid;primaryKey"`
	WorkspaceID     string    `gorm:"column:workspace_id;type:uuid;not null;uniqueIndex:ux_tunnel_ws_agent"`
	AgentID         string    `gorm:"column:agent_id;not null;uniqueIndex:ux_tunnel_ws_agent"`
	SPIFFEURI       string    `gorm:"column:spiffe_uri;not null"`
	Protocol        string    `gorm:"column:protocol;not null"`
	RemoteAddr      string    `gorm:"column:remote_addr;not null"`
	State           string    `gorm:"column:state;not null"`
	CertExpiresAt   time.Time `gorm:"column:cert_expires_at;not null"`
	ConnectedAt     time.Time `gorm:"column:connected_at;not null"`
	LastHeartbeatAt time.Time `gorm:"column:last_heartbeat_at;not null"`
}

func (SiteTunnelModel) TableName() string { return "cp.site_tunnels" }

func (m SiteTunnelModel) ToDomain() (domain.SiteTunnel, error) {
	return domain.NewSiteTunnel(
		m.ID,
		contracts.WorkspaceID(m.WorkspaceID),
		m.AgentID,
		m.SPIFFEURI,
		domain.TunnelProtocol(m.Protocol),
		m.RemoteAddr,
		domain.TunnelState(m.State),
		m.CertExpiresAt,
		m.ConnectedAt,
		m.LastHeartbeatAt,
	)
}

func FromDomain(t domain.SiteTunnel) SiteTunnelModel {
	return SiteTunnelModel{
		ID:              t.ID,
		WorkspaceID:     t.WorkspaceID.String(),
		AgentID:         t.AgentID,
		SPIFFEURI:       t.SPIFFEURI,
		Protocol:        string(t.Protocol),
		RemoteAddr:      t.RemoteAddr,
		State:           string(t.State),
		CertExpiresAt:   t.CertExpiresAt.UTC(),
		ConnectedAt:     t.ConnectedAt.UTC(),
		LastHeartbeatAt: t.LastHeartbeatAt.UTC(),
	}
}
