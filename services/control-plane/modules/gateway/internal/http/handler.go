// Package http provides Gin HTTP handlers for gateway site tunnels.
package http

import (
	"errors"
	"net/http"
	"time"

	"github.com/bytedance/sonic"
	"github.com/gin-gonic/gin"
	"github.com/intermind-ai/intermind/v2/services/control-plane/kernel"
	"github.com/intermind-ai/intermind/v2/services/control-plane/modules/gateway/internal/app"
	"github.com/intermind-ai/intermind/v2/services/control-plane/modules/gateway/internal/domain"
	"github.com/intermind-ai/intermind/v2/services/control-plane/pkg/contracts"
)

type tunnelDTO struct {
	ID              string `json:"id"`
	WorkspaceID     string `json:"workspace_id"`
	AgentID         string `json:"agent_id"`
	SPIFFEURI       string `json:"spiffe_uri"`
	Protocol        string `json:"protocol"`
	RemoteAddr      string `json:"remote_addr"`
	State           string `json:"state"`
	CertExpiresAt   string `json:"cert_expires_at"`
	ConnectedAt     string `json:"connected_at"`
	LastHeartbeatAt string `json:"last_heartbeat_at"`
}

type Handler struct {
	svc *app.Service
}

func NewHandler(svc *app.Service) *Handler { return &Handler{svc: svc} }

func (h *Handler) ListTunnels(c *gin.Context) {
	ws := workspaceFromGin(c)
	items, err := h.svc.ListTunnels(c.Request.Context(), ws)
	if err != nil {
		writeJSON(c, http.StatusBadRequest, gin.H{"error_code": "GATEWAY_LIST_FAILED", "message": err.Error()})
		return
	}
	out := make([]tunnelDTO, 0, len(items))
	for _, t := range items {
		out = append(out, toDTO(t))
	}
	writeJSON(c, http.StatusOK, gin.H{"tunnels": out, "count": len(out)})
}

func (h *Handler) RevokeTunnel(c *gin.Context) {
	ws := workspaceFromGin(c)
	t, err := h.svc.RevokeTunnel(c.Request.Context(), ws, c.Param("id"))
	if errors.Is(err, app.ErrTunnelNotFound) {
		writeJSON(c, http.StatusNotFound, gin.H{"error_code": "TUNNEL_NOT_FOUND", "message": err.Error()})
		return
	}
	if err != nil {
		writeJSON(c, http.StatusBadRequest, gin.H{"error_code": "GATEWAY_REVOKE_FAILED", "message": err.Error()})
		return
	}
	writeJSON(c, http.StatusOK, toDTO(t))
}

func toDTO(t domain.SiteTunnel) tunnelDTO {
	return tunnelDTO{
		ID:              t.ID,
		WorkspaceID:     t.WorkspaceID.String(),
		AgentID:         t.AgentID,
		SPIFFEURI:       t.SPIFFEURI,
		Protocol:        string(t.Protocol),
		RemoteAddr:      t.RemoteAddr,
		State:           string(t.State),
		CertExpiresAt:   t.CertExpiresAt.Format(time.RFC3339Nano),
		ConnectedAt:     t.ConnectedAt.Format(time.RFC3339Nano),
		LastHeartbeatAt: t.LastHeartbeatAt.Format(time.RFC3339Nano),
	}
}

func workspaceFromGin(c *gin.Context) contracts.WorkspaceID {
	if actor, ok := kernel.ActorFromGin(c); ok {
		return actor.WorkspaceID
	}
	return ""
}

func writeJSON(c *gin.Context, status int, payload any) {
	raw, err := sonic.Marshal(payload)
	if err != nil {
		c.AbortWithStatus(http.StatusInternalServerError)
		return
	}
	c.Data(status, "application/json; charset=utf-8", raw)
}
