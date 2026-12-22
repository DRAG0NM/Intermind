// Package http provides Gin HTTP transport handlers serialized via sonic.
package http

import (
	"net/http"
	"time"

	"github.com/bytedance/sonic"
	"github.com/gin-gonic/gin"
	"github.com/intermind-ai/intermind/v2/services/control-plane/kernel"
	"github.com/intermind-ai/intermind/v2/services/control-plane/modules/health/internal/app"
	"github.com/intermind-ai/intermind/v2/services/control-plane/pkg/contracts"
)

type healthResponse struct {
	Status      string `json:"status"`
	Component   string `json:"component"`
	WorkspaceID string `json:"workspace_id"`
	LatencyMs   int64  `json:"latency_ms"`
	CheckedAt   string `json:"checked_at"`
}

type capabilitiesResponse struct {
	Count        int                            `json:"count"`
	Capabilities []contracts.CapabilityManifest `json:"capabilities"`
}

// Handler serves health and capability discovery endpoints.
type Handler struct {
	svc      *app.Service
	registry *kernel.CapabilityRegistry
}

// NewHandler creates a Handler bound to the health Service and MCP CapabilityRegistry.
func NewHandler(svc *app.Service, registry *kernel.CapabilityRegistry) *Handler {
	return &Handler{
		svc:      svc,
		registry: registry,
	}
}

// Healthz handles GET /healthz.
func (h *Handler) Healthz(c *gin.Context) {
	var ws contracts.WorkspaceID
	if actor, ok := kernel.ActorFromGin(c); ok {
		ws = actor.WorkspaceID
	}

	probe, err := h.svc.Ping(c.Request.Context(), ws)
	if err != nil {
		writeSonicJSON(c, http.StatusServiceUnavailable, gin.H{
			"status":     "unhealthy",
			"error_code": "HEALTH_CHECK_FAILED",
			"message":    err.Error(),
		})
		return
	}

	writeSonicJSON(c, http.StatusOK, healthResponse{
		Status:      string(probe.Status),
		Component:   probe.Component,
		WorkspaceID: probe.WorkspaceID.String(),
		LatencyMs:   probe.LatencyMs,
		CheckedAt:   probe.CheckedAt.Format(time.RFC3339Nano),
	})
}

// ListCapabilities handles GET /api/v1/capabilities.
func (h *Handler) ListCapabilities(c *gin.Context) {
	caps := h.registry.Discover()
	writeSonicJSON(c, http.StatusOK, capabilitiesResponse{
		Count:        len(caps),
		Capabilities: caps,
	})
}

func writeSonicJSON(c *gin.Context, status int, payload any) {
	raw, err := sonic.Marshal(payload)
	if err != nil {
		c.AbortWithStatus(http.StatusInternalServerError)
		return
	}
	c.Data(status, "application/json; charset=utf-8", raw)
}
