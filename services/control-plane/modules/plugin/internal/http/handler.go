// Package http provides Gin HTTP handlers for the dual-tier plugin registry module.
package http

import (
	"errors"
	"net/http"
	"time"

	"github.com/bytedance/sonic"
	"github.com/gin-gonic/gin"
	"github.com/DRAG0NM/Intermind/services/control-plane/kernel"
	"github.com/DRAG0NM/Intermind/services/control-plane/modules/plugin/internal/app"
	"github.com/DRAG0NM/Intermind/services/control-plane/modules/plugin/internal/domain"
	"github.com/DRAG0NM/Intermind/services/control-plane/pkg/contracts"
)

type pluginDTO struct {
	ID            string                `json:"id"`
	WorkspaceID   string                `json:"workspace_id"`
	PluginID      string                `json:"plugin_id"`
	Name          string                `json:"name"`
	Version       string                `json:"version"`
	Tier          string                `json:"tier"`
	Manifest      domain.PluginManifest `json:"manifest"`
	Enabled       bool                  `json:"enabled"`
	HealthStatus  string                `json:"health_status"`
	LastHealthAt  string                `json:"last_health_at,omitempty"`
	LastHealthMsg string                `json:"last_health_msg,omitempty"`
	RegisteredAt  string                `json:"registered_at"`
	UpdatedAt     string                `json:"updated_at"`
}

type Handler struct {
	svc *app.Service
}

func NewHandler(svc *app.Service) *Handler { return &Handler{svc: svc} }

func (h *Handler) RegisterPlugin(c *gin.Context) {
	var manifest domain.PluginManifest
	if err := sonic.ConfigDefault.NewDecoder(c.Request.Body).Decode(&manifest); err != nil {
		writeJSON(c, http.StatusBadRequest, gin.H{"error_code": "INVALID_BODY", "message": err.Error()})
		return
	}
	reg, err := h.svc.RegisterPlugin(c.Request.Context(), workspaceFromGin(c), manifest)
	if errors.Is(err, app.ErrSandboxViolation) {
		writeJSON(c, http.StatusForbidden, gin.H{"error_code": "PLUGIN_SANDBOX_VIOLATION", "message": err.Error()})
		return
	}
	if errors.Is(err, app.ErrScopeViolation) {
		writeJSON(c, http.StatusForbidden, gin.H{"error_code": "PLUGIN_SCOPE_VIOLATION", "message": err.Error()})
		return
	}
	if err != nil {
		writeJSON(c, http.StatusBadRequest, gin.H{"error_code": "PLUGIN_REGISTER_FAILED", "message": err.Error()})
		return
	}
	writeJSON(c, http.StatusCreated, toDTO(reg))
}

func (h *Handler) ListPlugins(c *gin.Context) {
	tier := domain.PluginTier(c.Query("tier"))
	items, err := h.svc.ListPlugins(c.Request.Context(), workspaceFromGin(c), tier)
	if err != nil {
		writeJSON(c, http.StatusBadRequest, gin.H{"error_code": "PLUGIN_LIST_FAILED", "message": err.Error()})
		return
	}
	out := make([]pluginDTO, 0, len(items))
	for _, r := range items {
		out = append(out, toDTO(r))
	}
	writeJSON(c, http.StatusOK, gin.H{"plugins": out, "count": len(out)})
}

func (h *Handler) GetPlugin(c *gin.Context) {
	reg, err := h.svc.GetPlugin(c.Request.Context(), workspaceFromGin(c), c.Param("plugin_id"))
	if errors.Is(err, app.ErrPluginNotFound) {
		writeJSON(c, http.StatusNotFound, gin.H{"error_code": "PLUGIN_NOT_FOUND", "message": err.Error()})
		return
	}
	if err != nil {
		writeJSON(c, http.StatusBadRequest, gin.H{"error_code": "PLUGIN_GET_FAILED", "message": err.Error()})
		return
	}
	writeJSON(c, http.StatusOK, toDTO(reg))
}

func (h *Handler) DeletePlugin(c *gin.Context) {
	err := h.svc.DeletePlugin(c.Request.Context(), workspaceFromGin(c), c.Param("plugin_id"))
	if errors.Is(err, app.ErrPluginNotFound) {
		writeJSON(c, http.StatusNotFound, gin.H{"error_code": "PLUGIN_NOT_FOUND", "message": err.Error()})
		return
	}
	if err != nil {
		writeJSON(c, http.StatusBadRequest, gin.H{"error_code": "PLUGIN_DELETE_FAILED", "message": err.Error()})
		return
	}
	writeJSON(c, http.StatusOK, gin.H{"deleted": true, "plugin_id": c.Param("plugin_id")})
}

func (h *Handler) CheckHealth(c *gin.Context) {
	reg, err := h.svc.CheckHealth(c.Request.Context(), workspaceFromGin(c), c.Param("plugin_id"))
	if errors.Is(err, app.ErrPluginNotFound) {
		writeJSON(c, http.StatusNotFound, gin.H{"error_code": "PLUGIN_NOT_FOUND", "message": err.Error()})
		return
	}
	if err != nil {
		writeJSON(c, http.StatusBadRequest, gin.H{"error_code": "PLUGIN_HEALTH_FAILED", "message": err.Error()})
		return
	}
	writeJSON(c, http.StatusOK, toDTO(reg))
}

func workspaceFromGin(c *gin.Context) contracts.WorkspaceID {
	if actor, ok := kernel.ActorFromGin(c); ok {
		return actor.WorkspaceID
	}
	return ""
}

func toDTO(r domain.PluginRegistration) pluginDTO {
	lastHealthAt := ""
	if r.LastHealthAt != nil {
		lastHealthAt = r.LastHealthAt.Format(time.RFC3339Nano)
	}
	return pluginDTO{
		ID:            r.ID,
		WorkspaceID:   r.WorkspaceID.String(),
		PluginID:      r.PluginID,
		Name:          r.Name,
		Version:       r.Version,
		Tier:          string(r.Tier),
		Manifest:      r.Manifest,
		Enabled:       r.Enabled,
		HealthStatus:  string(r.HealthStatus),
		LastHealthAt:  lastHealthAt,
		LastHealthMsg: r.LastHealthMsg,
		RegisteredAt:  r.RegisteredAt.Format(time.RFC3339Nano),
		UpdatedAt:     r.UpdatedAt.Format(time.RFC3339Nano),
	}
}

func writeJSON(c *gin.Context, status int, payload any) {
	raw, err := sonic.Marshal(payload)
	if err != nil {
		c.AbortWithStatus(http.StatusInternalServerError)
		return
	}
	c.Data(status, "application/json; charset=utf-8", raw)
}
