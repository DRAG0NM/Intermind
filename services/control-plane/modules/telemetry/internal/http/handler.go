// Package http provides Gin HTTP handlers for telemetry alert ingestion and querying.
package http

import (
	"net/http"
	"strconv"
	"time"

	"github.com/bytedance/sonic"
	"github.com/gin-gonic/gin"
	"github.com/intermind-ai/intermind/v2/services/control-plane/kernel"
	"github.com/intermind-ai/intermind/v2/services/control-plane/modules/telemetry/internal/app"
	"github.com/intermind-ai/intermind/v2/services/control-plane/modules/telemetry/internal/domain"
	"github.com/intermind-ai/intermind/v2/services/control-plane/pkg/contracts"
)

type ingestAlertReq struct {
	AlertID      string            `json:"alert_id"`
	Fingerprint  string            `json:"fingerprint"`
	Severity     string            `json:"severity"`
	Title        string            `json:"title"`
	Summary      string            `json:"summary"`
	TargetURN    string            `json:"target_urn"`
	SourceSystem string            `json:"source_system"`
	StartsAt     *time.Time        `json:"starts_at"`
	EndsAt       *time.Time        `json:"ends_at"`
	Labels       map[string]string `json:"labels"`
	Annotations  map[string]string `json:"annotations"`
}

type Handler struct {
	svc *app.Service
}

func NewHandler(svc *app.Service) *Handler { return &Handler{svc: svc} }

func (h *Handler) IngestAlert(c *gin.Context) {
	ws := workspaceFromGin(c)
	var req ingestAlertReq
	if err := sonic.ConfigDefault.NewDecoder(c.Request.Body).Decode(&req); err != nil {
		writeJSON(c, http.StatusBadRequest, gin.H{"error_code": "INVALID_BODY", "message": err.Error()})
		return
	}
	var startsAt time.Time
	if req.StartsAt != nil {
		startsAt = *req.StartsAt
	}
	alert, err := h.svc.IngestAlert(c.Request.Context(), app.IngestAlertInput{
		WorkspaceID:  ws,
		AlertID:      req.AlertID,
		Fingerprint:  req.Fingerprint,
		Severity:     domain.Severity(req.Severity),
		Title:        req.Title,
		Summary:      req.Summary,
		TargetURN:    req.TargetURN,
		SourceSystem: req.SourceSystem,
		StartsAt:     startsAt,
		EndsAt:       req.EndsAt,
		Labels:       req.Labels,
		Annotations:  req.Annotations,
	})
	if err != nil {
		writeJSON(c, http.StatusBadRequest, gin.H{"error_code": "TELEMETRY_INGEST_FAILED", "message": err.Error()})
		return
	}
	writeJSON(c, http.StatusAccepted, alertToDTO(alert))
}

func (h *Handler) QueryAlerts(c *gin.Context) {
	ws := workspaceFromGin(c)
	limit := 50
	if raw := c.Query("limit"); raw != "" {
		if parsed, err := strconv.Atoi(raw); err == nil {
			limit = parsed
		}
	}
	items, err := h.svc.QueryAlerts(c.Request.Context(), app.AlertQuery{
		WorkspaceID: ws,
		TargetURN:   c.Query("target_urn"),
		Severity:    domain.Severity(c.Query("severity")),
		Limit:       limit,
	})
	if err != nil {
		writeJSON(c, http.StatusBadRequest, gin.H{"error_code": "TELEMETRY_QUERY_FAILED", "message": err.Error()})
		return
	}
	out := make([]map[string]any, 0, len(items))
	for _, a := range items {
		out = append(out, alertToDTO(a))
	}
	writeJSON(c, http.StatusOK, gin.H{"alerts": out, "count": len(out)})
}

func alertToDTO(a domain.AlertObservation) map[string]any {
	m := map[string]any{
		"id":            a.ID,
		"alert_id":      a.AlertID,
		"workspace_id":  a.WorkspaceID.String(),
		"fingerprint":   a.Fingerprint,
		"severity":      string(a.Severity),
		"title":         a.Title,
		"summary":       a.Summary,
		"target_urn":    a.TargetURN,
		"source_system": a.SourceSystem,
		"starts_at":     a.StartsAt.Format(time.RFC3339Nano),
		"labels":        a.Labels,
		"annotations":   a.Annotations,
	}
	if a.EndsAt != nil {
		m["ends_at"] = a.EndsAt.Format(time.RFC3339Nano)
	}
	return m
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
