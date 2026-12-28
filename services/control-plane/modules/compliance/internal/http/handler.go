// Package http provides Gin HTTP handlers for compliance audit, legal holds, and evidence bundles.
package http

import (
	"errors"
	"net/http"
	"strconv"
	"time"

	"github.com/bytedance/sonic"
	"github.com/gin-gonic/gin"
	"github.com/DRAG0NM/Intermind/services/control-plane/kernel"
	"github.com/DRAG0NM/Intermind/services/control-plane/modules/compliance/internal/app"
	"github.com/DRAG0NM/Intermind/services/control-plane/modules/compliance/internal/domain"
	"github.com/DRAG0NM/Intermind/services/control-plane/pkg/contracts"
)

type createLegalHoldReq struct {
	TargetRef string `json:"target_ref"`
	Reason    string `json:"reason"`
}

type evidenceBundleReq struct {
	Files []struct {
		Path    string `json:"path"`
		Content string `json:"content"`
	} `json:"files"`
}

type Handler struct {
	svc *app.Service
}

func NewHandler(svc *app.Service) *Handler { return &Handler{svc: svc} }

func (h *Handler) ListAuditLogs(c *gin.Context) {
	ws := workspaceFromGin(c)
	limit := 50
	if raw := c.Query("limit"); raw != "" {
		if parsed, err := strconv.Atoi(raw); err == nil {
			limit = parsed
		}
	}
	items, err := h.svc.ListAudit(c.Request.Context(), ws, limit)
	if err != nil {
		writeJSON(c, http.StatusBadRequest, gin.H{"error_code": "COMPLIANCE_AUDIT_FAILED", "message": err.Error()})
		return
	}
	out := make([]map[string]any, 0, len(items))
	for _, e := range items {
		row := map[string]any{
			"id":           e.ID,
			"workspace_id": e.WorkspaceID.String(),
			"actor_id":     e.ActorID,
			"action":       e.Action,
			"resource_urn": e.ResourceURN,
			"decision":     e.Decision,
			"details":      e.Details,
			"recorded_at":  e.RecordedAt.Format(time.RFC3339Nano),
		}
		if e.PrevHash != "" {
			row["prev_hash"] = e.PrevHash
		}
		if e.ChainHash != "" {
			row["chain_hash"] = e.ChainHash
		}
		out = append(out, row)
	}
	writeJSON(c, http.StatusOK, gin.H{"audit_logs": out, "count": len(out)})
}

func (h *Handler) VerifyAuditChain(c *gin.Context) {
	actor, ok := kernel.ActorFromGin(c)
	if !ok || actor.WorkspaceID == "" {
		writeJSON(c, http.StatusUnauthorized, gin.H{"error_code": "UNAUTHORIZED", "message": "authenticated workspace context required"})
		return
	}
	count, err := h.svc.VerifyAuditChain(c.Request.Context(), actor.WorkspaceID)
	if errors.Is(err, app.ErrAuditChainTampered) {
		writeJSON(c, http.StatusConflict, gin.H{"valid": false, "error": "audit_chain_tampered"})
		return
	}
	if err != nil {
		writeJSON(c, http.StatusInternalServerError, gin.H{"error_code": "AUDIT_VERIFY_FAILED", "message": "failed to verify audit chain"})
		return
	}
	writeJSON(c, http.StatusOK, gin.H{"valid": true, "verified_count": count})
}

func (h *Handler) CreateLegalHold(c *gin.Context) {
	actor, _ := kernel.ActorFromGin(c)
	createdBy := actor.ActorID
	if createdBy == "" {
		createdBy = "system"
	}
	var req createLegalHoldReq
	if err := sonic.ConfigDefault.NewDecoder(c.Request.Body).Decode(&req); err != nil {
		writeJSON(c, http.StatusBadRequest, gin.H{"error_code": "INVALID_BODY", "message": err.Error()})
		return
	}
	hold, err := h.svc.CreateLegalHold(c.Request.Context(), actor.WorkspaceID, req.TargetRef, req.Reason, createdBy)
	if err != nil {
		writeJSON(c, http.StatusBadRequest, gin.H{"error_code": "LEGAL_HOLD_FAILED", "message": err.Error()})
		return
	}
	writeJSON(c, http.StatusCreated, gin.H{
		"id":           hold.ID,
		"workspace_id": hold.WorkspaceID.String(),
		"target_ref":   hold.TargetRef,
		"reason":       hold.Reason,
		"created_by":   hold.CreatedBy,
		"active":       hold.Active,
		"created_at":   hold.CreatedAt.Format(time.RFC3339Nano),
	})
}

func (h *Handler) ListLegalHolds(c *gin.Context) {
	ws := workspaceFromGin(c)
	holds, err := h.svc.ListLegalHolds(c.Request.Context(), ws)
	if err != nil {
		writeJSON(c, http.StatusBadRequest, gin.H{"error_code": "LEGAL_HOLD_LIST_FAILED", "message": err.Error()})
		return
	}
	out := make([]map[string]any, 0, len(holds))
	for _, hold := range holds {
		out = append(out, map[string]any{
			"id":           hold.ID,
			"workspace_id": hold.WorkspaceID.String(),
			"target_ref":   hold.TargetRef,
			"reason":       hold.Reason,
			"created_by":   hold.CreatedBy,
			"active":       hold.Active,
			"created_at":   hold.CreatedAt.Format(time.RFC3339Nano),
		})
	}
	writeJSON(c, http.StatusOK, gin.H{"legal_holds": out, "count": len(out)})
}

func (h *Handler) CreateEvidenceBundle(c *gin.Context) {
	actor, _ := kernel.ActorFromGin(c)
	createdBy := actor.ActorID
	if createdBy == "" {
		createdBy = "system"
	}
	var req evidenceBundleReq
	if err := sonic.ConfigDefault.NewDecoder(c.Request.Body).Decode(&req); err != nil {
		writeJSON(c, http.StatusBadRequest, gin.H{"error_code": "INVALID_BODY", "message": err.Error()})
		return
	}
	inputs := make([]domain.EvidenceFileInput, 0, len(req.Files))
	for _, f := range req.Files {
		inputs = append(inputs, domain.EvidenceFileInput{Path: f.Path, Content: []byte(f.Content)})
	}
	bundle, err := h.svc.BuildSignedEvidenceBundle(c.Request.Context(), actor.WorkspaceID, createdBy, inputs)
	if errors.Is(err, app.ErrEvidenceBundleTooLarge) {
		writeJSON(c, http.StatusRequestEntityTooLarge, gin.H{"error_code": "EVIDENCE_BUNDLE_TOO_LARGE", "message": err.Error()})
		return
	}
	if err != nil {
		writeJSON(c, http.StatusBadRequest, gin.H{"error_code": "EVIDENCE_BUNDLE_FAILED", "message": err.Error()})
		return
	}
	writeJSON(c, http.StatusCreated, bundle)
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
