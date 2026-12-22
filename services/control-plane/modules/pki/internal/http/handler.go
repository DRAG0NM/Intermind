// Package http serves PKI trust bundle and SVID issuance endpoints.
package http

import (
	"net/http"
	"time"

	"github.com/bytedance/sonic"
	"github.com/gin-gonic/gin"
	"github.com/intermind-ai/intermind/v2/services/control-plane/kernel"
	"github.com/intermind-ai/intermind/v2/services/control-plane/modules/pki/internal/app"
	"github.com/intermind-ai/intermind/v2/services/control-plane/pkg/contracts"
)

type issueSVIDReq struct {
	AgentID    string `json:"agent_id"`
	TTLSeconds int64  `json:"ttl_seconds"`
}

type Handler struct {
	svc *app.Service
}

func NewHandler(svc *app.Service) *Handler { return &Handler{svc: svc} }

func (h *Handler) GetCABundle(c *gin.Context) {
	c.Data(http.StatusOK, "application/x-pem-file", h.svc.CACertPEM())
}

func (h *Handler) IssueSVID(c *gin.Context) {
	var ws contracts.WorkspaceID
	if actor, ok := kernel.ActorFromGin(c); ok {
		ws = actor.WorkspaceID
	}
	var req issueSVIDReq
	if err := sonic.ConfigDefault.NewDecoder(c.Request.Body).Decode(&req); err != nil {
		writeJSON(c, http.StatusBadRequest, gin.H{"error_code": "INVALID_BODY", "message": err.Error()})
		return
	}
	ttl := time.Duration(req.TTLSeconds) * time.Second
	issued, err := h.svc.IssueSVID(ws, req.AgentID, ttl, nil, nil)
	if err != nil {
		writeJSON(c, http.StatusBadRequest, gin.H{"error_code": "PKI_ISSUE_FAILED", "message": err.Error()})
		return
	}
	writeJSON(c, http.StatusCreated, gin.H{
		"spiffe_id":  issued.SPIFFEID,
		"cert_pem":   issued.CertPEM,
		"expires_at": issued.ExpiresAt.Format(time.RFC3339Nano),
	})
}

func writeJSON(c *gin.Context, status int, payload any) {
	raw, err := sonic.Marshal(payload)
	if err != nil {
		c.AbortWithStatus(http.StatusInternalServerError)
		return
	}
	c.Data(status, "application/json; charset=utf-8", raw)
}
