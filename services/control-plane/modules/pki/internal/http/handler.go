// Package http serves PKI trust bundle and SVID issuance endpoints.
package http

import (
	"fmt"
	"net"
	"net/http"
	"time"

	"github.com/DRAG0NM/Intermind/services/control-plane/kernel"
	"github.com/DRAG0NM/Intermind/services/control-plane/modules/pki/internal/app"
	"github.com/DRAG0NM/Intermind/services/control-plane/modules/pki/internal/domain"
	"github.com/bytedance/sonic"
	"github.com/gin-gonic/gin"
)

type issueSVIDReq struct {
	WorkspaceID string   `json:"workspace_id,omitempty"`
	AgentID     string   `json:"agent_id"`
	TTLSeconds  *int64   `json:"ttl_seconds,omitempty"`
	DNSNames    []string `json:"dns_names,omitempty"`
	IPs         []string `json:"ips,omitempty"`
}

type Handler struct {
	svc *app.Service
}

func NewHandler(svc *app.Service) *Handler { return &Handler{svc: svc} }

func (h *Handler) GetCABundle(c *gin.Context) {
	c.Data(http.StatusOK, "application/x-pem-file", h.svc.CACertPEM())
}

func (h *Handler) IssueSVID(c *gin.Context) {
	ws, ok := kernel.WorkspaceIDFromGin(c)
	if !ok {
		writeJSON(c, http.StatusUnauthorized, gin.H{"error_code": "UNAUTHORIZED", "message": "authenticated workspace_id is required"})
		return
	}
	var req issueSVIDReq
	if err := sonic.ConfigDefault.NewDecoder(c.Request.Body).Decode(&req); err != nil {
		writeJSON(c, http.StatusBadRequest, gin.H{"error_code": "INVALID_BODY", "message": err.Error()})
		return
	}
	if req.WorkspaceID != "" && req.WorkspaceID != ws.String() {
		writeJSON(c, http.StatusForbidden, gin.H{"error_code": "WORKSPACE_FORBIDDEN", "message": "requested workspace_id does not match authenticated workspace"})
		return
	}
	ttl := domain.DefaultSVIDTTL
	if req.TTLSeconds != nil {
		maxSeconds := int64(domain.MaxSVIDTTL / time.Second)
		if *req.TTLSeconds <= 0 {
			writeJSON(c, http.StatusBadRequest, gin.H{"error_code": "INVALID_TTL", "message": "ttl_seconds must be positive"})
			return
		}
		if *req.TTLSeconds > maxSeconds {
			writeJSON(c, http.StatusBadRequest, gin.H{"error_code": "INVALID_TTL", "message": fmt.Sprintf("ttl_seconds exceeds max %d", maxSeconds)})
			return
		}
		ttl = time.Duration(*req.TTLSeconds) * time.Second
	}
	if len(req.IPs) > domain.MaxSVIDSANCount {
		writeJSON(c, http.StatusBadRequest, gin.H{"error_code": "INVALID_SAN", "message": fmt.Sprintf("ip SAN count %d exceeds max %d", len(req.IPs), domain.MaxSVIDSANCount)})
		return
	}
	var parsedIPs []net.IP
	if len(req.IPs) > 0 {
		parsedIPs = make([]net.IP, len(req.IPs))
		for i, raw := range req.IPs {
			ip := net.ParseIP(raw)
			if ip == nil {
				writeJSON(c, http.StatusBadRequest, gin.H{"error_code": "INVALID_SAN", "message": fmt.Sprintf("invalid ip SAN %q", raw)})
				return
			}
			parsedIPs[i] = ip
		}
	}
	issued, err := h.svc.IssueSVID(ws, req.AgentID, ttl, req.DNSNames, parsedIPs)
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
