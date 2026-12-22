// Package http provides Gin HTTP handlers for managed hosts.
package http

import (
	"errors"
	"net/http"
	"time"

	"github.com/bytedance/sonic"
	"github.com/gin-gonic/gin"
	"github.com/DRAG0NM/Intermind/services/control-plane/kernel"
	"github.com/DRAG0NM/Intermind/services/control-plane/modules/asset/internal/app"
	"github.com/DRAG0NM/Intermind/services/control-plane/modules/asset/internal/domain"
	"github.com/DRAG0NM/Intermind/services/control-plane/pkg/contracts"
)

type hostDTO struct {
	ID            string            `json:"id"`
	WorkspaceID   string            `json:"workspace_id"`
	URN           string            `json:"urn"`
	Hostname      string            `json:"hostname"`
	Address       string            `json:"address"`
	OS            string            `json:"os"`
	Arch          string            `json:"arch"`
	CredentialRef string            `json:"credential_ref"`
	Labels        map[string]string `json:"labels,omitempty"`
	ClusterID     string            `json:"cluster_id"`
	Region        string            `json:"region"`
	Status        string            `json:"status"`
	Version       int64             `json:"version"`
	UpdatedAt     string            `json:"updated_at"`
}

type upsertHostReq struct {
	URN           string            `json:"urn"`
	Hostname      string            `json:"hostname"`
	Address       string            `json:"address"`
	OS            string            `json:"os"`
	Arch          string            `json:"arch"`
	CredentialRef string            `json:"credential_ref"`
	Labels        map[string]string `json:"labels"`
	ClusterID     string            `json:"cluster_id"`
	Region        string            `json:"region"`
	Status        string            `json:"status"`
}

type Handler struct {
	svc *app.Service
}

func NewHandler(svc *app.Service) *Handler { return &Handler{svc: svc} }

func (h *Handler) ListHosts(c *gin.Context) {
	ws := workspaceFromGin(c)
	hosts, err := h.svc.ListHosts(c.Request.Context(), ws)
	if err != nil {
		writeJSON(c, http.StatusBadRequest, gin.H{"error_code": "ASSET_LIST_FAILED", "message": err.Error()})
		return
	}
	out := make([]hostDTO, 0, len(hosts))
	for _, host := range hosts {
		out = append(out, toDTO(host))
	}
	writeJSON(c, http.StatusOK, gin.H{"hosts": out, "count": len(out)})
}

func (h *Handler) GetHostByURN(c *gin.Context) {
	ws := workspaceFromGin(c)
	urn := c.Query("urn")
	host, err := h.svc.GetHost(c.Request.Context(), ws, urn)
	if errors.Is(err, app.ErrHostNotFound) {
		writeJSON(c, http.StatusNotFound, gin.H{"error_code": "ASSET_NOT_FOUND", "message": err.Error()})
		return
	}
	if err != nil {
		writeJSON(c, http.StatusBadRequest, gin.H{"error_code": "ASSET_GET_FAILED", "message": err.Error()})
		return
	}
	writeJSON(c, http.StatusOK, toDTO(host))
}

func (h *Handler) UpsertHost(c *gin.Context) {
	ws := workspaceFromGin(c)
	var req upsertHostReq
	if err := sonic.ConfigDefault.NewDecoder(c.Request.Body).Decode(&req); err != nil {
		writeJSON(c, http.StatusBadRequest, gin.H{"error_code": "INVALID_BODY", "message": err.Error()})
		return
	}
	host, err := h.svc.UpsertHost(c.Request.Context(), app.UpsertHostInput{
		WorkspaceID:   ws,
		URN:           req.URN,
		Hostname:      req.Hostname,
		Address:       req.Address,
		OS:            req.OS,
		Arch:          req.Arch,
		CredentialRef: req.CredentialRef,
		Labels:        req.Labels,
		ClusterID:     req.ClusterID,
		Region:        req.Region,
		Status:        domain.HostStatus(req.Status),
	})
	if err != nil {
		writeJSON(c, http.StatusBadRequest, gin.H{"error_code": "ASSET_UPSERT_FAILED", "message": err.Error()})
		return
	}
	writeJSON(c, http.StatusOK, toDTO(host))
}

func workspaceFromGin(c *gin.Context) contracts.WorkspaceID {
	if actor, ok := kernel.ActorFromGin(c); ok {
		return actor.WorkspaceID
	}
	return ""
}

func toDTO(h domain.ManagedHost) hostDTO {
	return hostDTO{
		ID:            h.ID,
		WorkspaceID:   h.WorkspaceID.String(),
		URN:           h.URN,
		Hostname:      h.Hostname,
		Address:       h.Address,
		OS:            h.OS,
		Arch:          h.Arch,
		CredentialRef: h.CredentialRef,
		Labels:        h.Labels,
		ClusterID:     h.ClusterID,
		Region:        h.Region,
		Status:        string(h.Status),
		Version:       h.Version,
		UpdatedAt:     h.UpdatedAt.Format(time.RFC3339Nano),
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
