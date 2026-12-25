// Package http provides Gin HTTP handlers for the Nginx module.
package http

import (
	"errors"
	"net/http"
	"time"

	"github.com/bytedance/sonic"
	"github.com/gin-gonic/gin"
	"github.com/DRAG0NM/Intermind/services/control-plane/kernel"
	"github.com/DRAG0NM/Intermind/services/control-plane/modules/nginx/internal/app"
	"github.com/DRAG0NM/Intermind/services/control-plane/modules/nginx/internal/domain"
	"github.com/DRAG0NM/Intermind/services/control-plane/pkg/contracts"
)

type upstreamDTO struct {
	ID             string                 `json:"id"`
	WorkspaceID    string                 `json:"workspace_id"`
	URN            string                 `json:"urn"`
	Name           string                 `json:"name"`
	Cluster        string                 `json:"cluster"`
	HostURN        string                 `json:"host_urn"`
	Backends       []domain.BackendServer `json:"backends"`
	VHosts         []domain.VHost         `json:"vhosts"`
	ConfigHash     string                 `json:"config_hash"`
	LastTestPassed bool                   `json:"last_test_passed"`
	Status         string                 `json:"status"`
	Version        int64                  `json:"version"`
	VersionTag     string                 `json:"version_tag"`
	UpdatedAt      string                 `json:"updated_at"`
}

type Handler struct {
	svc *app.Service
}

func NewHandler(svc *app.Service) *Handler { return &Handler{svc: svc} }

func (h *Handler) ListUpstreams(c *gin.Context) {
	items, err := h.svc.ListUpstreams(c.Request.Context(), workspaceFromGin(c))
	if err != nil {
		writeJSON(c, http.StatusBadRequest, gin.H{"error_code": "NGINX_LIST_FAILED", "message": err.Error()})
		return
	}
	out := make([]upstreamDTO, 0, len(items))
	for _, u := range items {
		out = append(out, toDTO(u))
	}
	writeJSON(c, http.StatusOK, gin.H{"upstreams": out, "count": len(out)})
}

func (h *Handler) GetUpstream(c *gin.Context) {
	u, err := h.svc.GetUpstream(c.Request.Context(), workspaceFromGin(c), c.Query("urn"))
	if errors.Is(err, app.ErrUpstreamNotFound) {
		writeJSON(c, http.StatusNotFound, gin.H{"error_code": "NGINX_NOT_FOUND", "message": err.Error()})
		return
	}
	if err != nil {
		writeJSON(c, http.StatusBadRequest, gin.H{"error_code": "NGINX_GET_FAILED", "message": err.Error()})
		return
	}
	writeJSON(c, http.StatusOK, toDTO(u))
}

func (h *Handler) UpsertUpstream(c *gin.Context) {
	var req struct {
		URN            string                 `json:"urn"`
		Name           string                 `json:"name"`
		Cluster        string                 `json:"cluster"`
		HostURN        string                 `json:"host_urn"`
		Backends       []domain.BackendServer `json:"backends"`
		VHosts         []domain.VHost         `json:"vhosts"`
		ConfigHash     string                 `json:"config_hash"`
		ConfigSnippet  string                 `json:"config_snippet"`
		LastTestPassed *bool                  `json:"last_test_passed"`
		Status         string                 `json:"status"`
	}
	if err := sonic.ConfigDefault.NewDecoder(c.Request.Body).Decode(&req); err != nil {
		writeJSON(c, http.StatusBadRequest, gin.H{"error_code": "INVALID_BODY", "message": err.Error()})
		return
	}
	if req.LastTestPassed != nil {
		writeJSON(c, http.StatusBadRequest, gin.H{"error_code": "NGINX_CLIENT_TEST_FLAG_FORBIDDEN", "message": app.ErrClientTestFlagRejected.Error()})
		return
	}
	u, err := h.svc.UpsertUpstream(c.Request.Context(), app.UpsertUpstreamInput{
		WorkspaceID: workspaceFromGin(c),
		URN:         req.URN,
		Name:        req.Name,
		Cluster:     req.Cluster,
		HostURN:     req.HostURN,
		Backends:    req.Backends,
		VHosts:      req.VHosts,
		ConfigHash:    req.ConfigHash,
		ConfigSnippet: req.ConfigSnippet,
		Status:        domain.UpstreamStatus(req.Status),
	})
	if errors.Is(err, app.ErrConfigSnippetTooLarge) {
		writeJSON(c, http.StatusRequestEntityTooLarge, gin.H{"error_code": "NGINX_CONFIG_SNIPPET_TOO_LARGE", "message": err.Error()})
		return
	}
	if err != nil {
		writeJSON(c, http.StatusBadRequest, gin.H{"error_code": "NGINX_UPSERT_FAILED", "message": err.Error()})
		return
	}
	writeJSON(c, http.StatusOK, toDTO(u))
}

func (h *Handler) InspectCertificates(c *gin.Context) {
	certs, err := h.svc.InspectCertificates(c.Request.Context(), workspaceFromGin(c), time.Now().UTC())
	if err != nil {
		writeJSON(c, http.StatusBadRequest, gin.H{"error_code": "NGINX_CERTS_FAILED", "message": err.Error()})
		return
	}
	writeJSON(c, http.StatusOK, gin.H{"certificates": certs, "count": len(certs)})
}

func (h *Handler) TestConfig(c *gin.Context) {
	var req struct {
		URN           string `json:"urn"`
		ConfigSnippet string `json:"config_snippet"`
	}
	if err := sonic.ConfigDefault.NewDecoder(c.Request.Body).Decode(&req); err != nil {
		writeJSON(c, http.StatusBadRequest, gin.H{"error_code": "INVALID_BODY", "message": err.Error()})
		return
	}
	res, err := h.svc.TestConfig(c.Request.Context(), workspaceFromGin(c), req.URN, req.ConfigSnippet)
	if errors.Is(err, app.ErrUpstreamNotFound) {
		writeJSON(c, http.StatusNotFound, gin.H{"error_code": "NGINX_NOT_FOUND", "message": err.Error()})
		return
	}
	if errors.Is(err, app.ErrConfigSnippetTooLarge) {
		writeJSON(c, http.StatusRequestEntityTooLarge, gin.H{"error_code": "NGINX_CONFIG_SNIPPET_TOO_LARGE", "message": err.Error()})
		return
	}
	if err != nil {
		writeJSON(c, http.StatusBadRequest, gin.H{"error_code": "NGINX_TEST_FAILED", "message": err.Error()})
		return
	}
	writeJSON(c, http.StatusOK, res)
}

func (h *Handler) CreateSnapshot(c *gin.Context) {
	var req struct {
		URN string `json:"urn"`
	}
	if err := sonic.ConfigDefault.NewDecoder(c.Request.Body).Decode(&req); err != nil {
		writeJSON(c, http.StatusBadRequest, gin.H{"error_code": "INVALID_BODY", "message": err.Error()})
		return
	}
	snap, err := h.svc.CreateSnapshot(c.Request.Context(), workspaceFromGin(c), req.URN)
	if errors.Is(err, app.ErrUpstreamNotFound) {
		writeJSON(c, http.StatusNotFound, gin.H{"error_code": "NGINX_NOT_FOUND", "message": err.Error()})
		return
	}
	if err != nil {
		writeJSON(c, http.StatusBadRequest, gin.H{"error_code": "NGINX_SNAPSHOT_FAILED", "message": err.Error()})
		return
	}
	writeJSON(c, http.StatusOK, snap)
}

func (h *Handler) ReloadConfig(c *gin.Context) {
	var req struct {
		URN            string `json:"urn"`
		ConfigSnippet  string `json:"config_snippet"`
		IdempotencyKey string `json:"idempotency_key"`
		TargetVersion  string `json:"target_version"`
		PreSnapshotID  string `json:"pre_snapshot_id"`
		DryRun         bool   `json:"dry_run"`
	}
	if err := sonic.ConfigDefault.NewDecoder(c.Request.Body).Decode(&req); err != nil {
		writeJSON(c, http.StatusBadRequest, gin.H{"error_code": "INVALID_BODY", "message": err.Error()})
		return
	}
	res, err := h.svc.ReloadConfig(c.Request.Context(), app.ReloadInput{
		WorkspaceID:    workspaceFromGin(c),
		URN:            req.URN,
		ConfigSnippet:  req.ConfigSnippet,
		IdempotencyKey: req.IdempotencyKey,
		TargetVersion:  req.TargetVersion,
		PreSnapshotID:  req.PreSnapshotID,
		DryRun:         req.DryRun,
	})
	if errors.Is(err, app.ErrUpstreamNotFound) {
		writeJSON(c, http.StatusNotFound, gin.H{"error_code": "NGINX_NOT_FOUND", "message": err.Error()})
		return
	}
	if errors.Is(err, app.ErrVersionConflict) {
		writeJSON(c, http.StatusConflict, gin.H{"error_code": "TNR_VERSION_CONFLICT", "message": err.Error()})
		return
	}
	if errors.Is(err, app.ErrIdempotencyConflict) {
		writeJSON(c, http.StatusConflict, gin.H{"error_code": "TNR_IDEMPOTENCY_CONFLICT", "message": err.Error()})
		return
	}
	if errors.Is(err, app.ErrSnapshotInvalid) {
		writeJSON(c, http.StatusBadRequest, gin.H{"error_code": "TNR_SNAPSHOT_INVALID", "message": err.Error()})
		return
	}
	if errors.Is(err, app.ErrConfigSnippetTooLarge) {
		writeJSON(c, http.StatusRequestEntityTooLarge, gin.H{"error_code": "NGINX_CONFIG_SNIPPET_TOO_LARGE", "message": err.Error()})
		return
	}
	if err != nil {
		writeJSON(c, http.StatusBadRequest, gin.H{"error_code": "NGINX_RELOAD_DENIED", "message": err.Error()})
		return
	}
	writeJSON(c, http.StatusOK, gin.H{
		"status":           res.Status,
		"dry_run":          res.DryRun,
		"replayed":         res.Replayed,
		"simulated":        res.Simulated,
		"applied":          res.Applied,
		"syntax_validated": res.SyntaxValidated,
		"test_passed":      res.TestPassed,
		"test_message":     res.TestMessage,
		"pre_snapshot":     res.PreSnapshot,
		"upstream":         toDTO(res.Upstream),
	})
}

func workspaceFromGin(c *gin.Context) contracts.WorkspaceID {
	if actor, ok := kernel.ActorFromGin(c); ok {
		return actor.WorkspaceID
	}
	return ""
}

func toDTO(u domain.NginxUpstream) upstreamDTO {
	return upstreamDTO{
		ID:             u.ID,
		WorkspaceID:    u.WorkspaceID.String(),
		URN:            u.URN,
		Name:           u.Name,
		Cluster:        u.Cluster,
		HostURN:        u.HostURN,
		Backends:       u.Backends,
		VHosts:         u.VHosts,
		ConfigHash:     u.ConfigHash,
		LastTestPassed: u.LastTestPassed,
		Status:         string(u.Status),
		Version:        u.Version,
		VersionTag:     u.VersionTag(),
		UpdatedAt:      u.UpdatedAt.Format(time.RFC3339Nano),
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
