// Package http provides Gin HTTP handlers for the database diagnostic module.
package http

import (
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/bytedance/sonic"
	"github.com/gin-gonic/gin"
	"github.com/DRAG0NM/Intermind/services/control-plane/kernel"
	"github.com/DRAG0NM/Intermind/services/control-plane/modules/database/internal/app"
	"github.com/DRAG0NM/Intermind/services/control-plane/modules/database/internal/domain"
	"github.com/DRAG0NM/Intermind/services/control-plane/pkg/contracts"
)

type instanceDTO struct {
	ID              string            `json:"id"`
	WorkspaceID     string            `json:"workspace_id"`
	URN             string            `json:"urn"`
	Name            string            `json:"name"`
	Engine          string            `json:"engine"`
	Host            string            `json:"host"`
	Port            int               `json:"port"`
	DatabaseName    string            `json:"database_name"`
	CredentialRef   string            `json:"credential_ref"`
	PoolMaxConns    int               `json:"pool_max_conns"`
	PoolActiveConns int               `json:"pool_active_conns"`
	PoolIdleConns   int               `json:"pool_idle_conns"`
	Status          string            `json:"status"`
	Metadata        map[string]string `json:"metadata,omitempty"`
	Version         int64             `json:"version"`
	UpdatedAt       string            `json:"updated_at"`
}

type upsertReq struct {
	URN             string            `json:"urn"`
	Name            string            `json:"name"`
	Engine          string            `json:"engine"`
	Host            string            `json:"host"`
	Port            int               `json:"port"`
	DatabaseName    string            `json:"database_name"`
	CredentialRef   string            `json:"credential_ref"`
	PoolMaxConns    int               `json:"pool_max_conns"`
	PoolActiveConns int               `json:"pool_active_conns"`
	PoolIdleConns   int               `json:"pool_idle_conns"`
	Status          string            `json:"status"`
	Metadata        map[string]string `json:"metadata"`
}

type Handler struct {
	svc *app.Service
}

func NewHandler(svc *app.Service) *Handler { return &Handler{svc: svc} }

func (h *Handler) ListInstances(c *gin.Context) {
	items, err := h.svc.ListInstances(c.Request.Context(), workspaceFromGin(c))
	if err != nil {
		writeJSON(c, http.StatusBadRequest, gin.H{"error_code": "DB_LIST_FAILED", "message": err.Error()})
		return
	}
	out := make([]instanceDTO, 0, len(items))
	for _, item := range items {
		out = append(out, toDTO(item))
	}
	writeJSON(c, http.StatusOK, gin.H{"instances": out, "count": len(out)})
}

func (h *Handler) GetInstance(c *gin.Context) {
	inst, err := h.svc.GetInstance(c.Request.Context(), workspaceFromGin(c), c.Query("urn"))
	if errors.Is(err, app.ErrInstanceNotFound) {
		writeJSON(c, http.StatusNotFound, gin.H{"error_code": "DB_NOT_FOUND", "message": err.Error()})
		return
	}
	if err != nil {
		writeJSON(c, http.StatusBadRequest, gin.H{"error_code": "DB_GET_FAILED", "message": err.Error()})
		return
	}
	writeJSON(c, http.StatusOK, toDTO(inst))
}

func (h *Handler) UpsertInstance(c *gin.Context) {
	var req upsertReq
	if err := sonic.ConfigDefault.NewDecoder(c.Request.Body).Decode(&req); err != nil {
		writeJSON(c, http.StatusBadRequest, gin.H{"error_code": "INVALID_BODY", "message": err.Error()})
		return
	}
	inst, err := h.svc.UpsertInstance(c.Request.Context(), app.UpsertInstanceInput{
		WorkspaceID:     workspaceFromGin(c),
		URN:             req.URN,
		Name:            req.Name,
		Engine:          domain.Engine(req.Engine),
		Host:            req.Host,
		Port:            req.Port,
		DatabaseName:    req.DatabaseName,
		CredentialRef:   req.CredentialRef,
		PoolMaxConns:    req.PoolMaxConns,
		PoolActiveConns: req.PoolActiveConns,
		PoolIdleConns:   req.PoolIdleConns,
		Status:          domain.InstanceStatus(req.Status),
		Metadata:        req.Metadata,
	})
	if err != nil {
		writeJSON(c, http.StatusBadRequest, gin.H{"error_code": "DB_UPSERT_FAILED", "message": err.Error()})
		return
	}
	writeJSON(c, http.StatusOK, toDTO(inst))
}

func (h *Handler) InspectPool(c *gin.Context) {
	var req struct {
		URN string `json:"urn"`
	}
	if err := sonic.ConfigDefault.NewDecoder(c.Request.Body).Decode(&req); err != nil {
		writeJSON(c, http.StatusBadRequest, gin.H{"error_code": "INVALID_BODY", "message": err.Error()})
		return
	}
	stats, err := h.svc.InspectPool(c.Request.Context(), workspaceFromGin(c), req.URN)
	if errors.Is(err, app.ErrInstanceNotFound) {
		writeJSON(c, http.StatusNotFound, gin.H{"error_code": "DB_NOT_FOUND", "message": err.Error()})
		return
	}
	if err != nil {
		writeJSON(c, http.StatusBadRequest, gin.H{"error_code": "DB_INSPECT_POOL_FAILED", "message": err.Error()})
		return
	}
	writeJSON(c, http.StatusOK, stats)
}

func (h *Handler) ActiveQueries(c *gin.Context) {
	var req struct {
		URN      string `json:"urn"`
		Template string `json:"template"`
		Query    string `json:"query"`
	}
	if err := sonic.ConfigDefault.NewDecoder(c.Request.Body).Decode(&req); err != nil {
		writeJSON(c, http.StatusBadRequest, gin.H{"error_code": "INVALID_BODY", "message": err.Error()})
		return
	}
	probe := strings.TrimSpace(req.Template)
	if probe == "" {
		probe = req.Query
	}
	res, err := h.svc.InspectActiveQueries(c.Request.Context(), workspaceFromGin(c), req.URN, probe)
	if errors.Is(err, app.ErrInstanceNotFound) {
		writeJSON(c, http.StatusNotFound, gin.H{"error_code": "DB_NOT_FOUND", "message": err.Error()})
		return
	}
	if errors.Is(err, app.ErrArbitrarySQLForbidden) {
		writeJSON(c, http.StatusForbidden, gin.H{"error_code": "DB_ARBITRARY_SQL_FORBIDDEN", "message": err.Error()})
		return
	}
	if errors.Is(err, app.ErrMutatingQueryForbidden) {
		writeJSON(c, http.StatusForbidden, gin.H{"error_code": "DB_READONLY_VIOLATION", "message": err.Error()})
		return
	}
	if err != nil {
		writeJSON(c, http.StatusBadRequest, gin.H{"error_code": "DB_ACTIVE_QUERIES_FAILED", "message": err.Error()})
		return
	}
	writeJSON(c, http.StatusOK, gin.H{
		"template":  res.Template,
		"simulated": res.Simulated,
		"queries":   res.Queries,
		"count":     len(res.Queries),
	})
}

func (h *Handler) RedisInfo(c *gin.Context) {
	var req struct {
		URN     string `json:"urn"`
		Command string `json:"command"`
	}
	if err := sonic.ConfigDefault.NewDecoder(c.Request.Body).Decode(&req); err != nil {
		writeJSON(c, http.StatusBadRequest, gin.H{"error_code": "INVALID_BODY", "message": err.Error()})
		return
	}
	info, err := h.svc.InspectRedisInfo(c.Request.Context(), workspaceFromGin(c), req.URN, req.Command)
	if errors.Is(err, app.ErrInstanceNotFound) {
		writeJSON(c, http.StatusNotFound, gin.H{"error_code": "DB_NOT_FOUND", "message": err.Error()})
		return
	}
	if errors.Is(err, app.ErrMutatingQueryForbidden) {
		writeJSON(c, http.StatusForbidden, gin.H{"error_code": "DB_READONLY_VIOLATION", "message": err.Error()})
		return
	}
	if err != nil {
		writeJSON(c, http.StatusBadRequest, gin.H{"error_code": "DB_REDIS_INFO_FAILED", "message": err.Error()})
		return
	}
	writeJSON(c, http.StatusOK, info)
}

func workspaceFromGin(c *gin.Context) contracts.WorkspaceID {
	if actor, ok := kernel.ActorFromGin(c); ok {
		return actor.WorkspaceID
	}
	return ""
}

func toDTO(d domain.DBInstance) instanceDTO {
	credRef := d.CredentialRef
	if domain.ValidateCredentialRef(credRef) != nil {
		credRef = "[redacted]"
	}
	return instanceDTO{
		ID:              d.ID,
		WorkspaceID:     d.WorkspaceID.String(),
		URN:             d.URN,
		Name:            d.Name,
		Engine:          string(d.Engine),
		Host:            d.Host,
		Port:            d.Port,
		DatabaseName:    d.DatabaseName,
		CredentialRef:   credRef,
		PoolMaxConns:    d.PoolMaxConns,
		PoolActiveConns: d.PoolActiveConns,
		PoolIdleConns:   d.PoolIdleConns,
		Status:          string(d.Status),
		Metadata:        d.Metadata,
		Version:         d.Version,
		UpdatedAt:       d.UpdatedAt.Format(time.RFC3339Nano),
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
