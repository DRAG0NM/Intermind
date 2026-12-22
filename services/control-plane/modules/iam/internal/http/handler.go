// Package http provides Gin HTTP handlers for the IAM vertical slice.
package http

import (
	"net/http"
	"time"

	"github.com/bytedance/sonic"
	"github.com/gin-gonic/gin"
	"github.com/intermind-ai/intermind/v2/services/control-plane/kernel"
	"github.com/intermind-ai/intermind/v2/services/control-plane/modules/iam/internal/app"
	"github.com/intermind-ai/intermind/v2/services/control-plane/pkg/contracts"
)

type workspaceDTO struct {
	ID        string `json:"id"`
	Slug      string `json:"slug"`
	Name      string `json:"name"`
	CreatedAt string `json:"created_at"`
}

type createWorkspaceReq struct {
	Slug string `json:"slug"`
	Name string `json:"name"`
}

type Handler struct {
	svc *app.Service
}

func NewHandler(svc *app.Service) *Handler {
	return &Handler{svc: svc}
}

func (h *Handler) ListWorkspaces(c *gin.Context) {
	var ws contracts.WorkspaceID
	if actor, ok := kernel.ActorFromGin(c); ok {
		ws = actor.WorkspaceID
	}
	items, err := h.svc.ListWorkspaces(c.Request.Context(), ws)
	if err != nil {
		writeJSON(c, http.StatusInternalServerError, gin.H{"error_code": "IAM_LIST_FAILED", "message": err.Error()})
		return
	}
	out := make([]workspaceDTO, 0, len(items))
	for _, w := range items {
		out = append(out, workspaceDTO{
			ID:        w.ID.String(),
			Slug:      w.Slug,
			Name:      w.Name,
			CreatedAt: w.CreatedAt.Format(time.RFC3339Nano),
		})
	}
	writeJSON(c, http.StatusOK, gin.H{"workspaces": out, "count": len(out)})
}

func (h *Handler) CreateWorkspace(c *gin.Context) {
	var req createWorkspaceReq
	if err := sonic.ConfigDefault.NewDecoder(c.Request.Body).Decode(&req); err != nil {
		writeJSON(c, http.StatusBadRequest, gin.H{"error_code": "INVALID_BODY", "message": err.Error()})
		return
	}
	w, err := h.svc.CreateWorkspace(c.Request.Context(), req.Slug, req.Name)
	if err != nil {
		writeJSON(c, http.StatusBadRequest, gin.H{"error_code": "IAM_CREATE_FAILED", "message": err.Error()})
		return
	}
	writeJSON(c, http.StatusCreated, workspaceDTO{
		ID:        w.ID.String(),
		Slug:      w.Slug,
		Name:      w.Name,
		CreatedAt: w.CreatedAt.Format(time.RFC3339Nano),
	})
}

func (h *Handler) ListRoles(c *gin.Context) {
	roles := h.svc.BuiltInRoles()
	names := make([]string, 0, len(roles))
	for _, r := range roles {
		names = append(names, string(r))
	}
	writeJSON(c, http.StatusOK, gin.H{"roles": names})
}

func writeJSON(c *gin.Context, status int, payload any) {
	raw, err := sonic.Marshal(payload)
	if err != nil {
		c.AbortWithStatus(http.StatusInternalServerError)
		return
	}
	c.Data(status, "application/json; charset=utf-8", raw)
}
