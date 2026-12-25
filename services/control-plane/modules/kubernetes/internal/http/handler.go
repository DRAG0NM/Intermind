// Package http provides Gin HTTP handlers for the Kubernetes module.
package http

import (
	"errors"
	"net/http"
	"time"

	"github.com/bytedance/sonic"
	"github.com/gin-gonic/gin"
	"github.com/DRAG0NM/Intermind/services/control-plane/kernel"
	"github.com/DRAG0NM/Intermind/services/control-plane/modules/kubernetes/internal/app"
	"github.com/DRAG0NM/Intermind/services/control-plane/modules/kubernetes/internal/domain"
	"github.com/DRAG0NM/Intermind/services/control-plane/pkg/contracts"
)

type deploymentDTO struct {
	ID                string                   `json:"id"`
	WorkspaceID       string                   `json:"workspace_id"`
	URN               string                   `json:"urn"`
	Cluster           string                   `json:"cluster"`
	Namespace         string                   `json:"namespace"`
	Name              string                   `json:"name"`
	Image             string                   `json:"image"`
	Replicas          int32                    `json:"replicas"`
	AvailableReplicas int32                    `json:"available_replicas"`
	Revision          int64                    `json:"revision"`
	Status            string                   `json:"status"`
	Labels            map[string]string        `json:"labels,omitempty"`
	RolloutHistory    []domain.RolloutRevision `json:"rollout_history"`
	Pods              []domain.PodSummary      `json:"pods"`
	Version           int64                    `json:"version"`
	VersionTag        string                   `json:"version_tag"`
	UpdatedAt         string                   `json:"updated_at"`
}

type upsertReq struct {
	URN               string              `json:"urn"`
	Cluster           string              `json:"cluster"`
	Namespace         string              `json:"namespace"`
	Name              string              `json:"name"`
	Image             string              `json:"image"`
	Replicas          int32               `json:"replicas"`
	AvailableReplicas int32               `json:"available_replicas"`
	Status            string              `json:"status"`
	Labels            map[string]string   `json:"labels"`
	Pods              []domain.PodSummary `json:"pods"`
}

type scaleReq struct {
	URN            string `json:"urn"`
	Namespace      string `json:"namespace,omitempty"`
	Name           string `json:"name,omitempty"`
	TargetReplicas int32  `json:"target_replicas"`
	IdempotencyKey string `json:"idempotency_key"`
	TargetVersion  string `json:"target_version"`
	PreSnapshotID  string `json:"pre_snapshot_id"`
	DryRun         bool   `json:"dry_run"`
}

type rollbackReq struct {
	URN            string `json:"urn"`
	Namespace      string `json:"namespace,omitempty"`
	Name           string `json:"name,omitempty"`
	TargetRevision int64  `json:"target_revision"`
	IdempotencyKey string `json:"idempotency_key"`
	TargetVersion  string `json:"target_version"`
	PreSnapshotID  string `json:"pre_snapshot_id"`
	DryRun         bool   `json:"dry_run"`
}

type Handler struct {
	svc *app.Service
}

func NewHandler(svc *app.Service) *Handler { return &Handler{svc: svc} }

func (h *Handler) ListClusters(c *gin.Context) {
	clusters, err := h.svc.ListClusters(c.Request.Context(), workspaceFromGin(c))
	if err != nil {
		writeJSON(c, http.StatusBadRequest, gin.H{"error_code": "K8S_CLUSTER_LIST_FAILED", "message": err.Error()})
		return
	}
	writeJSON(c, http.StatusOK, gin.H{"clusters": clusters, "count": len(clusters)})
}

func (h *Handler) ListDeployments(c *gin.Context) {
	items, err := h.svc.ListDeployments(c.Request.Context(), workspaceFromGin(c))
	if err != nil {
		writeJSON(c, http.StatusBadRequest, gin.H{"error_code": "K8S_LIST_FAILED", "message": err.Error()})
		return
	}
	out := make([]deploymentDTO, 0, len(items))
	for _, d := range items {
		out = append(out, toDTO(d))
	}
	writeJSON(c, http.StatusOK, gin.H{"deployments": out, "count": len(out)})
}

func (h *Handler) GetDeployment(c *gin.Context) {
	d, err := h.svc.GetDeployment(c.Request.Context(), workspaceFromGin(c), c.Query("urn"))
	if errors.Is(err, app.ErrDeploymentNotFound) {
		writeJSON(c, http.StatusNotFound, gin.H{"error_code": "K8S_NOT_FOUND", "message": err.Error()})
		return
	}
	if err != nil {
		writeJSON(c, http.StatusBadRequest, gin.H{"error_code": "K8S_GET_FAILED", "message": err.Error()})
		return
	}
	writeJSON(c, http.StatusOK, toDTO(d))
}

func (h *Handler) UpsertDeployment(c *gin.Context) {
	var req upsertReq
	if err := sonic.ConfigDefault.NewDecoder(c.Request.Body).Decode(&req); err != nil {
		writeJSON(c, http.StatusBadRequest, gin.H{"error_code": "INVALID_BODY", "message": err.Error()})
		return
	}
	d, err := h.svc.UpsertDeployment(c.Request.Context(), app.UpsertDeploymentInput{
		WorkspaceID:       workspaceFromGin(c),
		URN:               req.URN,
		Cluster:           req.Cluster,
		Namespace:         req.Namespace,
		Name:              req.Name,
		Image:             req.Image,
		Replicas:          req.Replicas,
		AvailableReplicas: req.AvailableReplicas,
		Status:            domain.DeploymentStatus(req.Status),
		Labels:            req.Labels,
		Pods:              req.Pods,
	})
	if errors.Is(err, app.ErrNamespaceNotAuthorized) {
		writeJSON(c, http.StatusForbidden, gin.H{"error_code": "K8S_NAMESPACE_NOT_AUTHORIZED", "message": err.Error()})
		return
	}
	if err != nil {
		writeJSON(c, http.StatusBadRequest, gin.H{"error_code": "K8S_UPSERT_FAILED", "message": err.Error()})
		return
	}
	writeJSON(c, http.StatusOK, toDTO(d))
}

func (h *Handler) GetRolloutHistory(c *gin.Context) {
	history, err := h.svc.GetRolloutHistory(c.Request.Context(), workspaceFromGin(c), c.Query("urn"))
	if errors.Is(err, app.ErrDeploymentNotFound) {
		writeJSON(c, http.StatusNotFound, gin.H{"error_code": "K8S_NOT_FOUND", "message": err.Error()})
		return
	}
	if err != nil {
		writeJSON(c, http.StatusBadRequest, gin.H{"error_code": "K8S_HISTORY_FAILED", "message": err.Error()})
		return
	}
	writeJSON(c, http.StatusOK, gin.H{"history": history, "count": len(history)})
}

func (h *Handler) ListPods(c *gin.Context) {
	pods, err := h.svc.ListPods(c.Request.Context(), workspaceFromGin(c), c.Query("deployment_urn"))
	if errors.Is(err, app.ErrDeploymentNotFound) {
		writeJSON(c, http.StatusNotFound, gin.H{"error_code": "K8S_NOT_FOUND", "message": err.Error()})
		return
	}
	if err != nil {
		writeJSON(c, http.StatusBadRequest, gin.H{"error_code": "K8S_PODS_FAILED", "message": err.Error()})
		return
	}
	writeJSON(c, http.StatusOK, gin.H{"pods": pods, "count": len(pods)})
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
	if errors.Is(err, app.ErrDeploymentNotFound) {
		writeJSON(c, http.StatusNotFound, gin.H{"error_code": "K8S_NOT_FOUND", "message": err.Error()})
		return
	}
	if err != nil {
		writeJSON(c, http.StatusBadRequest, gin.H{"error_code": "K8S_SNAPSHOT_FAILED", "message": err.Error()})
		return
	}
	writeJSON(c, http.StatusOK, snap)
}

func (h *Handler) ScaleDeployment(c *gin.Context) {
	var req scaleReq
	if err := sonic.ConfigDefault.NewDecoder(c.Request.Body).Decode(&req); err != nil {
		writeJSON(c, http.StatusBadRequest, gin.H{"error_code": "INVALID_BODY", "message": err.Error()})
		return
	}
	res, err := h.svc.ScaleDeployment(c.Request.Context(), app.ScaleInput{
		WorkspaceID:    workspaceFromGin(c),
		URN:            req.URN,
		Namespace:      req.Namespace,
		Name:           req.Name,
		TargetReplicas: req.TargetReplicas,
		IdempotencyKey: req.IdempotencyKey,
		TargetVersion:  req.TargetVersion,
		PreSnapshotID:  req.PreSnapshotID,
		DryRun:         req.DryRun,
	})
	if errors.Is(err, app.ErrDeploymentNotFound) {
		writeJSON(c, http.StatusNotFound, gin.H{"error_code": "K8S_NOT_FOUND", "message": err.Error()})
		return
	}
	if errors.Is(err, app.ErrNamespaceNotAuthorized) {
		writeJSON(c, http.StatusForbidden, gin.H{"error_code": "K8S_NAMESPACE_NOT_AUTHORIZED", "message": err.Error()})
		return
	}
	if errors.Is(err, app.ErrTargetMismatch) {
		writeJSON(c, http.StatusForbidden, gin.H{"error_code": "K8S_TARGET_MISMATCH", "message": err.Error()})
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
	if err != nil {
		writeJSON(c, http.StatusBadRequest, gin.H{"error_code": "K8S_SCALE_DENIED", "message": err.Error()})
		return
	}
	writeJSON(c, http.StatusOK, gin.H{
		"status":       res.Status,
		"dry_run":      res.DryRun,
		"replayed":     res.Replayed,
		"simulated":    res.Simulated,
		"pre_snapshot": res.PreSnapshot,
		"diff":         res.Diff,
		"deployment":   toDTO(res.Deployment),
	})
}

func (h *Handler) RollbackDeployment(c *gin.Context) {
	var req rollbackReq
	if err := sonic.ConfigDefault.NewDecoder(c.Request.Body).Decode(&req); err != nil {
		writeJSON(c, http.StatusBadRequest, gin.H{"error_code": "INVALID_BODY", "message": err.Error()})
		return
	}
	res, err := h.svc.RollbackDeployment(c.Request.Context(), app.RollbackInput{
		WorkspaceID:    workspaceFromGin(c),
		URN:            req.URN,
		Namespace:      req.Namespace,
		Name:           req.Name,
		TargetRevision: req.TargetRevision,
		IdempotencyKey: req.IdempotencyKey,
		TargetVersion:  req.TargetVersion,
		PreSnapshotID:  req.PreSnapshotID,
		DryRun:         req.DryRun,
	})
	if errors.Is(err, app.ErrDeploymentNotFound) || errors.Is(err, app.ErrRevisionNotFound) {
		writeJSON(c, http.StatusNotFound, gin.H{"error_code": "K8S_NOT_FOUND", "message": err.Error()})
		return
	}
	if errors.Is(err, app.ErrNamespaceNotAuthorized) {
		writeJSON(c, http.StatusForbidden, gin.H{"error_code": "K8S_NAMESPACE_NOT_AUTHORIZED", "message": err.Error()})
		return
	}
	if errors.Is(err, app.ErrTargetMismatch) {
		writeJSON(c, http.StatusForbidden, gin.H{"error_code": "K8S_TARGET_MISMATCH", "message": err.Error()})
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
	if err != nil {
		writeJSON(c, http.StatusBadRequest, gin.H{"error_code": "K8S_ROLLBACK_DENIED", "message": err.Error()})
		return
	}
	writeJSON(c, http.StatusOK, gin.H{
		"status":       res.Status,
		"dry_run":      res.DryRun,
		"replayed":     res.Replayed,
		"simulated":    res.Simulated,
		"pre_snapshot": res.PreSnapshot,
		"diff":         res.Diff,
		"deployment":   toDTO(res.Deployment),
	})
}

func workspaceFromGin(c *gin.Context) contracts.WorkspaceID {
	if actor, ok := kernel.ActorFromGin(c); ok {
		return actor.WorkspaceID
	}
	return ""
}

func toDTO(d domain.Deployment) deploymentDTO {
	return deploymentDTO{
		ID:                d.ID,
		WorkspaceID:       d.WorkspaceID.String(),
		URN:               d.URN,
		Cluster:           d.Cluster,
		Namespace:         d.Namespace,
		Name:              d.Name,
		Image:             d.Image,
		Replicas:          d.Replicas,
		AvailableReplicas: d.AvailableReplicas,
		Revision:          d.Revision,
		Status:            string(d.Status),
		Labels:            d.Labels,
		RolloutHistory:    d.RolloutHistory,
		Pods:              d.Pods,
		Version:           d.Version,
		VersionTag:        d.VersionTag(),
		UpdatedAt:         d.UpdatedAt.Format(time.RFC3339Nano),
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
