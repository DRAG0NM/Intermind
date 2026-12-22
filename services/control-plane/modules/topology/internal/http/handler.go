// Package http provides Gin HTTP handlers for the topology vertical slice.
package http

import (
	"net/http"
	"strconv"
	"time"

	"github.com/bytedance/sonic"
	"github.com/gin-gonic/gin"
	"github.com/intermind-ai/intermind/v2/services/control-plane/kernel"
	"github.com/intermind-ai/intermind/v2/services/control-plane/modules/topology/internal/app"
	"github.com/intermind-ai/intermind/v2/services/control-plane/modules/topology/internal/domain"
	"github.com/intermind-ai/intermind/v2/services/control-plane/pkg/contracts"
)

type upsertNodeReq struct {
	URN        string            `json:"urn"`
	EntityKind string            `json:"entity_kind"`
	Name       string            `json:"name"`
	Labels     map[string]string `json:"labels"`
	Properties map[string]any    `json:"properties"`
}

type upsertEdgeReq struct {
	SourceWorkspaceID string `json:"source_workspace_id"`
	SourceURN         string `json:"source_urn"`
	RelationType      string `json:"relation_type"`
	TargetWorkspaceID string `json:"target_workspace_id"`
	TargetURN         string `json:"target_urn"`
}

type Handler struct {
	svc *app.Service
}

func NewHandler(svc *app.Service) *Handler { return &Handler{svc: svc} }

func (h *Handler) UpsertNode(c *gin.Context) {
	ws := workspaceFromGin(c)
	var req upsertNodeReq
	if err := sonic.ConfigDefault.NewDecoder(c.Request.Body).Decode(&req); err != nil {
		writeJSON(c, http.StatusBadRequest, gin.H{"error_code": "INVALID_BODY", "message": err.Error()})
		return
	}
	node, err := h.svc.UpsertNode(c.Request.Context(), app.UpsertNodeInput{
		WorkspaceID: ws,
		URN:         req.URN,
		EntityKind:  req.EntityKind,
		Name:        req.Name,
		Labels:      req.Labels,
		Properties:  req.Properties,
	})
	if err != nil {
		writeJSON(c, http.StatusBadRequest, gin.H{"error_code": "TOPOLOGY_NODE_FAILED", "message": err.Error()})
		return
	}
	writeJSON(c, http.StatusOK, nodeToDTO(node))
}

func (h *Handler) UpsertEdge(c *gin.Context) {
	ws := workspaceFromGin(c)
	var req upsertEdgeReq
	if err := sonic.ConfigDefault.NewDecoder(c.Request.Body).Decode(&req); err != nil {
		writeJSON(c, http.StatusBadRequest, gin.H{"error_code": "INVALID_BODY", "message": err.Error()})
		return
	}
	edge, err := h.svc.UpsertEdge(c.Request.Context(), app.UpsertEdgeInput{
		WorkspaceID:  ws,
		SourceWS:     contracts.WorkspaceID(req.SourceWorkspaceID),
		SourceURN:    req.SourceURN,
		RelationType: req.RelationType,
		TargetWS:     contracts.WorkspaceID(req.TargetWorkspaceID),
		TargetURN:    req.TargetURN,
	})
	if err != nil {
		writeJSON(c, http.StatusBadRequest, gin.H{"error_code": "TOPOLOGY_EDGE_FAILED", "message": err.Error()})
		return
	}
	writeJSON(c, http.StatusOK, edgeToDTO(edge))
}

func (h *Handler) GetNeighbors(c *gin.Context) {
	ws := workspaceFromGin(c)
	rootURN := c.Query("urn")
	hops := 1
	if raw := c.Query("hops"); raw != "" {
		if parsed, err := strconv.Atoi(raw); err == nil && parsed > 0 {
			hops = parsed
		}
	}
	res, err := h.svc.GetNeighbors(c.Request.Context(), ws, rootURN, hops)
	if err != nil {
		writeJSON(c, http.StatusBadRequest, gin.H{"error_code": "TOPOLOGY_QUERY_FAILED", "message": err.Error()})
		return
	}
	nodes := make([]map[string]any, 0, len(res.Nodes))
	for _, n := range res.Nodes {
		nodes = append(nodes, nodeToDTO(n))
	}
	edges := make([]map[string]any, 0, len(res.Edges))
	for _, e := range res.Edges {
		edges = append(edges, edgeToDTO(e))
	}
	writeJSON(c, http.StatusOK, gin.H{"root_urn": res.RootURN, "hops": res.Hops, "nodes": nodes, "edges": edges})
}

func nodeToDTO(n domain.TopologyNode) map[string]any {
	return map[string]any{
		"id":           n.ID,
		"workspace_id": n.WorkspaceID.String(),
		"urn":          n.URN,
		"entity_kind":  n.EntityKind,
		"name":         n.Name,
		"version":      n.Version,
		"labels":       n.Labels,
		"properties":   n.Properties,
		"observed_at":  n.ObservedAt.Format(time.RFC3339Nano),
	}
}

func edgeToDTO(e domain.TopologyEdge) map[string]any {
	return map[string]any{
		"id":            e.ID,
		"workspace_id":  e.WorkspaceID.String(),
		"source_urn":    e.SourceURN,
		"relation_type": e.RelationType,
		"target_urn":    e.TargetURN,
		"observed_at":   e.ObservedAt.Format(time.RFC3339Nano),
	}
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
