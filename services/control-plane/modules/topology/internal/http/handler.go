// Package http provides Gin HTTP handlers for the topology vertical slice.
package http

import (
	"net/http"
	"strconv"
	"time"

	"github.com/bytedance/sonic"
	"github.com/gin-gonic/gin"
	"github.com/DRAG0NM/Intermind/services/control-plane/kernel"
	"github.com/DRAG0NM/Intermind/services/control-plane/modules/topology/internal/app"
	"github.com/DRAG0NM/Intermind/services/control-plane/modules/topology/internal/domain"
	"github.com/DRAG0NM/Intermind/services/control-plane/pkg/contracts"
)

type upsertNodeReq struct {
	URN        string            `json:"urn"`
	EntityKind string            `json:"entity_kind"`
	Name       string            `json:"name"`
	ClusterID  string            `json:"cluster_id"`
	Region     string            `json:"region"`
	Labels     map[string]string `json:"labels"`
	Properties map[string]any    `json:"properties"`
}

type federatedBlastRadiusReq struct {
	SeedURN string `json:"seed_urn"`
	MaxHops int    `json:"max_hops"`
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
		ClusterID:   req.ClusterID,
		Region:      req.Region,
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

func (h *Handler) ListClusters(c *gin.Context) {
	ws := workspaceFromGin(c)
	clusters, err := h.svc.ListClusters(c.Request.Context(), ws)
	if err != nil {
		writeJSON(c, http.StatusBadRequest, gin.H{"error_code": "TOPOLOGY_CLUSTERS_FAILED", "message": err.Error()})
		return
	}
	writeJSON(c, http.StatusOK, gin.H{"clusters": clusters, "count": len(clusters)})
}

func (h *Handler) FederatedBlastRadius(c *gin.Context) {
	ws := workspaceFromGin(c)
	var req federatedBlastRadiusReq
	if err := sonic.ConfigDefault.NewDecoder(c.Request.Body).Decode(&req); err != nil {
		writeJSON(c, http.StatusBadRequest, gin.H{"error_code": "INVALID_BODY", "message": err.Error()})
		return
	}
	res, err := h.svc.GetFederatedBlastRadius(c.Request.Context(), ws, req.SeedURN, req.MaxHops)
	if err != nil {
		writeJSON(c, http.StatusBadRequest, gin.H{"error_code": "TOPOLOGY_FEDERATED_FAILED", "message": err.Error()})
		return
	}
	impacted := make([]map[string]any, 0, len(res.ImpactedEntities))
	for _, n := range res.ImpactedEntities {
		impacted = append(impacted, nodeToDTO(n))
	}
	writeJSON(c, http.StatusOK, gin.H{
		"seed_urn":           res.SeedURN,
		"affected_clusters":  res.AffectedClusters,
		"cross_cluster_hops": res.CrossClusterHops,
		"impacted_entities":  impacted,
	})
}

func nodeToDTO(n domain.TopologyNode) map[string]any {
	return map[string]any{
		"id":           n.ID,
		"workspace_id": n.WorkspaceID.String(),
		"urn":          n.URN,
		"entity_kind":  n.EntityKind,
		"name":         n.Name,
		"cluster_id":   n.ClusterID,
		"region":       n.Region,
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
