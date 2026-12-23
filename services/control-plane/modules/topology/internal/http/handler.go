// Package http provides Gin HTTP handlers for the topology vertical slice.
package http

import (
	"errors"
	"net/http"
	"strconv"
	"strings"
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

type acquireRegionLeaseReq struct {
	Region                string `json:"region"`
	LeaderInstanceID      string `json:"leader_instance_id"`
	LeaderInstanceIDCamel string `json:"leaderInstanceId"`
	TTLSeconds            *int64 `json:"ttl_seconds,omitempty"`
	TTLSecondsCamel       *int64 `json:"ttlSeconds,omitempty"`
	LeaseToken            string `json:"lease_token,omitempty"`
	LeaseTokenCamel       string `json:"leaseToken,omitempty"`
}

type triggerRegionFailoverReq struct {
	SourceRegion          string `json:"source_region"`
	SourceRegionCamel     string `json:"sourceRegion"`
	TargetRegion          string `json:"target_region"`
	TargetRegionCamel     string `json:"targetRegion"`
	TargetInstanceID      string `json:"target_instance_id"`
	TargetInstanceIDCamel string `json:"targetInstanceId"`
	Reason                string `json:"reason"`
	TTLSeconds            *int64 `json:"ttl_seconds,omitempty"`
	TTLSecondsCamel       *int64 `json:"ttlSeconds,omitempty"`
	DryRun                bool   `json:"dry_run"`
	DryRunCamel           bool   `json:"dryRun"`
	LeaseToken            string `json:"lease_token"`
	LeaseTokenCamel       string `json:"leaseToken"`
	ExpectedEpoch         int64  `json:"expected_epoch"`
	ExpectedEpochCamel    int64  `json:"expectedEpoch"`
	IdempotencyKey        string `json:"idempotency_key"`
	IdempotencyKeyCamel   string `json:"idempotencyKey"`
	ForceFence            bool   `json:"force_fence"`
	ForceFenceCamel       bool   `json:"forceFence"`
}

func firstNonEmpty(a, b string) string {
	if strings.TrimSpace(a) != "" {
		return a
	}
	return b
}

type Handler struct {
	svc         *app.Service
	failoverSvc *app.FailoverService
}

func NewHandler(svc *app.Service) *Handler { return &Handler{svc: svc} }

// WithFailoverService attaches the regional failover service to the HTTP handler.
func (h *Handler) WithFailoverService(svc *app.FailoverService) *Handler {
	h.failoverSvc = svc
	return h
}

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
		if parsed, err := strconv.Atoi(raw); err == nil {
			hops = parsed
		}
	}
	hops = domain.ClampMaxHops(hops)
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
	writeJSON(c, http.StatusOK, gin.H{
		"root_urn":  res.RootURN,
		"hops":      res.Hops,
		"truncated": res.Truncated,
		"nodes":     nodes,
		"edges":     edges,
	})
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
		"max_hops":           res.MaxHops,
		"truncated":          res.Truncated,
		"affected_clusters":  res.AffectedClusters,
		"cross_cluster_hops": res.CrossClusterHops,
		"impacted_entities":  impacted,
	})
}

// ListRegionLeases returns workspace regional leases with raw lease_token strictly redacted.
func (h *Handler) ListRegionLeases(c *gin.Context) {
	if h.failoverSvc == nil {
		writeJSON(c, http.StatusServiceUnavailable, gin.H{"error_code": "FAILOVER_UNAVAILABLE", "message": "failover service not configured"})
		return
	}
	ws := workspaceFromGin(c)
	leases, err := h.failoverSvc.ListLeases(c.Request.Context(), ws)
	if err != nil {
		writeJSON(c, http.StatusBadRequest, gin.H{"error_code": "REGION_LEASES_FAILED", "message": err.Error()})
		return
	}
	out := make([]map[string]any, 0, len(leases))
	for _, l := range leases {
		out = append(out, redactedLeaseToDTO(l))
	}
	writeJSON(c, http.StatusOK, gin.H{"leases": out, "count": len(out)})
}

func (h *Handler) AcquireRegionLease(c *gin.Context) {
	if h.failoverSvc == nil {
		writeJSON(c, http.StatusServiceUnavailable, gin.H{"error_code": "FAILOVER_UNAVAILABLE", "message": "failover service not configured"})
		return
	}
	ws := workspaceFromGin(c)
	var req acquireRegionLeaseReq
	if err := sonic.ConfigDefault.NewDecoder(c.Request.Body).Decode(&req); err != nil {
		writeJSON(c, http.StatusBadRequest, gin.H{"error_code": "INVALID_BODY", "message": err.Error()})
		return
	}
	ttl := domain.DefaultLeaseTTL
	ttlPtr := req.TTLSeconds
	if ttlPtr == nil {
		ttlPtr = req.TTLSecondsCamel
	}
	if ttlPtr != nil {
		ttl = time.Duration(*ttlPtr) * time.Second
	}
	lease, err := h.failoverSvc.AcquireLease(c.Request.Context(), domain.AcquireLeaseRequest{
		WorkspaceID:      ws,
		Region:           req.Region,
		LeaderInstanceID: firstNonEmpty(req.LeaderInstanceID, req.LeaderInstanceIDCamel),
		TTL:              ttl,
		LeaseToken:       firstNonEmpty(req.LeaseToken, req.LeaseTokenCamel),
	})
	if err != nil {
		if errors.Is(err, domain.ErrLeaseHeldByOther) {
			writeJSON(c, http.StatusConflict, gin.H{"error_code": "LEASE_HELD_BY_OTHER", "message": err.Error()})
			return
		}
		if errors.Is(err, domain.ErrStaleFencingToken) {
			writeJSON(c, http.StatusForbidden, gin.H{"error_code": "STALE_FENCING_TOKEN", "message": err.Error()})
			return
		}
		writeJSON(c, http.StatusBadRequest, gin.H{"error_code": "LEASE_ACQUIRE_FAILED", "message": err.Error()})
		return
	}
	writeJSON(c, http.StatusOK, acquiredLeaseToDTO(lease))
}

func (h *Handler) TriggerRegionFailover(c *gin.Context) {
	if h.failoverSvc == nil {
		writeJSON(c, http.StatusServiceUnavailable, gin.H{"error_code": "FAILOVER_UNAVAILABLE", "message": "failover service not configured"})
		return
	}
	ws := workspaceFromGin(c)
	var req triggerRegionFailoverReq
	if err := sonic.ConfigDefault.NewDecoder(c.Request.Body).Decode(&req); err != nil {
		writeJSON(c, http.StatusBadRequest, gin.H{"error_code": "INVALID_BODY", "message": err.Error()})
		return
	}
	var ttl time.Duration
	ttlPtr := req.TTLSeconds
	if ttlPtr == nil {
		ttlPtr = req.TTLSecondsCamel
	}
	if ttlPtr != nil {
		ttl = time.Duration(*ttlPtr) * time.Second
	}
	expectedEpoch := req.ExpectedEpoch
	if expectedEpoch == 0 {
		expectedEpoch = req.ExpectedEpochCamel
	}
	res, err := h.failoverSvc.TriggerRegionFailover(c.Request.Context(), domain.TriggerFailoverRequest{
		WorkspaceID:      ws,
		SourceRegion:     firstNonEmpty(req.SourceRegion, req.SourceRegionCamel),
		TargetRegion:     firstNonEmpty(req.TargetRegion, req.TargetRegionCamel),
		TargetInstanceID: firstNonEmpty(req.TargetInstanceID, req.TargetInstanceIDCamel),
		Reason:           req.Reason,
		TTL:              ttl,
		DryRun:           req.DryRun || req.DryRunCamel,
		LeaseToken:       firstNonEmpty(req.LeaseToken, req.LeaseTokenCamel),
		ExpectedEpoch:    expectedEpoch,
		IdempotencyKey:   firstNonEmpty(req.IdempotencyKey, req.IdempotencyKeyCamel),
		ForceFence:       req.ForceFence || req.ForceFenceCamel,
	})
	if err != nil {
		if errors.Is(err, domain.ErrEpochMismatch) {
			writeJSON(c, http.StatusConflict, gin.H{"error_code": "FAILOVER_EPOCH_MISMATCH", "message": err.Error()})
			return
		}
		if errors.Is(err, domain.ErrIdempotencyConflict) {
			writeJSON(c, http.StatusConflict, gin.H{"error_code": "FAILOVER_IDEMPOTENCY_CONFLICT", "message": err.Error()})
			return
		}
		if errors.Is(err, domain.ErrFailoverAuthRequired) || errors.Is(err, domain.ErrStaleFencingToken) {
			writeJSON(c, http.StatusForbidden, gin.H{"error_code": "FAILOVER_AUTH_REQUIRED", "message": err.Error()})
			return
		}
		writeJSON(c, http.StatusBadRequest, gin.H{"error_code": "REGION_FAILOVER_FAILED", "message": err.Error()})
		return
	}
	targetDTO := acquiredLeaseToDTO(res.TargetLease)
	if res.DryRun {
		targetDTO = redactedLeaseToDTO(res.TargetLease)
	}
	payload := map[string]any{
		"workspace_id":             res.WorkspaceID.String(),
		"source_region":            res.SourceRegion,
		"target_region":            res.TargetRegion,
		"dry_run":                  res.DryRun,
		"replayed":                 res.Replayed,
		"force_fenced":             res.ForceFenced,
		"data_plane_switched":      res.DataPlaneSwitched,
		"control_plane_lease_only": res.ControlPlaneLeaseOnly,
		"reason":                   res.Reason,
		"previous_epoch":           res.PreviousEpoch,
		"new_epoch":                res.NewEpoch,
		"target_lease":             targetDTO,
		"impacted_clusters":        res.ImpactedClusters,
		"impacted_services":        res.ImpactedServices,
		"reroute_targets":          res.RerouteTargets,
		"impacted_entity_count":    res.ImpactedEntityCount,
		"executed_at":              res.ExecutedAt.Format(time.RFC3339Nano),
	}
	if res.SourceLease != nil {
		payload["source_lease"] = redactedLeaseToDTO(*res.SourceLease)
	}
	writeJSON(c, http.StatusOK, payload)
}

func redactedLeaseToDTO(l domain.RegionLease) map[string]any {
	return map[string]any{
		"workspace_id":            l.WorkspaceID.String(),
		"region":                  l.Region,
		"leader_instance_id":      l.LeaderInstanceID,
		"lease_token_fingerprint": domain.LeaseTokenFingerprint(l.LeaseToken),
		"epoch":                   l.Epoch,
		"health_state":            string(l.HealthState),
		"failover_count":          l.FailoverCount,
		"acquired_at":             l.AcquiredAt.Format(time.RFC3339Nano),
		"expires_at":              l.ExpiresAt.Format(time.RFC3339Nano),
		"updated_at":              l.UpdatedAt.Format(time.RFC3339Nano),
	}
}

func acquiredLeaseToDTO(l domain.RegionLease) map[string]any {
	dto := redactedLeaseToDTO(l)
	dto["lease_token"] = l.LeaseToken
	return dto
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
