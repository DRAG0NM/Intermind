// Package domain holds pure TopologyNode and TopologyEdge aggregates and k-hop BFS logic.
package domain

import (
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/DRAG0NM/Intermind/services/control-plane/pkg/contracts"
)

const (
	// DefaultClusterID is assigned when a topology node omits cluster_id.
	DefaultClusterID = "default"
	// DefaultRegion is assigned when a topology node omits region.
	DefaultRegion = "us-east-1"

	// DefaultMaxHops is the default BFS expansion depth when omitted or non-positive.
	DefaultMaxHops = 3
	// MaxAllowedHops is the hard upper bound on BFS hop depth to prevent star-graph/unbounded traversal.
	MaxAllowedHops = 8
	// MaxReturnedNodes caps the number of nodes returned by any k-hop / blast-radius traversal.
	MaxReturnedNodes = 500
)

// ClampMaxHops bounds requested traversal hops to [1, MaxAllowedHops], defaulting non-positive values to DefaultMaxHops.
func ClampMaxHops(hops int) int {
	if hops <= 0 {
		return DefaultMaxHops
	}
	if hops > MaxAllowedHops {
		return MaxAllowedHops
	}
	return hops
}

// NormalizeCluster fills default cluster_id and region values when omitted.
func NormalizeCluster(clusterID, region string) (string, string) {
	cid := strings.TrimSpace(clusterID)
	if cid == "" {
		cid = DefaultClusterID
	}
	reg := strings.TrimSpace(region)
	if reg == "" {
		reg = DefaultRegion
	}
	return cid, reg
}

// ErrNodeNotFound is returned when a requested topology node does not exist in the workspace.
var ErrNodeNotFound = errors.New("topology node not found")

// FederatedClusterRecord represents a persisted cluster entry in cp.federated_clusters.
type FederatedClusterRecord struct {
	WorkspaceID contracts.WorkspaceID
	ClusterID   string
	Region      string
	Provider    string
	Status      string
	NodeCount   int
	UpdatedAt   time.Time
}

// TopologyNode represents a current-state objective entity in cp.topology_nodes.
type TopologyNode struct {
	ID          string
	WorkspaceID contracts.WorkspaceID
	URN         string
	EntityKind  string
	Name        string
	ClusterID   string
	Region      string
	Version     int64
	Labels      map[string]string
	Properties  map[string]any
	ObservedAt  time.Time
}

// WithCluster sets the node's cluster_id and region, applying defaults when omitted.
func (n TopologyNode) WithCluster(clusterID, region string) TopologyNode {
	n.ClusterID, n.Region = NormalizeCluster(clusterID, region)
	return n
}

// NewTopologyNode constructs a validated TopologyNode.
func NewTopologyNode(
	id string,
	ws contracts.WorkspaceID,
	urn string,
	entityKind string,
	name string,
	version int64,
	labels map[string]string,
	properties map[string]any,
	observedAt time.Time,
) (TopologyNode, error) {
	if id == "" {
		return TopologyNode{}, errors.New("topology node id is required")
	}
	if err := ws.Validate(); err != nil {
		return TopologyNode{}, fmt.Errorf("invalid node workspace_id: %w", err)
	}
	if !strings.HasPrefix(urn, "urn:") {
		return TopologyNode{}, fmt.Errorf("node urn %q must start with 'urn:'", urn)
	}
	if strings.TrimSpace(entityKind) == "" {
		return TopologyNode{}, errors.New("entity_kind is required")
	}
	if strings.TrimSpace(name) == "" {
		return TopologyNode{}, errors.New("node name is required")
	}
	if version <= 0 {
		version = 1
	}
	if observedAt.IsZero() {
		observedAt = time.Now().UTC()
	}
	var copiedLabels map[string]string
	if len(labels) > 0 {
		copiedLabels = make(map[string]string, len(labels))
		for k, v := range labels {
			copiedLabels[k] = v
		}
	}
	var copiedProps map[string]any
	if len(properties) > 0 {
		copiedProps = make(map[string]any, len(properties))
		for k, v := range properties {
			copiedProps[k] = v
		}
	}
	return TopologyNode{
		ID:          id,
		WorkspaceID: ws,
		URN:         urn,
		EntityKind:  entityKind,
		Name:        name,
		ClusterID:   DefaultClusterID,
		Region:      DefaultRegion,
		Version:     version,
		Labels:      copiedLabels,
		Properties:  copiedProps,
		ObservedAt:  observedAt.UTC(),
	}, nil
}

// TopologyEdge is a directed relation between two entities in the SAME workspace.
type TopologyEdge struct {
	ID           string
	WorkspaceID  contracts.WorkspaceID
	SourceURN    string
	RelationType string
	TargetURN    string
	ObservedAt   time.Time
}

// NewTopologyEdge constructs a TopologyEdge while enforcing the same-workspace URN invariant.
func NewTopologyEdge(
	id string,
	ws contracts.WorkspaceID,
	sourceWS contracts.WorkspaceID,
	sourceURN string,
	relationType string,
	targetWS contracts.WorkspaceID,
	targetURN string,
	observedAt time.Time,
) (TopologyEdge, error) {
	if id == "" {
		return TopologyEdge{}, errors.New("topology edge id is required")
	}
	if err := ws.Validate(); err != nil {
		return TopologyEdge{}, fmt.Errorf("invalid edge workspace_id: %w", err)
	}
	if sourceWS != "" && sourceWS != ws {
		return TopologyEdge{}, fmt.Errorf("source entity workspace %q does not match edge workspace %q", sourceWS, ws)
	}
	if targetWS != "" && targetWS != ws {
		return TopologyEdge{}, fmt.Errorf("target entity workspace %q does not match edge workspace %q", targetWS, ws)
	}
	if !strings.HasPrefix(sourceURN, "urn:") {
		return TopologyEdge{}, fmt.Errorf("source_urn %q must start with 'urn:'", sourceURN)
	}
	if !strings.HasPrefix(targetURN, "urn:") {
		return TopologyEdge{}, fmt.Errorf("target_urn %q must start with 'urn:'", targetURN)
	}
	if strings.TrimSpace(relationType) == "" {
		return TopologyEdge{}, errors.New("relation_type is required")
	}
	if observedAt.IsZero() {
		observedAt = time.Now().UTC()
	}
	return TopologyEdge{
		ID:           id,
		WorkspaceID:  ws,
		SourceURN:    sourceURN,
		RelationType: relationType,
		TargetURN:    targetURN,
		ObservedAt:   observedAt.UTC(),
	}, nil
}

// BlastRadiusResult captures the k-hop neighborhood around a root entity.
type BlastRadiusResult struct {
	RootURN   string
	Hops      int
	Nodes     []TopologyNode
	Edges     []TopologyEdge
	Truncated bool
}

// ComputeKHopNeighbors computes an undirected k-hop BFS neighborhood around rootURN
// capped at MaxAllowedHops and MaxReturnedNodes.
func ComputeKHopNeighbors(nodes []TopologyNode, edges []TopologyEdge, rootURN string, maxHops int) BlastRadiusResult {
	maxHops = ClampMaxHops(maxHops)
	nodeByURN := make(map[string]TopologyNode, len(nodes))
	for _, n := range nodes {
		nodeByURN[n.URN] = n
	}

	adj := make(map[string][]TopologyEdge)
	for _, e := range edges {
		adj[e.SourceURN] = append(adj[e.SourceURN], e)
		if e.TargetURN != e.SourceURN {
			adj[e.TargetURN] = append(adj[e.TargetURN], e)
		}
	}

	return ComputeKHopNeighborsIndexed(
		rootURN,
		maxHops,
		func(urn string) (TopologyNode, bool) {
			n, ok := nodeByURN[urn]
			return n, ok
		},
		func(urn string) []TopologyEdge {
			return adj[urn]
		},
	)
}

// ComputeKHopNeighborsIndexed computes an undirected k-hop BFS neighborhood using
// caller-provided index lookups, strictly bounded by MaxAllowedHops and MaxReturnedNodes.
func ComputeKHopNeighborsIndexed(
	rootURN string,
	maxHops int,
	getNode func(urn string) (TopologyNode, bool),
	getIncidentEdges func(urn string) []TopologyEdge,
) BlastRadiusResult {
	maxHops = ClampMaxHops(maxHops)

	visitedNodes := map[string]int{rootURN: 0}
	visitedEdges := make(map[string]TopologyEdge)
	queue := []string{rootURN}
	truncated := false

	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		depth := visitedNodes[cur]
		if depth >= maxHops {
			continue
		}
		for _, e := range getIncidentEdges(cur) {
			next := e.TargetURN
			if next == cur {
				next = e.SourceURN
			}
			if _, seen := visitedNodes[next]; !seen {
				if len(visitedNodes) >= MaxReturnedNodes {
					truncated = true
					continue
				}
				visitedNodes[next] = depth + 1
				queue = append(queue, next)
			}
			visitedEdges[e.ID] = e
		}
	}

	outNodes := make([]TopologyNode, 0, len(visitedNodes))
	for urn := range visitedNodes {
		if n, ok := getNode(urn); ok {
			outNodes = append(outNodes, n)
		}
	}
	sort.Slice(outNodes, func(i, j int) bool { return outNodes[i].URN < outNodes[j].URN })

	outEdges := make([]TopologyEdge, 0, len(visitedEdges))
	for _, e := range visitedEdges {
		outEdges = append(outEdges, e)
	}
	sort.Slice(outEdges, func(i, j int) bool { return outEdges[i].ID < outEdges[j].ID })

	return BlastRadiusResult{
		RootURN:   rootURN,
		Hops:      maxHops,
		Nodes:     outNodes,
		Edges:     outEdges,
		Truncated: truncated,
	}
}

// FederatedClusterSummary aggregates topology entity counts per cluster.
type FederatedClusterSummary struct {
	ClusterID string `json:"cluster_id"`
	Region    string `json:"region"`
	NodeCount int    `json:"node_count"`
}

// CrossClusterHop describes an edge propagating impact across two distinct clusters.
type CrossClusterHop struct {
	EdgeID        string `json:"edge_id"`
	SourceURN     string `json:"source_urn"`
	SourceCluster string `json:"source_cluster"`
	SourceRegion  string `json:"source_region"`
	RelationType  string `json:"relation_type"`
	TargetURN     string `json:"target_urn"`
	TargetCluster string `json:"target_cluster"`
	TargetRegion  string `json:"target_region"`
}

// FederatedBlastRadius captures multi-cluster impact propagation from a seed entity.
type FederatedBlastRadius struct {
	SeedURN          string            `json:"seed_urn"`
	MaxHops          int               `json:"max_hops"`
	Truncated        bool              `json:"truncated,omitempty"`
	AffectedClusters []string          `json:"affected_clusters"`
	CrossClusterHops []CrossClusterHop `json:"cross_cluster_hops"`
	ImpactedEntities []TopologyNode    `json:"impacted_entities"`
}

// SummarizeClusters aggregates nodes into deterministic cluster summaries sorted by cluster_id.
func SummarizeClusters(nodes []TopologyNode) []FederatedClusterSummary {
	byCluster := make(map[string]*FederatedClusterSummary)
	for _, n := range nodes {
		cid, reg := NormalizeCluster(n.ClusterID, n.Region)
		summary, exists := byCluster[cid]
		if !exists {
			byCluster[cid] = &FederatedClusterSummary{
				ClusterID: cid,
				Region:    reg,
				NodeCount: 1,
			}
			continue
		}
		summary.NodeCount++
		if summary.Region == DefaultRegion && reg != DefaultRegion {
			summary.Region = reg
		}
	}
	out := make([]FederatedClusterSummary, 0, len(byCluster))
	for _, s := range byCluster {
		out = append(out, *s)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ClusterID < out[j].ClusterID })
	return out
}

// ComputeFederatedBlastRadius uses ComputeKHopNeighborsIndexed to compute multi-cluster
// impact propagation from seedURN, identifying every affected cluster and cross-cluster edge.
func ComputeFederatedBlastRadius(
	seedURN string,
	maxHops int,
	getNode func(urn string) (TopologyNode, bool),
	getIncidentEdges func(urn string) []TopologyEdge,
) FederatedBlastRadius {
	clampedHops := ClampMaxHops(maxHops)
	res := ComputeKHopNeighborsIndexed(seedURN, clampedHops, getNode, getIncidentEdges)

	nodeByURN := make(map[string]TopologyNode, len(res.Nodes))
	clusterSet := make(map[string]struct{})
	impacted := make([]TopologyNode, 0, len(res.Nodes))
	for _, n := range res.Nodes {
		norm := n.WithCluster(n.ClusterID, n.Region)
		nodeByURN[norm.URN] = norm
		clusterSet[norm.ClusterID] = struct{}{}
		impacted = append(impacted, norm)
	}

	crossHops := make([]CrossClusterHop, 0)
	for _, e := range res.Edges {
		src, srcOK := nodeByURN[e.SourceURN]
		if !srcOK {
			if n, ok := getNode(e.SourceURN); ok {
				src = n.WithCluster(n.ClusterID, n.Region)
				srcOK = true
			}
		}
		dst, dstOK := nodeByURN[e.TargetURN]
		if !dstOK {
			if n, ok := getNode(e.TargetURN); ok {
				dst = n.WithCluster(n.ClusterID, n.Region)
				dstOK = true
			}
		}
		if !srcOK || !dstOK {
			continue
		}
		if src.ClusterID == dst.ClusterID {
			continue
		}
		crossHops = append(crossHops, CrossClusterHop{
			EdgeID:        e.ID,
			SourceURN:     e.SourceURN,
			SourceCluster: src.ClusterID,
			SourceRegion:  src.Region,
			RelationType:  e.RelationType,
			TargetURN:     e.TargetURN,
			TargetCluster: dst.ClusterID,
			TargetRegion:  dst.Region,
		})
	}

	affectedClusters := make([]string, 0, len(clusterSet))
	for cid := range clusterSet {
		affectedClusters = append(affectedClusters, cid)
	}
	sort.Strings(affectedClusters)

	return FederatedBlastRadius{
		SeedURN:          seedURN,
		MaxHops:          clampedHops,
		Truncated:        res.Truncated,
		AffectedClusters: affectedClusters,
		CrossClusterHops: crossHops,
		ImpactedEntities: impacted,
	}
}
