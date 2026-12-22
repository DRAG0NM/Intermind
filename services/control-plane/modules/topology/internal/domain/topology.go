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

// ErrNodeNotFound is returned when a requested topology node does not exist in the workspace.
var ErrNodeNotFound = errors.New("topology node not found")

// TopologyNode represents a current-state objective entity in cp.topology.
type TopologyNode struct {
	ID          string
	WorkspaceID contracts.WorkspaceID
	URN         string
	EntityKind  string
	Name        string
	Version     int64
	Labels      map[string]string
	Properties  map[string]any
	ObservedAt  time.Time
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
	RootURN string
	Hops    int
	Nodes   []TopologyNode
	Edges   []TopologyEdge
}

// ComputeKHopNeighbors computes an undirected k-hop BFS neighborhood around rootURN.
func ComputeKHopNeighbors(nodes []TopologyNode, edges []TopologyEdge, rootURN string, maxHops int) BlastRadiusResult {
	if maxHops <= 0 {
		maxHops = 1
	}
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
// caller-provided index lookups so queries only touch the reachable subgraph.
func ComputeKHopNeighborsIndexed(
	rootURN string,
	maxHops int,
	getNode func(urn string) (TopologyNode, bool),
	getIncidentEdges func(urn string) []TopologyEdge,
) BlastRadiusResult {
	if maxHops <= 0 {
		maxHops = 1
	}

	visitedNodes := map[string]int{rootURN: 0}
	visitedEdges := make(map[string]TopologyEdge)
	queue := []string{rootURN}

	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		depth := visitedNodes[cur]
		if depth >= maxHops {
			continue
		}
		for _, e := range getIncidentEdges(cur) {
			visitedEdges[e.ID] = e
			next := e.TargetURN
			if next == cur {
				next = e.SourceURN
			}
			if _, seen := visitedNodes[next]; !seen {
				visitedNodes[next] = depth + 1
				queue = append(queue, next)
			}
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
		RootURN: rootURN,
		Hops:    maxHops,
		Nodes:   outNodes,
		Edges:   outEdges,
	}
}
