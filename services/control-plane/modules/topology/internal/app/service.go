// Package app implements topology use cases with atomic Outbox + CloudEvent emission.
package app

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sync"
	"time"

	"github.com/DRAG0NM/Intermind/services/control-plane/kernel"
	"github.com/DRAG0NM/Intermind/services/control-plane/modules/topology/internal/domain"
	"github.com/DRAG0NM/Intermind/services/control-plane/pkg/contracts"
)

const (
	EventSourceTopology     = "urn:intermind:control-plane:topology"
	EventTypeEntityUpserted = "topology.entity.upserted.v1"
	EventTypeRelationChange = "topology.relation.changed.v1"
)

var ErrNodeNotFound = domain.ErrNodeNotFound

// TopologyRepository persists topology nodes/edges together with outbox records atomically.
type TopologyRepository interface {
	UpsertNodeWithOutbox(ctx context.Context, node domain.TopologyNode, rec kernel.OutboxRecord) error
	UpsertEdgeWithOutbox(ctx context.Context, edge domain.TopologyEdge, rec kernel.OutboxRecord) error
	GetNodeByURN(ctx context.Context, ws contracts.WorkspaceID, urn string) (domain.TopologyNode, error)
	BatchGetNodesByURNs(ctx context.Context, ws contracts.WorkspaceID, urns []string) ([]domain.TopologyNode, error)
	ListGraph(ctx context.Context, ws contracts.WorkspaceID) ([]domain.TopologyNode, []domain.TopologyEdge, error)
}

type UpsertNodeInput struct {
	WorkspaceID contracts.WorkspaceID
	URN         string
	EntityKind  string
	Name        string
	Labels      map[string]string
	Properties  map[string]any
}

type UpsertEdgeInput struct {
	WorkspaceID  contracts.WorkspaceID
	SourceWS     contracts.WorkspaceID
	SourceURN    string
	RelationType string
	TargetWS     contracts.WorkspaceID
	TargetURN    string
}

type Service struct {
	repo      TopologyRepository
	publisher kernel.EventPublisher
}

func NewService(repo TopologyRepository, publisher kernel.EventPublisher) *Service {
	if repo == nil {
		repo = newMemoryRepo()
	}
	return &Service{repo: repo, publisher: publisher}
}

func (s *Service) UpsertNode(ctx context.Context, in UpsertNodeInput) (domain.TopologyNode, error) {
	id, err := newUUID()
	if err != nil {
		return domain.TopologyNode{}, err
	}
	version := int64(1)
	if existing, err := s.repo.GetNodeByURN(ctx, in.WorkspaceID, in.URN); err == nil {
		id = existing.ID
		version = existing.Version + 1
	}
	now := time.Now().UTC()
	node, err := domain.NewTopologyNode(id, in.WorkspaceID, in.URN, in.EntityKind, in.Name, version, in.Labels, in.Properties, now)
	if err != nil {
		return domain.TopologyNode{}, err
	}

	subject, err := kernel.BuildSubject(node.WorkspaceID, "topology", "entity_upserted")
	if err != nil {
		return domain.TopologyNode{}, err
	}
	data := map[string]any{
		"entity_urn":  node.URN,
		"entity_kind": node.EntityKind,
		"name":        node.Name,
		"version":     node.Version,
		"observed_at": node.ObservedAt.Format(time.RFC3339Nano),
	}
	if len(node.Labels) > 0 {
		data["labels"] = node.Labels
	}
	if len(node.Properties) > 0 {
		data["properties"] = node.Properties
	}
	evt, err := kernel.NewCloudEvent(node.WorkspaceID, EventSourceTopology, EventTypeEntityUpserted, subject, data)
	if err != nil {
		return domain.TopologyNode{}, err
	}
	payload, err := json.Marshal(evt)
	if err != nil {
		return domain.TopologyNode{}, err
	}
	rec := kernel.OutboxRecord{
		ID:           evt.ID,
		WorkspaceID:  node.WorkspaceID,
		EventType:    evt.Type,
		Subject:      evt.Subject,
		AggregateURN: node.URN,
		Payload:      payload,
		CreatedAt:    evt.Time,
	}
	if err := s.repo.UpsertNodeWithOutbox(ctx, node, rec); err != nil {
		return domain.TopologyNode{}, err
	}
	if s.publisher != nil {
		if err := s.publisher.Publish(ctx, evt); err != nil {
			return domain.TopologyNode{}, err
		}
	}
	return node, nil
}

func (s *Service) UpsertEdge(ctx context.Context, in UpsertEdgeInput) (domain.TopologyEdge, error) {
	id, err := newUUID()
	if err != nil {
		return domain.TopologyEdge{}, err
	}
	edge, err := domain.NewTopologyEdge(id, in.WorkspaceID, in.SourceWS, in.SourceURN, in.RelationType, in.TargetWS, in.TargetURN, time.Now().UTC())
	if err != nil {
		return domain.TopologyEdge{}, err
	}

	subject, err := kernel.BuildSubject(edge.WorkspaceID, "topology", "relation_changed")
	if err != nil {
		return domain.TopologyEdge{}, err
	}
	data := map[string]any{
		"edge_id":       edge.ID,
		"source_urn":    edge.SourceURN,
		"relation_type": edge.RelationType,
		"target_urn":    edge.TargetURN,
		"observed_at":   edge.ObservedAt.Format(time.RFC3339Nano),
	}
	evt, err := kernel.NewCloudEvent(edge.WorkspaceID, EventSourceTopology, EventTypeRelationChange, subject, data)
	if err != nil {
		return domain.TopologyEdge{}, err
	}
	payload, err := json.Marshal(evt)
	if err != nil {
		return domain.TopologyEdge{}, err
	}
	rec := kernel.OutboxRecord{
		ID:           evt.ID,
		WorkspaceID:  edge.WorkspaceID,
		EventType:    evt.Type,
		Subject:      evt.Subject,
		AggregateURN: edge.SourceURN,
		Payload:      payload,
		CreatedAt:    evt.Time,
	}
	if err := s.repo.UpsertEdgeWithOutbox(ctx, edge, rec); err != nil {
		return domain.TopologyEdge{}, err
	}
	if s.publisher != nil {
		if err := s.publisher.Publish(ctx, evt); err != nil {
			return domain.TopologyEdge{}, err
		}
	}
	return edge, nil
}

// IndexedTopologyRepository optionally serves k-hop neighbor queries directly
// from per-workspace adjacency indexes without copying the entire graph.
type IndexedTopologyRepository interface {
	GetNeighbors(ctx context.Context, ws contracts.WorkspaceID, rootURN string, hops int) (domain.BlastRadiusResult, error)
}

func (s *Service) GetNeighbors(ctx context.Context, ws contracts.WorkspaceID, rootURN string, hops int) (domain.BlastRadiusResult, error) {
	if err := ws.Validate(); err != nil {
		return domain.BlastRadiusResult{}, err
	}
	if indexed, ok := s.repo.(IndexedTopologyRepository); ok {
		return indexed.GetNeighbors(ctx, ws, rootURN, hops)
	}
	nodes, edges, err := s.repo.ListGraph(ctx, ws)
	if err != nil {
		return domain.BlastRadiusResult{}, err
	}
	return domain.ComputeKHopNeighbors(nodes, edges, rootURN, hops), nil
}

func (s *Service) BatchGetNodesByURNs(ctx context.Context, ws contracts.WorkspaceID, urns []string) ([]domain.TopologyNode, error) {
	if err := ws.Validate(); err != nil {
		return nil, err
	}
	if len(urns) == 0 {
		return []domain.TopologyNode{}, nil
	}
	return s.repo.BatchGetNodesByURNs(ctx, ws, urns)
}

type wsGraphIndex struct {
	nodeByURN  map[string]domain.TopologyNode
	edgesByKey map[string]domain.TopologyEdge
	outEdges   map[string][]domain.TopologyEdge
	inEdges    map[string][]domain.TopologyEdge
}

func newWSGraphIndex() *wsGraphIndex {
	return &wsGraphIndex{
		nodeByURN:  make(map[string]domain.TopologyNode),
		edgesByKey: make(map[string]domain.TopologyEdge),
		outEdges:   make(map[string][]domain.TopologyEdge),
		inEdges:    make(map[string][]domain.TopologyEdge),
	}
}

func replaceEdgeInSlice(edges []domain.TopologyEdge, updated domain.TopologyEdge) []domain.TopologyEdge {
	for i := range edges {
		if edges[i].SourceURN == updated.SourceURN &&
			edges[i].RelationType == updated.RelationType &&
			edges[i].TargetURN == updated.TargetURN {
			edges[i] = updated
			return edges
		}
	}
	return append(edges, updated)
}

type memoryRepo struct {
	mu     sync.RWMutex
	graphs map[contracts.WorkspaceID]*wsGraphIndex
	outbox []kernel.OutboxRecord
}

func newMemoryRepo() *memoryRepo {
	return &memoryRepo{
		graphs: make(map[contracts.WorkspaceID]*wsGraphIndex),
	}
}

func (m *memoryRepo) ensureGraphLocked(ws contracts.WorkspaceID) *wsGraphIndex {
	g, ok := m.graphs[ws]
	if !ok {
		g = newWSGraphIndex()
		m.graphs[ws] = g
	}
	return g
}

func (m *memoryRepo) UpsertNodeWithOutbox(_ context.Context, node domain.TopologyNode, rec kernel.OutboxRecord) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	g := m.ensureGraphLocked(node.WorkspaceID)
	g.nodeByURN[node.URN] = node
	m.outbox = append(m.outbox, rec)
	return nil
}

func (m *memoryRepo) UpsertEdgeWithOutbox(_ context.Context, edge domain.TopologyEdge, rec kernel.OutboxRecord) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	g := m.ensureGraphLocked(edge.WorkspaceID)
	key := edge.SourceURN + "|" + edge.RelationType + "|" + edge.TargetURN
	if _, exists := g.edgesByKey[key]; exists {
		g.outEdges[edge.SourceURN] = replaceEdgeInSlice(g.outEdges[edge.SourceURN], edge)
		if edge.TargetURN != edge.SourceURN {
			g.inEdges[edge.TargetURN] = replaceEdgeInSlice(g.inEdges[edge.TargetURN], edge)
		}
	} else {
		g.outEdges[edge.SourceURN] = append(g.outEdges[edge.SourceURN], edge)
		if edge.TargetURN != edge.SourceURN {
			g.inEdges[edge.TargetURN] = append(g.inEdges[edge.TargetURN], edge)
		}
	}
	g.edgesByKey[key] = edge
	m.outbox = append(m.outbox, rec)
	return nil
}

func (m *memoryRepo) GetNodeByURN(_ context.Context, ws contracts.WorkspaceID, urn string) (domain.TopologyNode, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if g, ok := m.graphs[ws]; ok {
		if n, found := g.nodeByURN[urn]; found {
			return n, nil
		}
	}
	return domain.TopologyNode{}, ErrNodeNotFound
}

func (m *memoryRepo) BatchGetNodesByURNs(_ context.Context, ws contracts.WorkspaceID, urns []string) ([]domain.TopologyNode, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	g, ok := m.graphs[ws]
	if !ok {
		return []domain.TopologyNode{}, nil
	}
	out := make([]domain.TopologyNode, 0, len(urns))
	for _, u := range urns {
		if n, found := g.nodeByURN[u]; found {
			out = append(out, n)
		}
	}
	return out, nil
}

func (m *memoryRepo) GetNeighbors(_ context.Context, ws contracts.WorkspaceID, rootURN string, hops int) (domain.BlastRadiusResult, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	g, ok := m.graphs[ws]
	if !ok {
		return domain.BlastRadiusResult{
			RootURN: rootURN,
			Hops:    max(hops, 1),
			Nodes:   []domain.TopologyNode{},
			Edges:   []domain.TopologyEdge{},
		}, nil
	}
	return domain.ComputeKHopNeighborsIndexed(
		rootURN,
		hops,
		func(urn string) (domain.TopologyNode, bool) {
			n, found := g.nodeByURN[urn]
			return n, found
		},
		func(urn string) []domain.TopologyEdge {
			out := g.outEdges[urn]
			in := g.inEdges[urn]
			if len(in) == 0 {
				return out
			}
			if len(out) == 0 {
				return in
			}
			combined := make([]domain.TopologyEdge, 0, len(out)+len(in))
			combined = append(combined, out...)
			combined = append(combined, in...)
			return combined
		},
	), nil
}

func (m *memoryRepo) ListGraph(_ context.Context, ws contracts.WorkspaceID) ([]domain.TopologyNode, []domain.TopologyEdge, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	g, ok := m.graphs[ws]
	if !ok {
		return []domain.TopologyNode{}, []domain.TopologyEdge{}, nil
	}
	nodes := make([]domain.TopologyNode, 0, len(g.nodeByURN))
	for _, n := range g.nodeByURN {
		nodes = append(nodes, n)
	}
	edges := make([]domain.TopologyEdge, 0, len(g.edgesByKey))
	for _, e := range g.edgesByKey {
		edges = append(edges, e)
	}
	return nodes, edges, nil
}

func newUUID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("generate uuid: %w", err)
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	h := hex.EncodeToString(b[:])
	return fmt.Sprintf("%s-%s-%s-%s-%s", h[0:8], h[8:12], h[12:16], h[16:20], h[20:32]), nil
}
