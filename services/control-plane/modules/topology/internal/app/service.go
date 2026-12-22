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

	"github.com/intermind-ai/intermind/v2/services/control-plane/kernel"
	"github.com/intermind-ai/intermind/v2/services/control-plane/modules/topology/internal/domain"
	"github.com/intermind-ai/intermind/v2/services/control-plane/pkg/contracts"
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

func (s *Service) GetNeighbors(ctx context.Context, ws contracts.WorkspaceID, rootURN string, hops int) (domain.BlastRadiusResult, error) {
	if err := ws.Validate(); err != nil {
		return domain.BlastRadiusResult{}, err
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

type memoryRepo struct {
	mu     sync.RWMutex
	nodes  map[contracts.WorkspaceID]map[string]domain.TopologyNode
	edges  map[contracts.WorkspaceID]map[string]domain.TopologyEdge
	outbox []kernel.OutboxRecord
}

func newMemoryRepo() *memoryRepo {
	return &memoryRepo{
		nodes: make(map[contracts.WorkspaceID]map[string]domain.TopologyNode),
		edges: make(map[contracts.WorkspaceID]map[string]domain.TopologyEdge),
	}
}

func (m *memoryRepo) UpsertNodeWithOutbox(_ context.Context, node domain.TopologyNode, rec kernel.OutboxRecord) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	wsMap, ok := m.nodes[node.WorkspaceID]
	if !ok {
		wsMap = make(map[string]domain.TopologyNode)
		m.nodes[node.WorkspaceID] = wsMap
	}
	wsMap[node.URN] = node
	m.outbox = append(m.outbox, rec)
	return nil
}

func (m *memoryRepo) UpsertEdgeWithOutbox(_ context.Context, edge domain.TopologyEdge, rec kernel.OutboxRecord) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	wsMap, ok := m.edges[edge.WorkspaceID]
	if !ok {
		wsMap = make(map[string]domain.TopologyEdge)
		m.edges[edge.WorkspaceID] = wsMap
	}
	key := edge.SourceURN + "|" + edge.RelationType + "|" + edge.TargetURN
	wsMap[key] = edge
	m.outbox = append(m.outbox, rec)
	return nil
}

func (m *memoryRepo) GetNodeByURN(_ context.Context, ws contracts.WorkspaceID, urn string) (domain.TopologyNode, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if wsMap, ok := m.nodes[ws]; ok {
		if n, found := wsMap[urn]; found {
			return n, nil
		}
	}
	return domain.TopologyNode{}, ErrNodeNotFound
}

func (m *memoryRepo) BatchGetNodesByURNs(_ context.Context, ws contracts.WorkspaceID, urns []string) ([]domain.TopologyNode, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	wsMap := m.nodes[ws]
	out := make([]domain.TopologyNode, 0, len(urns))
	for _, u := range urns {
		if n, ok := wsMap[u]; ok {
			out = append(out, n)
		}
	}
	return out, nil
}

func (m *memoryRepo) ListGraph(_ context.Context, ws contracts.WorkspaceID) ([]domain.TopologyNode, []domain.TopologyEdge, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	nMap := m.nodes[ws]
	nodes := make([]domain.TopologyNode, 0, len(nMap))
	for _, n := range nMap {
		nodes = append(nodes, n)
	}
	eMap := m.edges[ws]
	edges := make([]domain.TopologyEdge, 0, len(eMap))
	for _, e := range eMap {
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
