package app_test

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/DRAG0NM/Intermind/services/control-plane/kernel"
	"github.com/DRAG0NM/Intermind/services/control-plane/modules/topology/internal/app"
	"github.com/DRAG0NM/Intermind/services/control-plane/modules/topology/internal/domain"
	"github.com/DRAG0NM/Intermind/services/control-plane/pkg/contracts"
)

func TestTopologySameWorkspaceInvariantKHopAndEvents(t *testing.T) {
	pub := kernel.NewInMemoryEventPublisher()
	svc := app.NewService(nil, pub)
	ctx := context.Background()
	ws := contracts.WorkspaceID("ws_prod_01")

	_, err := svc.UpsertNode(ctx, app.UpsertNodeInput{
		WorkspaceID: ws, URN: "urn:k8s:prod/svc/gateway", EntityKind: "service", Name: "gateway",
	})
	if err != nil {
		t.Fatal(err)
	}
	_, err = svc.UpsertNode(ctx, app.UpsertNodeInput{
		WorkspaceID: ws, URN: "urn:k8s:prod/svc/checkout", EntityKind: "service", Name: "checkout",
	})
	if err != nil {
		t.Fatal(err)
	}
	_, err = svc.UpsertNode(ctx, app.UpsertNodeInput{
		WorkspaceID: ws, URN: "urn:db:prod/pg/orders", EntityKind: "database", Name: "orders-pg",
	})
	if err != nil {
		t.Fatal(err)
	}

	// Cross-workspace edge MUST be rejected.
	if _, err := svc.UpsertEdge(ctx, app.UpsertEdgeInput{
		WorkspaceID:  ws,
		SourceWS:     ws,
		SourceURN:    "urn:k8s:prod/svc/checkout",
		RelationType: "depends_on",
		TargetWS:     "ws_other",
		TargetURN:    "urn:db:prod/pg/orders",
	}); err == nil {
		t.Fatalf("expected cross-workspace edge to be rejected")
	}

	if _, err := svc.UpsertEdge(ctx, app.UpsertEdgeInput{
		WorkspaceID:  ws,
		SourceWS:     ws,
		SourceURN:    "urn:k8s:prod/svc/gateway",
		RelationType: "calls",
		TargetWS:     ws,
		TargetURN:    "urn:k8s:prod/svc/checkout",
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.UpsertEdge(ctx, app.UpsertEdgeInput{
		WorkspaceID:  ws,
		SourceWS:     ws,
		SourceURN:    "urn:k8s:prod/svc/checkout",
		RelationType: "depends_on",
		TargetWS:     ws,
		TargetURN:    "urn:db:prod/pg/orders",
	}); err != nil {
		t.Fatal(err)
	}

	// 1-hop from gateway sees gateway + checkout (2 nodes, 1 edge).
	r1, err := svc.GetNeighbors(ctx, ws, "urn:k8s:prod/svc/gateway", 1)
	if err != nil {
		t.Fatal(err)
	}
	if len(r1.Nodes) != 2 || len(r1.Edges) != 1 {
		t.Fatalf("expected 2 nodes and 1 edge for 1-hop, got %d nodes, %d edges", len(r1.Nodes), len(r1.Edges))
	}

	// 2-hop from gateway sees gateway + checkout + orders-pg (3 nodes, 2 edges).
	r2, err := svc.GetNeighbors(ctx, ws, "urn:k8s:prod/svc/gateway", 2)
	if err != nil {
		t.Fatal(err)
	}
	if len(r2.Nodes) != 3 || len(r2.Edges) != 2 {
		t.Fatalf("expected 3 nodes and 2 edges for 2-hop, got %d nodes, %d edges", len(r2.Nodes), len(r2.Edges))
	}

	// Verify CloudEvents emitted: 3 entity_upserted + 2 relation_changed = 5.
	events := pub.Events()
	if len(events) != 5 {
		t.Fatalf("expected 5 CloudEvents, got %d", len(events))
	}
	if events[0].Type != app.EventTypeEntityUpserted || events[0].Subject != "intermind.v1.ws_prod_01.topology.entity_upserted" {
		t.Fatalf("unexpected first event: type=%q subject=%q", events[0].Type, events[0].Subject)
	}
	if events[4].Type != app.EventTypeRelationChange || events[4].Subject != "intermind.v1.ws_prod_01.topology.relation_changed" {
		t.Fatalf("unexpected last event: type=%q subject=%q", events[4].Type, events[4].Subject)
	}
}

func TestTopologyIndexedNeighbors10kNodesFast(t *testing.T) {
	const nodeCount = 10000
	svc := app.NewService(nil, nil)
	ctx := context.Background()
	ws := contracts.WorkspaceID("ws_scale_10k")

	for i := 0; i < nodeCount; i++ {
		urn := fmt.Sprintf("urn:k8s:prod/svc/n%05d", i)
		if _, err := svc.UpsertNode(ctx, app.UpsertNodeInput{
			WorkspaceID: ws,
			URN:         urn,
			EntityKind:  "service",
			Name:        fmt.Sprintf("svc-%d", i),
		}); err != nil {
			t.Fatalf("upsert node %d failed: %v", i, err)
		}
	}
	for i := 0; i < nodeCount-1; i++ {
		if _, err := svc.UpsertEdge(ctx, app.UpsertEdgeInput{
			WorkspaceID:  ws,
			SourceWS:     ws,
			SourceURN:    fmt.Sprintf("urn:k8s:prod/svc/n%05d", i),
			RelationType: "calls",
			TargetWS:     ws,
			TargetURN:    fmt.Sprintf("urn:k8s:prod/svc/n%05d", i+1),
		}); err != nil {
			t.Fatalf("upsert edge %d failed: %v", i, err)
		}
	}

	root := "urn:k8s:prod/svc/n05000"
	start := time.Now()
	res, err := svc.GetNeighbors(ctx, ws, root, 1)
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("GetNeighbors failed: %v", err)
	}
	if len(res.Nodes) != 3 || len(res.Edges) != 2 {
		t.Fatalf("expected 3 nodes (n04999, n05000, n05001) and 2 edges, got %d nodes, %d edges", len(res.Nodes), len(res.Edges))
	}
	if elapsed >= 10*time.Millisecond {
		t.Fatalf("1-hop neighbor lookup on 10k nodes took %v (want < 10ms)", elapsed)
	}
}

func TestFederatedBlastRadiusAcrossThreeClusters(t *testing.T) {
	svc := app.NewService(nil, nil)
	ctx := context.Background()
	ws := contracts.WorkspaceID("ws_fed_01")

	nodes := []app.UpsertNodeInput{
		{
			WorkspaceID: ws,
			URN:         "urn:k8s:prod-us-east/svc/edge-gw",
			EntityKind:  "service",
			Name:        "edge-gw",
			ClusterID:   "prod-us-east",
			Region:      "us-east-1",
		},
		{
			WorkspaceID: ws,
			URN:         "urn:k8s:prod-us-east/svc/auth",
			EntityKind:  "service",
			Name:        "auth",
			ClusterID:   "prod-us-east",
			Region:      "us-east-1",
		},
		{
			WorkspaceID: ws,
			URN:         "urn:k8s:prod-eu-west/svc/orders",
			EntityKind:  "service",
			Name:        "orders",
			ClusterID:   "prod-eu-west",
			Region:      "eu-west-1",
		},
		{
			WorkspaceID: ws,
			URN:         "urn:k8s:prod-ap-sg/db/ledger",
			EntityKind:  "database",
			Name:        "ledger",
			ClusterID:   "prod-ap-sg",
			Region:      "ap-southeast-1",
		},
		{
			// Unspecified cluster/region should default to "default" / "us-east-1".
			WorkspaceID: ws,
			URN:         "urn:k8s:default/svc/isolated",
			EntityKind:  "service",
			Name:        "isolated",
		},
	}
	for _, n := range nodes {
		got, err := svc.UpsertNode(ctx, n)
		if err != nil {
			t.Fatalf("upsert node %s failed: %v", n.URN, err)
		}
		if n.ClusterID == "" && (got.ClusterID != "default" || got.Region != "us-east-1") {
			t.Fatalf("expected default cluster/region, got cluster=%q region=%q", got.ClusterID, got.Region)
		}
	}

	edges := []app.UpsertEdgeInput{
		{
			WorkspaceID:  ws,
			SourceURN:    "urn:k8s:prod-us-east/svc/edge-gw",
			RelationType: "calls",
			TargetURN:    "urn:k8s:prod-us-east/svc/auth",
		},
		{
			WorkspaceID:  ws,
			SourceURN:    "urn:k8s:prod-us-east/svc/auth",
			RelationType: "replicates_to",
			TargetURN:    "urn:k8s:prod-eu-west/svc/orders",
		},
		{
			WorkspaceID:  ws,
			SourceURN:    "urn:k8s:prod-eu-west/svc/orders",
			RelationType: "writes_to",
			TargetURN:    "urn:k8s:prod-ap-sg/db/ledger",
		},
	}
	for _, e := range edges {
		if _, err := svc.UpsertEdge(ctx, e); err != nil {
			t.Fatalf("upsert edge %s->%s failed: %v", e.SourceURN, e.TargetURN, err)
		}
	}

	// Verify cluster summary aggregation.
	clusters, err := svc.ListClusters(ctx, ws)
	if err != nil {
		t.Fatalf("ListClusters failed: %v", err)
	}
	if len(clusters) != 4 {
		t.Fatalf("expected 4 clusters (3 prod + default), got %d: %+v", len(clusters), clusters)
	}
	if clusters[0].ClusterID != "default" || clusters[0].NodeCount != 1 ||
		clusters[1].ClusterID != "prod-ap-sg" || clusters[1].NodeCount != 1 ||
		clusters[2].ClusterID != "prod-eu-west" || clusters[2].NodeCount != 1 ||
		clusters[3].ClusterID != "prod-us-east" || clusters[3].NodeCount != 2 {
		t.Fatalf("unexpected cluster summaries: %+v", clusters)
	}

	// 1-hop from edge-gw stays within prod-us-east (no cross-cluster hops).
	br1, err := svc.GetFederatedBlastRadius(ctx, ws, "urn:k8s:prod-us-east/svc/edge-gw", 1)
	if err != nil {
		t.Fatalf("GetFederatedBlastRadius 1-hop failed: %v", err)
	}
	if len(br1.AffectedClusters) != 1 || br1.AffectedClusters[0] != "prod-us-east" {
		t.Fatalf("expected only prod-us-east at 1 hop, got %+v", br1.AffectedClusters)
	}
	if len(br1.CrossClusterHops) != 0 {
		t.Fatalf("expected 0 cross-cluster hops at 1 hop, got %+v", br1.CrossClusterHops)
	}

	// 3-hop from edge-gw propagates across prod-us-east -> prod-eu-west -> prod-ap-sg.
	br3, err := svc.GetFederatedBlastRadius(ctx, ws, "urn:k8s:prod-us-east/svc/edge-gw", 3)
	if err != nil {
		t.Fatalf("GetFederatedBlastRadius 3-hop failed: %v", err)
	}
	if br3.SeedURN != "urn:k8s:prod-us-east/svc/edge-gw" {
		t.Fatalf("unexpected seed_urn: %q", br3.SeedURN)
	}
	if len(br3.AffectedClusters) != 3 ||
		br3.AffectedClusters[0] != "prod-ap-sg" ||
		br3.AffectedClusters[1] != "prod-eu-west" ||
		br3.AffectedClusters[2] != "prod-us-east" {
		t.Fatalf("expected 3 affected prod clusters, got %+v", br3.AffectedClusters)
	}
	if len(br3.CrossClusterHops) != 2 {
		t.Fatalf("expected 2 cross-cluster hops, got %d: %+v", len(br3.CrossClusterHops), br3.CrossClusterHops)
	}
	if len(br3.ImpactedEntities) != 4 {
		t.Fatalf("expected 4 impacted entities (excluding isolated), got %d", len(br3.ImpactedEntities))
	}
}

func TestTopologyOutboxRelayActivePreventsDoublePublish(t *testing.T) {
	pub := kernel.NewInMemoryEventPublisher()
	outbox := kernel.NewInMemoryOutboxStore()
	svc := app.NewService(nil, pub).WithOutboxStore(outbox)
	ctx := context.Background()
	ws := contracts.WorkspaceID("ws_outbox_nodup")

	if _, err := svc.UpsertNode(ctx, app.UpsertNodeInput{
		WorkspaceID: ws, URN: "urn:k8s:prod/svc/a", EntityKind: "service", Name: "a",
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.UpsertEdge(ctx, app.UpsertEdgeInput{
		WorkspaceID: ws, SourceWS: ws, SourceURN: "urn:k8s:prod/svc/a", RelationType: "calls", TargetWS: ws, TargetURN: "urn:k8s:prod/svc/b",
	}); err != nil {
		t.Fatal(err)
	}

	// Direct publisher MUST NOT have been called while outbox relay is active.
	if got := len(pub.Events()); got != 0 {
		t.Fatalf("expected 0 direct published events when outbox relay active, got %d", got)
	}

	// Relay drains exactly 2 events once.
	relay := kernel.NewOutboxRelay(outbox, pub, 10, time.Second, 5*time.Second)
	stats, err := relay.DispatchBatch(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if stats.Published != 2 || len(pub.Events()) != 2 {
		t.Fatalf("expected exactly 2 relayed events (no double publish), stats=%+v events=%d", stats, len(pub.Events()))
	}
}

func TestTopologyStarGraphAndHugeHopsCapped(t *testing.T) {
	svc := app.NewService(nil, nil)
	ctx := context.Background()
	ws := contracts.WorkspaceID("ws_star_cap")

	hubURN := "urn:k8s:prod/svc/hub"
	if _, err := svc.UpsertNode(ctx, app.UpsertNodeInput{
		WorkspaceID: ws, URN: hubURN, EntityKind: "service", Name: "hub",
	}); err != nil {
		t.Fatal(err)
	}
	// Create a 700-spoke star graph.
	for i := 0; i < 700; i++ {
		spoke := fmt.Sprintf("urn:k8s:prod/svc/spoke-%04d", i)
		if _, err := svc.UpsertNode(ctx, app.UpsertNodeInput{
			WorkspaceID: ws, URN: spoke, EntityKind: "service", Name: fmt.Sprintf("spoke-%d", i),
		}); err != nil {
			t.Fatal(err)
		}
		if _, err := svc.UpsertEdge(ctx, app.UpsertEdgeInput{
			WorkspaceID: ws, SourceURN: hubURN, RelationType: "calls", TargetURN: spoke,
		}); err != nil {
			t.Fatal(err)
		}
	}

	res, err := svc.GetNeighbors(ctx, ws, hubURN, 1_000_000_000)
	if err != nil {
		t.Fatal(err)
	}
	if res.Hops != 8 {
		t.Fatalf("expected hops capped at 8, got %d", res.Hops)
	}
	if len(res.Nodes) > 500 || !res.Truncated {
		t.Fatalf("expected <= 500 returned nodes and truncated=true, got len=%d truncated=%v", len(res.Nodes), res.Truncated)
	}
}

func TestTopologyBatchGetNodesByURNsCapAndDedup(t *testing.T) {
	svc := app.NewService(nil, nil)
	ctx := context.Background()
	ws := contracts.WorkspaceID("ws_batch_01")

	urn1 := "urn:k8s:prod/svc/alpha"
	urn2 := "urn:k8s:prod/svc/beta"
	for _, u := range []string{urn1, urn2} {
		if _, err := svc.UpsertNode(ctx, app.UpsertNodeInput{
			WorkspaceID: ws, URN: u, EntityKind: "service", Name: u,
		}); err != nil {
			t.Fatal(err)
		}
	}

	// Duplicate URNs are deduplicated.
	got, err := svc.BatchGetNodesByURNs(ctx, ws, []string{urn1, urn2, urn1, urn1, urn2})
	if err != nil {
		t.Fatalf("BatchGetNodesByURNs failed: %v", err)
	}
	if len(got) != 2 || got[0].URN != urn1 || got[1].URN != urn2 {
		t.Fatalf("expected 2 deduplicated nodes [%s, %s], got %+v", urn1, urn2, got)
	}

	// Exactly MaxBatchURNs succeeds.
	exact := make([]string, app.MaxBatchURNs)
	for i := range exact {
		exact[i] = fmt.Sprintf("urn:k8s:prod/svc/n%d", i)
	}
	if _, err := svc.BatchGetNodesByURNs(ctx, ws, exact); err != nil {
		t.Fatalf("expected exactly MaxBatchURNs (%d) to succeed, got %v", app.MaxBatchURNs, err)
	}

	// MaxBatchURNs + 1 fails with ErrBatchTooLarge.
	tooMany := make([]string, app.MaxBatchURNs+1)
	copy(tooMany, exact)
	tooMany[app.MaxBatchURNs] = "urn:k8s:prod/svc/overflow"
	if _, err := svc.BatchGetNodesByURNs(ctx, ws, tooMany); !errors.Is(err, app.ErrBatchTooLarge) {
		t.Fatalf("expected ErrBatchTooLarge for %d URNs, got %v", len(tooMany), err)
	}
}

type recordingOutboxWriter struct {
	records []kernel.OutboxRecord
}

func (w *recordingOutboxWriter) Append(_ context.Context, rec kernel.OutboxRecord) error {
	w.records = append(w.records, rec)
	return nil
}

type atomicTopologyRepoStub struct {
	atomic bool
	nodes  int
	edges  int
}

func (r *atomicTopologyRepoStub) PersistsOutboxAtomically() bool { return r.atomic }
func (r *atomicTopologyRepoStub) UpsertNodeWithOutbox(_ context.Context, _ domain.TopologyNode, _ kernel.OutboxRecord) error {
	r.nodes++
	return nil
}
func (r *atomicTopologyRepoStub) UpsertEdgeWithOutbox(_ context.Context, _ domain.TopologyEdge, _ kernel.OutboxRecord) error {
	r.edges++
	return nil
}
func (r *atomicTopologyRepoStub) GetNodeByURN(_ context.Context, _ contracts.WorkspaceID, _ string) (domain.TopologyNode, error) {
	return domain.TopologyNode{}, app.ErrNodeNotFound
}
func (r *atomicTopologyRepoStub) BatchGetNodesByURNs(_ context.Context, _ contracts.WorkspaceID, _ []string) ([]domain.TopologyNode, error) {
	return nil, nil
}
func (r *atomicTopologyRepoStub) ListGraph(_ context.Context, _ contracts.WorkspaceID) ([]domain.TopologyNode, []domain.TopologyEdge, error) {
	return nil, nil, nil
}

func TestTopologyAtomicOutboxPersisterSkipsRedundantAppend(t *testing.T) {
	ctx := context.Background()
	ws := contracts.WorkspaceID("ws_atomic_topo")

	// Atomic repo skips external outboxStore.Append.
	atomicRepo := &atomicTopologyRepoStub{atomic: true}
	atomicWriter := &recordingOutboxWriter{}
	atomicPub := kernel.NewInMemoryEventPublisher()
	atomicSvc := app.NewService(atomicRepo, atomicPub).WithOutboxStore(atomicWriter)

	if _, err := atomicSvc.UpsertNode(ctx, app.UpsertNodeInput{
		WorkspaceID: ws, URN: "urn:k8s:prod/svc/a", EntityKind: "service", Name: "a",
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := atomicSvc.UpsertEdge(ctx, app.UpsertEdgeInput{
		WorkspaceID: ws, SourceWS: ws, SourceURN: "urn:k8s:prod/svc/a", RelationType: "calls", TargetWS: ws, TargetURN: "urn:k8s:prod/svc/b",
	}); err != nil {
		t.Fatal(err)
	}
	if atomicRepo.nodes != 1 || atomicRepo.edges != 1 {
		t.Fatalf("expected repo writes (1 node, 1 edge), got (%d, %d)", atomicRepo.nodes, atomicRepo.edges)
	}
	if len(atomicWriter.records) != 0 {
		t.Fatalf("expected atomic repo to skip external outboxStore.Append, got %d calls", len(atomicWriter.records))
	}
	if len(atomicPub.Events()) != 0 {
		t.Fatalf("expected no direct publish when outboxStore is configured, got %d", len(atomicPub.Events()))
	}

	// Non-atomic (in-memory) repo still calls external outboxStore.Append.
	memWriter := &recordingOutboxWriter{}
	memSvc := app.NewService(nil, kernel.NewInMemoryEventPublisher()).WithOutboxStore(memWriter)
	if _, err := memSvc.UpsertNode(ctx, app.UpsertNodeInput{
		WorkspaceID: ws, URN: "urn:k8s:prod/svc/a", EntityKind: "service", Name: "a",
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := memSvc.UpsertEdge(ctx, app.UpsertEdgeInput{
		WorkspaceID: ws, SourceWS: ws, SourceURN: "urn:k8s:prod/svc/a", RelationType: "calls", TargetWS: ws, TargetURN: "urn:k8s:prod/svc/b",
	}); err != nil {
		t.Fatal(err)
	}
	if len(memWriter.records) != 2 {
		t.Fatalf("expected non-atomic in-memory repo to call outboxStore.Append twice, got %d", len(memWriter.records))
	}
}
