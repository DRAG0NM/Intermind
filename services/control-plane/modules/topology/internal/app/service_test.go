package app_test

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/DRAG0NM/Intermind/services/control-plane/kernel"
	"github.com/DRAG0NM/Intermind/services/control-plane/modules/topology/internal/app"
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
