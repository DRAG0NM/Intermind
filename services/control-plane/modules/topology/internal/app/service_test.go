package app_test

import (
	"context"
	"testing"

	"github.com/intermind-ai/intermind/v2/services/control-plane/kernel"
	"github.com/intermind-ai/intermind/v2/services/control-plane/modules/topology/internal/app"
	"github.com/intermind-ai/intermind/v2/services/control-plane/pkg/contracts"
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
