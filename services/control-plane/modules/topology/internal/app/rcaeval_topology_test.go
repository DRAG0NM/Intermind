package app_test

import (
	"context"
	"fmt"
	"reflect"
	"sort"
	"sync"
	"testing"
	"time"

	"github.com/DRAG0NM/Intermind/services/control-plane/kernel"
	"github.com/DRAG0NM/Intermind/services/control-plane/modules/topology/internal/app"
	"github.com/DRAG0NM/Intermind/services/control-plane/modules/topology/internal/domain"
	"github.com/DRAG0NM/Intermind/services/control-plane/pkg/contracts"
)

type svcSpec struct {
	name      string
	kind      string
	clusterID string
	region    string
}

type edgeSpec struct {
	src string
	rel string
	dst string
}

func svcURN(bench, name string) string {
	return fmt.Sprintf("urn:k8s:%s/service/%s", bench, name)
}

func shortestHops(root string, edges []domain.TopologyEdge) map[string]int {
	adj := make(map[string][]string)
	for _, e := range edges {
		adj[e.SourceURN] = append(adj[e.SourceURN], e.TargetURN)
		if e.TargetURN != e.SourceURN {
			adj[e.TargetURN] = append(adj[e.TargetURN], e.SourceURN)
		}
	}
	dist := map[string]int{root: 0}
	queue := []string{root}
	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		for _, nxt := range adj[cur] {
			if _, seen := dist[nxt]; !seen {
				dist[nxt] = dist[cur] + 1
				queue = append(queue, nxt)
			}
		}
	}
	return dist
}

func TestOnlineBoutiqueTopologyBlastRadiusAndFailover(t *testing.T) {
	ctx := context.Background()
	ws := contracts.WorkspaceID("ws_rcaeval_boutique")
	pub := kernel.NewInMemoryEventPublisher()
	topoSvc := app.NewService(nil, pub)
	failoverSvc := app.NewFailoverService(nil, topoSvc, pub)

	// Authentic 12-service Online Boutique topology (RCAEval / microservices-demo).
	services := []svcSpec{
		{name: "frontend", kind: "service", clusterID: "cluster-us-east-1", region: "us-east-1"},
		{name: "loadgenerator", kind: "service", clusterID: "cluster-us-east-1", region: "us-east-1"},
		{name: "checkoutservice", kind: "service", clusterID: "cluster-us-east-1", region: "us-east-1"},
		{name: "cartservice", kind: "service", clusterID: "cluster-us-east-1", region: "us-east-1"},
		{name: "paymentservice", kind: "service", clusterID: "cluster-us-east-1", region: "us-east-1"},
		{name: "shippingservice", kind: "service", clusterID: "cluster-us-east-1", region: "us-east-1"},
		{name: "emailservice", kind: "service", clusterID: "cluster-us-east-1", region: "us-east-1"},
		{name: "redis-cart", kind: "database", clusterID: "cluster-us-east-1", region: "us-east-1"},
		{name: "currencyservice", kind: "service", clusterID: "cluster-eu-west-1", region: "eu-west-1"},
		{name: "productcatalogservice", kind: "service", clusterID: "cluster-eu-west-1", region: "eu-west-1"},
		{name: "recommendationservice", kind: "service", clusterID: "cluster-eu-west-1", region: "eu-west-1"},
		{name: "adservice", kind: "service", clusterID: "cluster-eu-west-1", region: "eu-west-1"},
	}

	edges := []edgeSpec{
		{"loadgenerator", "calls", "frontend"},
		{"frontend", "calls", "adservice"},
		{"frontend", "calls", "cartservice"},
		{"frontend", "calls", "checkoutservice"},
		{"frontend", "calls", "currencyservice"},
		{"frontend", "calls", "productcatalogservice"},
		{"frontend", "calls", "recommendationservice"},
		{"frontend", "calls", "shippingservice"},
		{"cartservice", "depends_on", "redis-cart"},
		{"checkoutservice", "calls", "cartservice"},
		{"checkoutservice", "calls", "currencyservice"},
		{"checkoutservice", "calls", "emailservice"},
		{"checkoutservice", "calls", "paymentservice"},
		{"checkoutservice", "calls", "productcatalogservice"},
		{"checkoutservice", "calls", "shippingservice"},
		{"recommendationservice", "calls", "productcatalogservice"},
	}

	var wantUSServices []string
	for _, s := range services {
		u := svcURN("boutique", s.name)
		if _, err := topoSvc.UpsertNode(ctx, app.UpsertNodeInput{
			WorkspaceID: ws,
			URN:         u,
			EntityKind:  s.kind,
			Name:        s.name,
			ClusterID:   s.clusterID,
			Region:      s.region,
			Labels:      map[string]string{"benchmark": "rcaeval-online-boutique"},
		}); err != nil {
			t.Fatalf("UpsertNode %s failed: %v", s.name, err)
		}
		if s.region == "us-east-1" {
			wantUSServices = append(wantUSServices, u)
		}
	}
	sort.Strings(wantUSServices)

	for _, e := range edges {
		if _, err := topoSvc.UpsertEdge(ctx, app.UpsertEdgeInput{
			WorkspaceID:  ws,
			SourceWS:     ws,
			SourceURN:    svcURN("boutique", e.src),
			RelationType: e.rel,
			TargetWS:     ws,
			TargetURN:    svcURN("boutique", e.dst),
		}); err != nil {
			t.Fatalf("UpsertEdge %s->%s failed: %v", e.src, e.dst, err)
		}
	}

	nodes, storedEdges, err := topoSvc.ListGraph(ctx, ws)
	if err != nil {
		t.Fatalf("ListGraph failed: %v", err)
	}
	if len(nodes) != 12 || len(storedEdges) != len(edges) {
		t.Fatalf("expected 12 nodes and %d edges, got %d nodes and %d edges", len(edges), len(nodes), len(storedEdges))
	}

	cartURN := svcURN("boutique", "cartservice")
	checkoutURN := svcURN("boutique", "checkoutservice")
	frontendURN := svcURN("boutique", "frontend")
	redisURN := svcURN("boutique", "redis-cart")

	// 1-hop neighborhood around cartservice.
	hop1, err := topoSvc.GetNeighbors(ctx, ws, cartURN, 1)
	if err != nil {
		t.Fatalf("GetNeighbors(1) failed: %v", err)
	}
	gotHop1 := make([]string, 0, len(hop1.Nodes))
	for _, n := range hop1.Nodes {
		gotHop1 = append(gotHop1, n.URN)
	}
	wantHop1 := []string{cartURN, checkoutURN, frontendURN, redisURN}
	sort.Strings(wantHop1)
	if !reflect.DeepEqual(gotHop1, wantHop1) {
		t.Fatalf("1-hop neighbors mismatch:\ngot:  %v\nwant: %v", gotHop1, wantHop1)
	}

	// Exact hop distances from cartservice across the 2-hop blast radius.
	hop2, err := topoSvc.GetNeighbors(ctx, ws, cartURN, 2)
	if err != nil {
		t.Fatalf("GetNeighbors(2) failed: %v", err)
	}
	if len(hop2.Nodes) != 12 {
		t.Fatalf("expected all 12 services within 2 hops of cartservice, got %d", len(hop2.Nodes))
	}
	dists := shortestHops(cartURN, hop2.Edges)
	wantDists := map[string]int{
		cartURN:                                    0,
		checkoutURN:                                1,
		frontendURN:                                1,
		redisURN:                                   1,
		svcURN("boutique", "adservice"):            2,
		svcURN("boutique", "currencyservice"):      2,
		svcURN("boutique", "emailservice"):         2,
		svcURN("boutique", "loadgenerator"):        2,
		svcURN("boutique", "paymentservice"):       2,
		svcURN("boutique", "productcatalogservice"): 2,
		svcURN("boutique", "recommendationservice"): 2,
		svcURN("boutique", "shippingservice"):      2,
	}
	for u, want := range wantDists {
		if got, ok := dists[u]; !ok || got != want {
			t.Fatalf("hop distance for %s: got %d (present=%v), want %d", u, got, ok, want)
		}
	}

	// Federated blast radius spans both clusters with cross-cluster edges.
	fed, err := topoSvc.GetFederatedBlastRadius(ctx, ws, cartURN, 2)
	if err != nil {
		t.Fatalf("GetFederatedBlastRadius failed: %v", err)
	}
	wantClusters := []string{"cluster-eu-west-1", "cluster-us-east-1"}
	if !reflect.DeepEqual(fed.AffectedClusters, wantClusters) {
		t.Fatalf("affected clusters mismatch: got %v, want %v", fed.AffectedClusters, wantClusters)
	}
	if len(fed.ImpactedEntities) != 12 {
		t.Fatalf("expected 12 impacted entities, got %d", len(fed.ImpactedEntities))
	}
	if len(fed.CrossClusterHops) == 0 {
		t.Fatal("expected non-empty CrossClusterHops from us-east-1 to eu-west-1")
	}

	// Acquire source lease and verify dry-run + live failover us-east-1 -> eu-west-1.
	srcLease, err := failoverSvc.AcquireLease(ctx, domain.AcquireLeaseRequest{
		WorkspaceID:      ws,
		Region:           "us-east-1",
		LeaderInstanceID: "cp-us-east-1a",
		TTL:              30 * time.Second,
	})
	if err != nil {
		t.Fatalf("AcquireLease failed: %v", err)
	}

	dryRes, err := failoverSvc.TriggerRegionFailover(ctx, domain.TriggerFailoverRequest{
		WorkspaceID:  ws,
		SourceRegion: "us-east-1",
		TargetRegion: "eu-west-1",
		Reason:       "rcaeval cartservice outage drill",
		DryRun:       true,
	})
	if err != nil {
		t.Fatalf("dry-run TriggerRegionFailover failed: %v", err)
	}
	if !dryRes.DryRun || dryRes.ImpactedEntityCount != len(wantUSServices) {
		t.Fatalf("unexpected dry-run result: dry=%v count=%d want=%d", dryRes.DryRun, dryRes.ImpactedEntityCount, len(wantUSServices))
	}
	gotDryServices := append([]string(nil), dryRes.ImpactedServices...)
	sort.Strings(gotDryServices)
	if !reflect.DeepEqual(gotDryServices, wantUSServices) {
		t.Fatalf("dry-run impacted services mismatch:\ngot:  %v\nwant: %v", gotDryServices, wantUSServices)
	}
	if !reflect.DeepEqual(dryRes.ImpactedClusters, []string{"cluster-us-east-1"}) {
		t.Fatalf("dry-run impacted clusters mismatch: %v", dryRes.ImpactedClusters)
	}
	var sawRedisReplicaAction bool
	for _, rt := range dryRes.RerouteTargets {
		if rt.TargetRegion != "eu-west-1" || rt.SourceRegion != "us-east-1" {
			t.Fatalf("unexpected reroute target: %+v", rt)
		}
		if rt.URN == redisURN {
			if rt.Action != "promote_replica_and_reroute" {
				t.Fatalf("expected database action promote_replica_and_reroute for redis-cart, got %q", rt.Action)
			}
			sawRedisReplicaAction = true
		} else if rt.Action != "reroute_traffic" {
			t.Fatalf("expected reroute_traffic for %s, got %q", rt.URN, rt.Action)
		}
	}
	if !sawRedisReplicaAction {
		t.Fatal("expected redis-cart in failover reroute plan")
	}

	// Live failover promotes eu-west-1 and fences us-east-1.
	liveRes, err := failoverSvc.TriggerRegionFailover(ctx, domain.TriggerFailoverRequest{
		WorkspaceID:      ws,
		SourceRegion:     "us-east-1",
		TargetRegion:     "eu-west-1",
		TargetInstanceID: "cp-eu-west-1a",
		Reason:           "rcaeval cartservice outage failover",
		DryRun:           false,
		LeaseToken:       srcLease.LeaseToken,
		ExpectedEpoch:    srcLease.Epoch,
		IdempotencyKey:   "boutique-us-to-eu-001",
	})
	if err != nil {
		t.Fatalf("live TriggerRegionFailover failed: %v", err)
	}
	if liveRes.DryRun || !liveRes.ControlPlaneLeaseOnly || liveRes.DataPlaneSwitched {
		t.Fatalf("unexpected live failover flags: %+v", liveRes)
	}
	if liveRes.NewEpoch <= srcLease.Epoch {
		t.Fatalf("expected monotonic new epoch > %d, got %d", srcLease.Epoch, liveRes.NewEpoch)
	}
	if liveRes.SourceLease == nil || liveRes.SourceLease.HealthState != domain.RegionHealthFenced {
		t.Fatalf("expected source lease fenced, got %+v", liveRes.SourceLease)
	}
	if liveRes.TargetLease.Region != "eu-west-1" || liveRes.TargetLease.HealthState != domain.RegionHealthActive {
		t.Fatalf("expected eu-west-1 active target lease, got %+v", liveRes.TargetLease)
	}
	gotLiveServices := append([]string(nil), liveRes.ImpactedServices...)
	sort.Strings(gotLiveServices)
	if !reflect.DeepEqual(gotLiveServices, wantUSServices) {
		t.Fatalf("live failover impacted services mismatch:\ngot:  %v\nwant: %v", gotLiveServices, wantUSServices)
	}

	// Old source fencing token must now be rejected; new target token must verify.
	oldCheck, err := failoverSvc.VerifyFencingToken(ctx, ws, "us-east-1", srcLease.LeaseToken, srcLease.Epoch)
	if err != nil || oldCheck.Valid {
		t.Fatalf("expected fenced us-east-1 token to be rejected, got valid=%v err=%v", oldCheck.Valid, err)
	}
	newCheck, err := failoverSvc.VerifyFencingToken(ctx, ws, "eu-west-1", liveRes.TargetLease.LeaseToken, liveRes.NewEpoch)
	if err != nil || !newCheck.Valid {
		t.Fatalf("expected active eu-west-1 token to verify, got valid=%v reason=%q err=%v", newCheck.Valid, newCheck.Reason, err)
	}
}

func TestTrainTicket41ServiceTopologyScaleAndConcurrentReads(t *testing.T) {
	ctx := context.Background()
	ws := contracts.WorkspaceID("ws_rcaeval_trainticket")
	svc := app.NewService(nil, kernel.NewInMemoryEventPublisher())

	// Authentic 41-microservice Train Ticket architecture (RCAEval / FudanSELab/train-ticket)
	// distributed across 3 federated clusters.
	services := []svcSpec{
		// Cluster 1: edge / identity / admin (us-east-1) - 13 services
		{"ts-ui-dashboard", "service", "tt-cluster-edge", "us-east-1"},
		{"ts-auth-service", "service", "tt-cluster-edge", "us-east-1"},
		{"ts-user-service", "service", "tt-cluster-edge", "us-east-1"},
		{"ts-verification-code-service", "service", "tt-cluster-edge", "us-east-1"},
		{"ts-contacts-service", "service", "tt-cluster-edge", "us-east-1"},
		{"ts-notification-service", "service", "tt-cluster-edge", "us-east-1"},
		{"ts-security-service", "service", "tt-cluster-edge", "us-east-1"},
		{"ts-assurance-service", "service", "tt-cluster-edge", "us-east-1"},
		{"ts-voucher-service", "service", "tt-cluster-edge", "us-east-1"},
		{"ts-admin-basic-info-service", "service", "tt-cluster-edge", "us-east-1"},
		{"ts-admin-order-service", "service", "tt-cluster-edge", "us-east-1"},
		{"ts-admin-route-service", "service", "tt-cluster-edge", "us-east-1"},
		{"ts-admin-user-service", "service", "tt-cluster-edge", "us-east-1"},

		// Cluster 2: booking / order / payment (eu-west-1) - 12 services
		{"ts-order-service", "service", "tt-cluster-booking", "eu-west-1"},
		{"ts-order-other-service", "service", "tt-cluster-booking", "eu-west-1"},
		{"ts-preserve-service", "service", "tt-cluster-booking", "eu-west-1"},
		{"ts-preserve-other-service", "service", "tt-cluster-booking", "eu-west-1"},
		{"ts-seat-service", "service", "tt-cluster-booking", "eu-west-1"},
		{"ts-ticketinfo-service", "service", "tt-cluster-booking", "eu-west-1"},
		{"ts-payment-service", "service", "tt-cluster-booking", "eu-west-1"},
		{"ts-inside-payment-service", "service", "tt-cluster-booking", "eu-west-1"},
		{"ts-account-service", "service", "tt-cluster-booking", "eu-west-1"},
		{"ts-cancel-service", "service", "tt-cluster-booking", "eu-west-1"},
		{"ts-rebook-service", "service", "tt-cluster-booking", "eu-west-1"},
		{"ts-execute-service", "service", "tt-cluster-booking", "eu-west-1"},

		// Cluster 3: catalog / routing / ancillary (ap-southeast-1) - 16 services
		{"ts-route-service", "service", "tt-cluster-catalog", "ap-southeast-1"},
		{"ts-travel-service", "service", "tt-cluster-catalog", "ap-southeast-1"},
		{"ts-travel2-service", "service", "tt-cluster-catalog", "ap-southeast-1"},
		{"ts-config-service", "service", "tt-cluster-catalog", "ap-southeast-1"},
		{"ts-price-service", "service", "tt-cluster-catalog", "ap-southeast-1"},
		{"ts-basic-service", "service", "tt-cluster-catalog", "ap-southeast-1"},
		{"ts-station-service", "service", "tt-cluster-catalog", "ap-southeast-1"},
		{"ts-train-service", "service", "tt-cluster-catalog", "ap-southeast-1"},
		{"ts-consign-service", "service", "tt-cluster-catalog", "ap-southeast-1"},
		{"ts-consign-price-service", "service", "tt-cluster-catalog", "ap-southeast-1"},
		{"ts-food-service", "service", "tt-cluster-catalog", "ap-southeast-1"},
		{"ts-food-map-service", "service", "tt-cluster-catalog", "ap-southeast-1"},
		{"ts-station-food-service", "service", "tt-cluster-catalog", "ap-southeast-1"},
		{"ts-train-food-service", "service", "tt-cluster-catalog", "ap-southeast-1"},
		{"ts-travel-plan-service", "service", "tt-cluster-catalog", "ap-southeast-1"},
		{"ts-route-plan-service", "service", "tt-cluster-catalog", "ap-southeast-1"},
	}
	if len(services) != 41 {
		t.Fatalf("expected exactly 41 Train Ticket services, got %d", len(services))
	}

	// 62 directed call edges reflecting Train Ticket request paths.
	edges := []edgeSpec{
		// UI & auth entry
		{"ts-ui-dashboard", "calls", "ts-auth-service"},
		{"ts-ui-dashboard", "calls", "ts-user-service"},
		{"ts-ui-dashboard", "calls", "ts-travel-service"},
		{"ts-ui-dashboard", "calls", "ts-travel2-service"},
		{"ts-ui-dashboard", "calls", "ts-preserve-service"},
		{"ts-ui-dashboard", "calls", "ts-preserve-other-service"},
		{"ts-ui-dashboard", "calls", "ts-order-service"},
		{"ts-ui-dashboard", "calls", "ts-order-other-service"},
		{"ts-ui-dashboard", "calls", "ts-cancel-service"},
		{"ts-ui-dashboard", "calls", "ts-rebook-service"},
		{"ts-ui-dashboard", "calls", "ts-execute-service"},
		{"ts-ui-dashboard", "calls", "ts-inside-payment-service"},
		{"ts-ui-dashboard", "calls", "ts-food-service"},
		{"ts-ui-dashboard", "calls", "ts-travel-plan-service"},
		{"ts-auth-service", "calls", "ts-verification-code-service"},
		{"ts-user-service", "calls", "ts-auth-service"},
		// Admin fan-out
		{"ts-admin-order-service", "calls", "ts-order-service"},
		{"ts-admin-order-service", "calls", "ts-order-other-service"},
		{"ts-admin-user-service", "calls", "ts-user-service"},
		{"ts-admin-route-service", "calls", "ts-route-service"},
		{"ts-admin-basic-info-service", "calls", "ts-station-service"},
		{"ts-admin-basic-info-service", "calls", "ts-train-service"},
		{"ts-admin-basic-info-service", "calls", "ts-price-service"},
		{"ts-admin-basic-info-service", "calls", "ts-config-service"},
		{"ts-admin-basic-info-service", "calls", "ts-contacts-service"},
		// Preserve high-speed & regular flows
		{"ts-preserve-service", "calls", "ts-security-service"},
		{"ts-preserve-service", "calls", "ts-contacts-service"},
		{"ts-preserve-service", "calls", "ts-travel-service"},
		{"ts-preserve-service", "calls", "ts-seat-service"},
		{"ts-preserve-service", "calls", "ts-order-service"},
		{"ts-preserve-service", "calls", "ts-assurance-service"},
		{"ts-preserve-service", "calls", "ts-food-service"},
		{"ts-preserve-service", "calls", "ts-consign-service"},
		{"ts-preserve-service", "calls", "ts-notification-service"},
		{"ts-preserve-other-service", "calls", "ts-security-service"},
		{"ts-preserve-other-service", "calls", "ts-travel2-service"},
		{"ts-preserve-other-service", "calls", "ts-seat-service"},
		{"ts-preserve-other-service", "calls", "ts-order-other-service"},
		// Order, payment, cancel, rebook, execute
		{"ts-order-service", "calls", "ts-station-service"},
		{"ts-order-other-service", "calls", "ts-station-service"},
		{"ts-inside-payment-service", "calls", "ts-order-service"},
		{"ts-inside-payment-service", "calls", "ts-order-other-service"},
		{"ts-inside-payment-service", "calls", "ts-payment-service"},
		{"ts-inside-payment-service", "calls", "ts-account-service"},
		{"ts-payment-service", "calls", "ts-account-service"},
		{"ts-cancel-service", "calls", "ts-order-service"},
		{"ts-cancel-service", "calls", "ts-order-other-service"},
		{"ts-cancel-service", "calls", "ts-inside-payment-service"},
		{"ts-cancel-service", "calls", "ts-notification-service"},
		{"ts-rebook-service", "calls", "ts-order-service"},
		{"ts-rebook-service", "calls", "ts-seat-service"},
		{"ts-rebook-service", "calls", "ts-inside-payment-service"},
		{"ts-execute-service", "calls", "ts-order-service"},
		{"ts-execute-service", "calls", "ts-order-other-service"},
		// Travel, planning, catalog, food, consign
		{"ts-travel-service", "calls", "ts-basic-service"},
		{"ts-travel-service", "calls", "ts-seat-service"},
		{"ts-travel-service", "calls", "ts-route-service"},
		{"ts-travel-service", "calls", "ts-train-service"},
		{"ts-travel2-service", "calls", "ts-basic-service"},
		{"ts-travel2-service", "calls", "ts-route-service"},
		{"ts-travel-plan-service", "calls", "ts-route-plan-service"},
		{"ts-route-plan-service", "calls", "ts-travel-service"},
		{"ts-route-plan-service", "calls", "ts-travel2-service"},
		{"ts-basic-service", "calls", "ts-station-service"},
		{"ts-basic-service", "calls", "ts-train-service"},
		{"ts-basic-service", "calls", "ts-price-service"},
		{"ts-basic-service", "calls", "ts-route-service"},
		{"ts-ticketinfo-service", "calls", "ts-basic-service"},
		{"ts-seat-service", "calls", "ts-config-service"},
		{"ts-seat-service", "calls", "ts-order-service"},
		{"ts-food-service", "calls", "ts-food-map-service"},
		{"ts-food-service", "calls", "ts-station-food-service"},
		{"ts-food-service", "calls", "ts-train-food-service"},
		{"ts-consign-service", "calls", "ts-consign-price-service"},
		{"ts-voucher-service", "calls", "ts-order-service"},
	}

	for _, s := range services {
		if _, err := svc.UpsertNode(ctx, app.UpsertNodeInput{
			WorkspaceID: ws,
			URN:         svcURN("trainticket", s.name),
			EntityKind:  s.kind,
			Name:        s.name,
			ClusterID:   s.clusterID,
			Region:      s.region,
			Labels:      map[string]string{"benchmark": "rcaeval-train-ticket"},
		}); err != nil {
			t.Fatalf("UpsertNode %s failed: %v", s.name, err)
		}
	}
	for _, e := range edges {
		if _, err := svc.UpsertEdge(ctx, app.UpsertEdgeInput{
			WorkspaceID:  ws,
			SourceWS:     ws,
			SourceURN:    svcURN("trainticket", e.src),
			RelationType: e.rel,
			TargetWS:     ws,
			TargetURN:    svcURN("trainticket", e.dst),
		}); err != nil {
			t.Fatalf("UpsertEdge %s->%s failed: %v", e.src, e.dst, err)
		}
	}

	nodes, storedEdges, err := svc.ListGraph(ctx, ws)
	if err != nil {
		t.Fatalf("ListGraph failed: %v", err)
	}
	if len(nodes) != 41 {
		t.Fatalf("expected 41 nodes in Train Ticket graph, got %d", len(nodes))
	}
	if len(storedEdges) != len(edges) {
		t.Fatalf("expected %d edges in Train Ticket graph, got %d", len(edges), len(storedEdges))
	}

	clusters, err := svc.ListClusters(ctx, ws)
	if err != nil {
		t.Fatalf("ListClusters failed: %v", err)
	}
	if len(clusters) != 3 {
		t.Fatalf("expected 3 federated clusters, got %d: %+v", len(clusters), clusters)
	}
	sumNodes := 0
	for _, c := range clusters {
		sumNodes += c.NodeCount
	}
	if sumNodes != 41 {
		t.Fatalf("expected cluster node counts to sum to 41, got %d", sumNodes)
	}

	orderURN := svcURN("trainticket", "ts-order-service")
	start := time.Now()
	fed, err := svc.GetFederatedBlastRadius(ctx, ws, orderURN, 3)
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("GetFederatedBlastRadius failed: %v", err)
	}
	if elapsed >= 50*time.Millisecond {
		t.Fatalf("GetFederatedBlastRadius from ts-order-service took %s, want < 50ms", elapsed)
	}
	wantClusters := []string{"tt-cluster-booking", "tt-cluster-catalog", "tt-cluster-edge"}
	if !reflect.DeepEqual(fed.AffectedClusters, wantClusters) {
		t.Fatalf("expected all 3 clusters in blast radius, got %v", fed.AffectedClusters)
	}
	if len(fed.CrossClusterHops) == 0 {
		t.Fatal("expected non-empty cross-cluster hops from ts-order-service")
	}
	if len(fed.ImpactedEntities) < 15 {
		t.Fatalf("expected substantial multi-cluster blast radius from ts-order-service, got %d entities", len(fed.ImpactedEntities))
	}

	// 8 concurrent reader/writer goroutines (6 readers + 2 writers) under -race.
	var wg sync.WaitGroup
	errCh := make(chan error, 8)
	for r := 0; r < 6; r++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; i < 40; i++ {
				switch (id + i) % 4 {
				case 0:
					ns, _, err := svc.ListGraph(ctx, ws)
					if err != nil || len(ns) != 41 {
						errCh <- fmt.Errorf("reader %d ListGraph: len=%d err=%v", id, len(ns), err)
						return
					}
				case 1:
					br, err := svc.GetNeighbors(ctx, ws, orderURN, 2)
					if err != nil || len(br.Nodes) == 0 {
						errCh <- fmt.Errorf("reader %d GetNeighbors: len=%d err=%v", id, len(br.Nodes), err)
						return
					}
				case 2:
					fbr, err := svc.GetFederatedBlastRadius(ctx, ws, orderURN, 3)
					if err != nil || len(fbr.AffectedClusters) != 3 {
						errCh <- fmt.Errorf("reader %d GetFederatedBlastRadius: clusters=%v err=%v", id, fbr.AffectedClusters, err)
						return
					}
				case 3:
					cs, err := svc.ListClusters(ctx, ws)
					if err != nil || len(cs) != 3 {
						errCh <- fmt.Errorf("reader %d ListClusters: len=%d err=%v", id, len(cs), err)
						return
					}
				}
			}
		}(r)
	}
	for w := 0; w < 2; w++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			target := services[id%len(services)]
			for i := 0; i < 20; i++ {
				if _, err := svc.UpsertNode(ctx, app.UpsertNodeInput{
					WorkspaceID: ws,
					URN:         svcURN("trainticket", target.name),
					EntityKind:  target.kind,
					Name:        target.name,
					ClusterID:   target.clusterID,
					Region:      target.region,
					Labels: map[string]string{
						"benchmark": "rcaeval-train-ticket",
						"writer":    fmt.Sprintf("w%d-%d", id, i),
					},
				}); err != nil {
					errCh <- fmt.Errorf("writer %d UpsertNode iter %d: %w", id, i, err)
					return
				}
				if _, err := svc.UpsertEdge(ctx, app.UpsertEdgeInput{
					WorkspaceID:  ws,
					SourceWS:     ws,
					SourceURN:    svcURN("trainticket", "ts-ui-dashboard"),
					RelationType: "calls",
					TargetWS:     ws,
					TargetURN:    svcURN("trainticket", "ts-order-service"),
				}); err != nil {
					errCh <- fmt.Errorf("writer %d UpsertEdge iter %d: %w", id, i, err)
					return
				}
			}
		}(w)
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatal(err)
	}
}
