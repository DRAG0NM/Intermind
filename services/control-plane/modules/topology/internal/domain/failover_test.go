package domain_test

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/DRAG0NM/Intermind/services/control-plane/modules/topology/internal/domain"
	"github.com/DRAG0NM/Intermind/services/control-plane/pkg/contracts"
)

func TestRegionHealthStateAndClampLeaseTTL(t *testing.T) {
	if got := domain.LeaseTokenFingerprint("   "); got != "" {
		t.Fatalf("expected empty fingerprint for blank token, got %q", got)
	}
	fp := domain.LeaseTokenFingerprint("tok-secret-123")
	if len(fp) != 12 || fp != domain.LeaseTokenFingerprint("  tok-secret-123  ") {
		t.Fatalf("expected deterministic 12-char trimmed fingerprint, got %q", fp)
	}

	for _, raw := range []string{"active", "DEGRADED", " draining ", "fenced"} {
		st, err := domain.ParseRegionHealthState(raw)
		if err != nil || !st.IsValid() {
			t.Fatalf("expected %q to parse validly, got %q err=%v", raw, st, err)
		}
	}
	if _, err := domain.ParseRegionHealthState("offline"); err == nil {
		t.Fatal("expected error for invalid region health state")
	}

	if _, err := domain.ClampLeaseTTL(0); err == nil {
		t.Fatal("expected error for zero TTL")
	}
	if _, err := domain.ClampLeaseTTL(-time.Second); err == nil {
		t.Fatal("expected error for negative TTL")
	}
	if got, err := domain.ClampLeaseTTL(time.Second); err != nil || got != domain.MinLeaseTTL {
		t.Fatalf("expected clamp to MinLeaseTTL %s, got %s err=%v", domain.MinLeaseTTL, got, err)
	}
	if got, err := domain.ClampLeaseTTL(45 * time.Second); err != nil || got != 45*time.Second {
		t.Fatalf("expected 45s unchanged, got %s err=%v", got, err)
	}
	if got, err := domain.ClampLeaseTTL(time.Hour); err != nil || got != domain.MaxLeaseTTL {
		t.Fatalf("expected clamp to MaxLeaseTTL %s, got %s err=%v", domain.MaxLeaseTTL, got, err)
	}
}

func TestAcquireAndTriggerFailoverValidation(t *testing.T) {
	ws := contracts.WorkspaceID("ws_topo_01")

	acq, err := (domain.AcquireLeaseRequest{
		WorkspaceID:      ws,
		Region:           "  us-east-1 ",
		LeaderInstanceID: "  cp-1 ",
		TTL:              time.Second,
		LeaseToken:       "  tok-1 ",
	}).ValidateAndNormalize()
	if err != nil {
		t.Fatalf("AcquireLeaseRequest unexpected error: %v", err)
	}
	if acq.Region != "us-east-1" || acq.LeaderInstanceID != "cp-1" || acq.TTL != domain.MinLeaseTTL || acq.LeaseToken != "tok-1" {
		t.Fatalf("unexpected normalized AcquireLeaseRequest: %+v", acq)
	}
	if _, err := (domain.AcquireLeaseRequest{WorkspaceID: "", Region: "us-east-1", LeaderInstanceID: "cp-1", TTL: time.Minute}).ValidateAndNormalize(); err == nil {
		t.Fatal("expected error for empty workspace_id")
	}
	if _, err := (domain.AcquireLeaseRequest{WorkspaceID: ws, Region: "us east", LeaderInstanceID: "cp-1", TTL: time.Minute}).ValidateAndNormalize(); err == nil {
		t.Fatal("expected error for whitespace in region")
	}
	if _, err := (domain.AcquireLeaseRequest{WorkspaceID: ws, Region: strings.Repeat("r", 129), LeaderInstanceID: "cp-1", TTL: time.Minute}).ValidateAndNormalize(); err == nil {
		t.Fatal("expected error for oversized region name")
	}
	if _, err := (domain.AcquireLeaseRequest{WorkspaceID: ws, Region: "us-east-1", LeaderInstanceID: "cp 1", TTL: time.Minute}).ValidateAndNormalize(); err == nil {
		t.Fatal("expected error for whitespace in leader_instance_id")
	}

	// TriggerFailoverRequest: dry-run auto-fills target instance and default TTL.
	trig, err := (domain.TriggerFailoverRequest{
		WorkspaceID:  ws,
		SourceRegion: "us-east-1",
		TargetRegion: "us-west-2",
		DryRun:       true,
		Reason:       "  planned drill ",
	}).ValidateAndNormalize()
	if err != nil {
		t.Fatalf("TriggerFailoverRequest unexpected error: %v", err)
	}
	if trig.TargetInstanceID != "dry-run-standby" || trig.TTL != domain.DefaultLeaseTTL || trig.Reason != "planned drill" {
		t.Fatalf("unexpected normalized TriggerFailoverRequest: %+v", trig)
	}
	// Same source and target must fail with ErrInvalidFailoverTarget.
	_, err = (domain.TriggerFailoverRequest{
		WorkspaceID:      ws,
		SourceRegion:     "us-east-1",
		TargetRegion:     "us-east-1",
		TargetInstanceID: "cp-2",
	}).ValidateAndNormalize()
	if !errors.Is(err, domain.ErrInvalidFailoverTarget) {
		t.Fatalf("expected ErrInvalidFailoverTarget, got %v", err)
	}
	// Negative expected epoch rejected.
	if _, err := (domain.TriggerFailoverRequest{
		WorkspaceID:      ws,
		SourceRegion:     "us-east-1",
		TargetRegion:     "us-west-2",
		TargetInstanceID: "cp-2",
		ExpectedEpoch:    -1,
	}).ValidateAndNormalize(); err == nil {
		t.Fatal("expected error for negative expected_epoch")
	}
	// Non-dry-run requires explicit target_instance_id.
	if _, err := (domain.TriggerFailoverRequest{
		WorkspaceID:  ws,
		SourceRegion: "us-east-1",
		TargetRegion: "us-west-2",
		DryRun:       false,
	}).ValidateAndNormalize(); err == nil {
		t.Fatal("expected error for empty target_instance_id on live failover")
	}
}

func TestVerifyLeaseFencingAndEpochAndFingerprint(t *testing.T) {
	ws := contracts.WorkspaceID("ws_topo_01")
	now := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)
	lease := &domain.RegionLease{
		WorkspaceID:      ws,
		Region:           "us-east-1",
		LeaderInstanceID: "cp-1",
		LeaseToken:       "tok-abc",
		Epoch:            5,
		HealthState:      domain.RegionHealthActive,
		AcquiredAt:       now.Add(-time.Minute),
		ExpiresAt:        now.Add(time.Minute),
	}
	if err := lease.Validate(); err != nil {
		t.Fatalf("expected valid lease, got %v", err)
	}
	if lease.IsExpired(now) {
		t.Fatal("expected active lease not to be expired")
	}
	if !lease.CanTakeOver("cp-1", now) || lease.CanTakeOver("cp-2", now) {
		t.Fatal("unexpected CanTakeOver result for active non-expired lease")
	}
	if !lease.CanTakeOver("cp-2", now.Add(time.Minute)) {
		t.Fatal("expected takeover allowed when lease expires at exact ExpiresAt")
	}
	if !lease.MatchesToken("tok-abc") || lease.MatchesToken("tok-xyz") || lease.MatchesToken("") {
		t.Fatal("unexpected MatchesToken behavior")
	}

	okRes := domain.VerifyLeaseFencing(ws, "us-east-1", lease, "tok-abc", 5, now)
	if !okRes.Valid || okRes.Reason != "ok" || okRes.PresentedToken != domain.LeaseTokenFingerprint("tok-abc") {
		t.Fatalf("expected valid fencing result, got %+v", okRes)
	}
	if res := domain.VerifyLeaseFencing(ws, "us-east-1", lease, "tok-abc", 0, now); res.Valid {
		t.Fatalf("expected invalid result for minEpoch=0, got %+v", res)
	}
	if res := domain.VerifyLeaseFencing(ws, "us-east-1", nil, "tok-abc", 1, now); res.Valid {
		t.Fatalf("expected invalid result for nil lease, got %+v", res)
	}
	if res := domain.VerifyLeaseFencing(ws, "us-east-1", lease, "tok-wrong", 1, now); res.Valid {
		t.Fatalf("expected invalid result for wrong token, got %+v", res)
	}
	if res := domain.VerifyLeaseFencing(ws, "us-east-1", lease, "tok-abc", 6, now); res.Valid {
		t.Fatalf("expected invalid result for epoch below minEpoch, got %+v", res)
	}
	if res := domain.VerifyLeaseFencing(ws, "us-east-1", lease, "tok-abc", 1, now.Add(time.Minute)); res.Valid {
		t.Fatalf("expected invalid result for expired lease, got %+v", res)
	}
	fenced := *lease
	fenced.HealthState = domain.RegionHealthFenced
	if res := domain.VerifyLeaseFencing(ws, "us-east-1", &fenced, "tok-abc", 1, now); res.Valid {
		t.Fatalf("expected invalid result for fenced lease, got %+v", res)
	}
	if !fenced.CanTakeOver("cp-2", now) {
		t.Fatal("expected takeover allowed when source lease is fenced")
	}

	if got := domain.NextFailoverEpoch(0, 0); got != 2 {
		t.Fatalf("expected NextFailoverEpoch(0,0)==2, got %d", got)
	}
	if got := domain.NextFailoverEpoch(7, 3); got != 8 {
		t.Fatalf("expected NextFailoverEpoch(7,3)==8, got %d", got)
	}
	if got := domain.NextFailoverEpoch(3, 9); got != 10 {
		t.Fatalf("expected NextFailoverEpoch(3,9)==10, got %d", got)
	}

	r1 := domain.TriggerFailoverRequest{
		WorkspaceID:      ws,
		SourceRegion:     "us-east-1",
		TargetRegion:     "us-west-2",
		TargetInstanceID: "cp-2",
		ExpectedEpoch:    5,
		ForceFence:       false,
	}
	r2 := r1
	r2.ForceFence = true
	if domain.FailoverRequestFingerprint(r1) != domain.FailoverRequestFingerprint(r1) {
		t.Fatal("expected deterministic FailoverRequestFingerprint")
	}
	if domain.FailoverRequestFingerprint(r1) == domain.FailoverRequestFingerprint(r2) {
		t.Fatal("expected ForceFence change to alter FailoverRequestFingerprint")
	}
}

func TestBuildFailoverReroutePlanAndTopologyGraph(t *testing.T) {
	ws := contracts.WorkspaceID("ws_topo_01")
	now := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)

	svcNode, err := domain.NewTopologyNode("n1", ws, "urn:k8s:prod/svc/api", "service", "api", 0, map[string]string{"tier": "web"}, map[string]any{"replicas": 3}, now)
	if err != nil {
		t.Fatalf("NewTopologyNode svc failed: %v", err)
	}
	svcNode = svcNode.WithCluster("cluster-b", "us-east-1")

	dbNode, err := domain.NewTopologyNode("n2", ws, "urn:db:prod/pg/orders", "database", "orders-db", 2, nil, nil, now)
	if err != nil {
		t.Fatalf("NewTopologyNode db failed: %v", err)
	}
	dbNode = dbNode.WithCluster("cluster-a", "") // empty region defaults to us-east-1

	westNode, err := domain.NewTopologyNode("n3", ws, "urn:k8s:west/svc/edge", "service", "edge", 1, nil, nil, now)
	if err != nil {
		t.Fatalf("NewTopologyNode west failed: %v", err)
	}
	westNode = westNode.WithCluster("cluster-c", "us-west-2")

	// Cross-workspace edge must be rejected.
	if _, err := domain.NewTopologyEdge("e-bad", ws, ws, svcNode.URN, "calls", "other_ws", dbNode.URN, now); err == nil {
		t.Fatal("expected cross-workspace edge error")
	}
	edge1, err := domain.NewTopologyEdge("e1", ws, ws, svcNode.URN, "reads_from", ws, dbNode.URN, now)
	if err != nil {
		t.Fatalf("NewTopologyEdge e1 failed: %v", err)
	}
	edge2, err := domain.NewTopologyEdge("e2", ws, ws, westNode.URN, "calls", ws, svcNode.URN, now)
	if err != nil {
		t.Fatalf("NewTopologyEdge e2 failed: %v", err)
	}

	clusters, targets := domain.BuildFailoverReroutePlan([]domain.TopologyNode{svcNode, westNode, dbNode}, "us-east-1", "us-west-2")
	if len(clusters) != 2 || clusters[0] != "cluster-a" || clusters[1] != "cluster-b" {
		t.Fatalf("unexpected impacted clusters: %v", clusters)
	}
	if len(targets) != 2 {
		t.Fatalf("expected 2 reroute targets, got %+v", targets)
	}
	if targets[0].URN != dbNode.URN || targets[0].Action != "promote_replica_and_reroute" {
		t.Fatalf("expected sorted db target with promote_replica_and_reroute, got %+v", targets[0])
	}
	if targets[1].URN != svcNode.URN || targets[1].Action != "reroute_traffic" {
		t.Fatalf("expected sorted svc target with reroute_traffic, got %+v", targets[1])
	}
	urns := domain.RerouteServiceURNs(targets)
	if len(urns) != 2 || urns[0] != dbNode.URN || urns[1] != svcNode.URN {
		t.Fatalf("unexpected RerouteServiceURNs: %v", urns)
	}

	// K-hop clamping and federated blast radius.
	if got := domain.ClampMaxHops(0); got != domain.DefaultMaxHops {
		t.Fatalf("expected DefaultMaxHops, got %d", got)
	}
	if got := domain.ClampMaxHops(99); got != domain.MaxAllowedHops {
		t.Fatalf("expected MaxAllowedHops, got %d", got)
	}
	nodes := []domain.TopologyNode{svcNode, dbNode, westNode}
	edges := []domain.TopologyEdge{edge1, edge2}

	khop := domain.ComputeKHopNeighbors(nodes, edges, dbNode.URN, 1)
	if len(khop.Nodes) != 2 || len(khop.Edges) != 1 {
		t.Fatalf("expected 1-hop neighborhood of 2 nodes / 1 edge, got nodes=%d edges=%d", len(khop.Nodes), len(khop.Edges))
	}

	summaries := domain.SummarizeClusters(nodes)
	if len(summaries) != 3 || summaries[0].ClusterID != "cluster-a" {
		t.Fatalf("unexpected cluster summaries: %+v", summaries)
	}

	adj := map[string][]domain.TopologyEdge{
		svcNode.URN:  {edge1, edge2},
		dbNode.URN:   {edge1},
		westNode.URN: {edge2},
	}
	byURN := map[string]domain.TopologyNode{
		svcNode.URN:  svcNode,
		dbNode.URN:   dbNode,
		westNode.URN: westNode,
	}
	fed := domain.ComputeFederatedBlastRadius(
		westNode.URN,
		2,
		func(urn string) (domain.TopologyNode, bool) { n, ok := byURN[urn]; return n, ok },
		func(urn string) []domain.TopologyEdge { return adj[urn] },
	)
	if len(fed.AffectedClusters) != 3 || len(fed.CrossClusterHops) != 2 || len(fed.ImpactedEntities) != 3 {
		t.Fatalf("unexpected federated blast radius: %+v", fed)
	}
}
