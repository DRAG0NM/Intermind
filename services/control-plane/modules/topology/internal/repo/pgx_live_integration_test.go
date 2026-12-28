package repo

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/DRAG0NM/Intermind/services/control-plane/kernel"
	"github.com/DRAG0NM/Intermind/services/control-plane/modules/topology/internal/domain"
	"github.com/DRAG0NM/Intermind/services/control-plane/pkg/contracts"
	"github.com/jackc/pgx/v5/pgxpool"
)

const envTestCPPGURL = "INTERMIND_TEST_CP_PG_URL"

func testUUID(t *testing.T) string {
	t.Helper()
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		t.Fatalf("rand.Read: %v", err)
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	h := hex.EncodeToString(b[:])
	return fmt.Sprintf("%s-%s-%s-%s-%s", h[0:8], h[8:12], h[12:16], h[16:20], h[20:32])
}

func openLiveCPPool(t *testing.T) *pgxpool.Pool {
	t.Helper()
	dsn := strings.TrimSpace(os.Getenv(envTestCPPGURL))
	if dsn == "" {
		t.Skipf("skipping live PostgreSQL 17 integration test (%s is unset)", envTestCPPGURL)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	pool, err := kernel.OpenPGPool(ctx, dsn)
	if err != nil {
		t.Fatalf("connect live control-plane PG17 (%s): %v", envTestCPPGURL, err)
	}
	t.Cleanup(pool.Close)
	return pool
}

func cleanupWorkspaceRows(t *testing.T, pool *pgxpool.Pool, ws contracts.WorkspaceID, tables ...string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Logf("cleanup begin failed for ws %s: %v", ws, err)
		return
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, sqlSetLocalWorkspace, ws.String()); err != nil {
		t.Logf("cleanup set_config failed for ws %s: %v", ws, err)
		return
	}
	for _, tbl := range tables {
		if _, err := tx.Exec(ctx, "DELETE FROM "+tbl+" WHERE workspace_id = $1::uuid", ws.String()); err != nil {
			t.Logf("cleanup delete %s failed for ws %s: %v", tbl, ws, err)
		}
	}
	if err := tx.Commit(ctx); err != nil {
		t.Logf("cleanup commit failed for ws %s: %v", ws, err)
	}
}

func TestPGXLiveTopologyRepoFederatedPersistenceAndRLSIsolation(t *testing.T) {
	pool := openLiveCPPool(t)
	topoRepo := NewPGXRepository(pool)

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	wsA := contracts.WorkspaceID(testUUID(t))
	wsB := contracts.WorkspaceID(testUUID(t))
	t.Cleanup(func() {
		cleanupWorkspaceRows(t, pool, wsA, "cp.topology_edges", "cp.topology_nodes", "cp.outbox_events", "cp.outbox_pending_workspaces")
		cleanupWorkspaceRows(t, pool, wsB, "cp.topology_edges", "cp.topology_nodes", "cp.outbox_events", "cp.outbox_pending_workspaces")
	})

	now := time.Now().UTC()

	nodeA1, err := domain.NewTopologyNode(
		testUUID(t), wsA, "urn:k8s:prod-us-east/svc/gateway", "service", "gateway", 1,
		map[string]string{"tier": "edge"}, map[string]any{"replicas": 3}, now,
	)
	if err != nil {
		t.Fatal(err)
	}
	nodeA1 = nodeA1.WithCluster("prod-us-east", "us-east-1")

	nodeA2, err := domain.NewTopologyNode(
		testUUID(t), wsA, "urn:k8s:prod-eu-west/db/orders", "database", "orders", 1,
		map[string]string{"tier": "data"}, map[string]any{"engine": "pg17"}, now,
	)
	if err != nil {
		t.Fatal(err)
	}
	nodeA2 = nodeA2.WithCluster("prod-eu-west", "eu-west-1")

	nodeB1, err := domain.NewTopologyNode(
		testUUID(t), wsB, "urn:k8s:tenant-b/svc/billing", "service", "billing", 1,
		nil, nil, now,
	)
	if err != nil {
		t.Fatal(err)
	}
	nodeB1 = nodeB1.WithCluster("tenant-b-ap", "ap-southeast-1")

	for _, n := range []domain.TopologyNode{nodeA1, nodeA2, nodeB1} {
		rec := kernel.OutboxRecord{
			ID:           testUUID(t),
			WorkspaceID:  n.WorkspaceID,
			EventType:    "topology.entity.upserted.v1",
			Subject:      fmt.Sprintf("intermind.v1.%s.topology.entity_upserted", n.WorkspaceID),
			AggregateURN: n.URN,
			Payload:      json.RawMessage(`{"source":"live_integration_test"}`),
			CreatedAt:    now,
			NextRetryAt:  now,
		}
		if err := topoRepo.UpsertNodeWithOutbox(ctx, n, rec); err != nil {
			t.Fatalf("UpsertNodeWithOutbox(%s) failed: %v", n.URN, err)
		}
	}

	edgeA, err := domain.NewTopologyEdge(
		testUUID(t), wsA, wsA, nodeA1.URN, "reads", wsA, nodeA2.URN, now,
	)
	if err != nil {
		t.Fatal(err)
	}
	if err := topoRepo.UpsertEdgeWithOutbox(ctx, edgeA, kernel.OutboxRecord{
		ID:           testUUID(t),
		WorkspaceID:  wsA,
		EventType:    "topology.relation.changed.v1",
		Subject:      fmt.Sprintf("intermind.v1.%s.topology.relation_changed", wsA),
		AggregateURN: edgeA.SourceURN,
		Payload:      json.RawMessage(`{"source":"live_integration_test"}`),
		CreatedAt:    now,
		NextRetryAt:  now,
	}); err != nil {
		t.Fatalf("UpsertEdgeWithOutbox failed: %v", err)
	}

	// Verify UpsertNodeWithOutbox / UpsertEdgeWithOutbox populated cp.outbox_pending_workspaces atomically.
	for _, ws := range []contracts.WorkspaceID{wsA, wsB} {
		var pendingCount int
		if err := pool.QueryRow(ctx, `SELECT COUNT(*) FROM cp.outbox_pending_workspaces WHERE workspace_id = $1::uuid`, ws.String()).Scan(&pendingCount); err != nil {
			t.Fatalf("query cp.outbox_pending_workspaces for ws %s failed: %v", ws, err)
		}
		if pendingCount != 1 {
			t.Fatalf("expected 1 row in cp.outbox_pending_workspaces for ws %s, got %d", ws, pendingCount)
		}
	}

	// Verify workspace A persistence, federated cluster summaries, and cross-cluster blast radius.
	gotA1, err := topoRepo.GetNodeByURN(ctx, wsA, nodeA1.URN)
	if err != nil {
		t.Fatalf("GetNodeByURN(wsA) failed: %v", err)
	}
	if gotA1.ClusterID != "prod-us-east" || gotA1.Region != "us-east-1" {
		t.Fatalf("unexpected cluster/region persisted: %+v", gotA1)
	}

	nodesA, edgesA, err := topoRepo.ListGraph(ctx, wsA)
	if err != nil {
		t.Fatalf("ListGraph(wsA) failed: %v", err)
	}
	if len(nodesA) != 2 || len(edgesA) != 1 {
		t.Fatalf("expected 2 nodes and 1 edge in wsA, got %d nodes / %d edges", len(nodesA), len(edgesA))
	}

	clustersA, err := topoRepo.ListClusters(ctx, wsA)
	if err != nil {
		t.Fatalf("ListClusters(wsA) failed: %v", err)
	}
	if len(clustersA) != 2 || clustersA[0].ClusterID != "prod-eu-west" || clustersA[1].ClusterID != "prod-us-east" {
		t.Fatalf("unexpected wsA federated clusters: %+v", clustersA)
	}

	blastA, err := topoRepo.GetFederatedBlastRadius(ctx, wsA, nodeA1.URN, 2)
	if err != nil {
		t.Fatalf("GetFederatedBlastRadius(wsA) failed: %v", err)
	}
	if len(blastA.AffectedClusters) != 2 || len(blastA.CrossClusterHops) != 1 {
		t.Fatalf("unexpected federated blast radius: %+v", blastA)
	}

	// Verify strict RLS cross-workspace isolation: wsB cannot see wsA's nodes, edges, or clusters.
	if _, err := topoRepo.GetNodeByURN(ctx, wsB, nodeA1.URN); !errors.Is(err, domain.ErrNodeNotFound) {
		t.Fatalf("RLS leak! expected ErrNodeNotFound reading wsA node from wsB, got %v", err)
	}
	nodesB, edgesB, err := topoRepo.ListGraph(ctx, wsB)
	if err != nil {
		t.Fatalf("ListGraph(wsB) failed: %v", err)
	}
	if len(nodesB) != 1 || nodesB[0].URN != nodeB1.URN || len(edgesB) != 0 {
		t.Fatalf("RLS leak in ListGraph(wsB): nodes=%+v edges=%+v", nodesB, edgesB)
	}
	clustersB, err := topoRepo.ListClusters(ctx, wsB)
	if err != nil {
		t.Fatalf("ListClusters(wsB) failed: %v", err)
	}
	if len(clustersB) != 1 || clustersB[0].ClusterID != "tenant-b-ap" {
		t.Fatalf("RLS leak in ListClusters(wsB): %+v", clustersB)
	}
}

func TestPGXLiveFailoverRepoLeaseElectionFencingMonotonicEpochAndRLS(t *testing.T) {
	pool := openLiveCPPool(t)
	failoverRepo := NewPGXFailoverRepository(pool)

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	wsA := contracts.WorkspaceID(testUUID(t))
	wsB := contracts.WorkspaceID(testUUID(t))
	t.Cleanup(func() {
		cleanupWorkspaceRows(t, pool, wsA, "cp.region_leases")
		cleanupWorkspaceRows(t, pool, wsB, "cp.region_leases")
	})

	// 1. Atomic lease acquisition in wsA.
	leaseA1, err := failoverRepo.AcquireLease(ctx, domain.AcquireLeaseRequest{
		WorkspaceID:      wsA,
		Region:           "us-east-1",
		LeaderInstanceID: "cp-us-1",
		TTL:              45 * time.Second,
	})
	if err != nil {
		t.Fatalf("AcquireLease(wsA, us-east-1) failed: %v", err)
	}
	if leaseA1.Epoch != 1 || leaseA1.HealthState != domain.RegionHealthActive || leaseA1.LeaseToken == "" {
		t.Fatalf("unexpected initial lease: %+v", leaseA1)
	}

	// 2. Competing instance in wsA MUST be rejected with ErrLeaseHeldByOther.
	if _, err := failoverRepo.AcquireLease(ctx, domain.AcquireLeaseRequest{
		WorkspaceID:      wsA,
		Region:           "us-east-1",
		LeaderInstanceID: "cp-us-2",
		TTL:              45 * time.Second,
	}); !errors.Is(err, domain.ErrLeaseHeldByOther) {
		t.Fatalf("expected ErrLeaseHeldByOther for competing instance, got %v", err)
	}

	// 3. Same leader renewing with valid proof token keeps epoch 1 and lease token.
	renewedA1, err := failoverRepo.AcquireLease(ctx, domain.AcquireLeaseRequest{
		WorkspaceID:      wsA,
		Region:           "us-east-1",
		LeaderInstanceID: "cp-us-1",
		TTL:              60 * time.Second,
		LeaseToken:       leaseA1.LeaseToken,
	})
	if err != nil {
		t.Fatalf("renew AcquireLease failed: %v", err)
	}
	if renewedA1.Epoch != 1 || renewedA1.LeaseToken != leaseA1.LeaseToken {
		t.Fatalf("expected same epoch/token on renew, got %+v", renewedA1)
	}

	// 4. Valid fencing token passes; bogus token & higher minEpoch fail.
	vOK, err := failoverRepo.VerifyFencingToken(ctx, wsA, "us-east-1", leaseA1.LeaseToken, 1)
	if err != nil || !vOK.Valid {
		t.Fatalf("expected valid fencing verification, got %+v err=%v", vOK, err)
	}
	vBad, err := failoverRepo.VerifyFencingToken(ctx, wsA, "us-east-1", "ftok_forged", 1)
	if err != nil || vBad.Valid {
		t.Fatalf("expected forged token rejection, got %+v err=%v", vBad, err)
	}

	// 5. Execute failover us-east-1 -> eu-west-1: fences us-east-1, promotes eu-west-1 with epoch 2 & failover_count 1.
	srcLease, dstLease, err := failoverRepo.ExecuteFailover(ctx, domain.TriggerFailoverRequest{
		WorkspaceID:      wsA,
		SourceRegion:     "us-east-1",
		TargetRegion:     "eu-west-1",
		TargetInstanceID: "cp-eu-1",
		TTL:              45 * time.Second,
		ExpectedEpoch:    leaseA1.Epoch,
		LeaseToken:       leaseA1.LeaseToken,
	}, "")
	if err != nil {
		t.Fatalf("ExecuteFailover failed: %v", err)
	}
	if srcLease.HealthState != domain.RegionHealthFenced {
		t.Fatalf("expected source region fenced, got %+v", srcLease)
	}
	if dstLease.HealthState != domain.RegionHealthActive || dstLease.Epoch != 2 || dstLease.FailoverCount != 1 {
		t.Fatalf("expected promoted target at epoch 2 failover_count 1, got %+v", dstLease)
	}

	// 6. Stale leader token from us-east-1 is rejected after fencing.
	vStale, err := failoverRepo.VerifyFencingToken(ctx, wsA, "us-east-1", leaseA1.LeaseToken, 1)
	if err != nil || vStale.Valid || vStale.HealthState != domain.RegionHealthFenced {
		t.Fatalf("expected stale fenced token rejected, got %+v err=%v", vStale, err)
	}

	// 7. Re-acquiring fenced us-east-1 succeeds with strictly higher epoch (2) and new token.
	recovered, err := failoverRepo.AcquireLease(ctx, domain.AcquireLeaseRequest{
		WorkspaceID:      wsA,
		Region:           "us-east-1",
		LeaderInstanceID: "cp-us-3",
		TTL:              45 * time.Second,
	})
	if err != nil {
		t.Fatalf("re-acquire fenced region failed: %v", err)
	}
	if recovered.Epoch != 2 || recovered.LeaseToken == leaseA1.LeaseToken {
		t.Fatalf("expected epoch 2 and fresh token on post-fence takeover, got %+v", recovered)
	}

	// 8. Second failover eu-west-1 -> us-east-1 advances epoch monotonically to 3.
	_, dstLease2, err := failoverRepo.ExecuteFailover(ctx, domain.TriggerFailoverRequest{
		WorkspaceID:      wsA,
		SourceRegion:     "eu-west-1",
		TargetRegion:     "us-east-1",
		TargetInstanceID: "cp-us-3",
		TTL:              45 * time.Second,
		ExpectedEpoch:    dstLease.Epoch,
		LeaseToken:       dstLease.LeaseToken,
	}, "")
	if err != nil {
		t.Fatalf("second ExecuteFailover failed: %v", err)
	}
	if dstLease2.Epoch != 3 || dstLease2.FailoverCount != 1 {
		t.Fatalf("expected monotonic epoch 3, got %+v", dstLease2)
	}

	// 9. Strict RLS cross-workspace isolation: wsB sees 0 leases and can independently acquire us-east-1 at epoch 1.
	leasesB, err := failoverRepo.ListLeases(ctx, wsB)
	if err != nil {
		t.Fatalf("ListLeases(wsB) failed: %v", err)
	}
	if len(leasesB) != 0 {
		t.Fatalf("RLS leak! wsB observed wsA leases: %+v", leasesB)
	}
	vCross, err := failoverRepo.VerifyFencingToken(ctx, wsB, "us-east-1", dstLease2.LeaseToken, 1)
	if err != nil || vCross.Valid {
		t.Fatalf("RLS leak! wsB verified wsA token: %+v err=%v", vCross, err)
	}
	leaseB1, err := failoverRepo.AcquireLease(ctx, domain.AcquireLeaseRequest{
		WorkspaceID:      wsB,
		Region:           "us-east-1",
		LeaderInstanceID: "cp-wsb-1",
		TTL:              30 * time.Second,
	})
	if err != nil || leaseB1.Epoch != 1 {
		t.Fatalf("expected independent epoch 1 lease in wsB, got %+v err=%v", leaseB1, err)
	}
}
