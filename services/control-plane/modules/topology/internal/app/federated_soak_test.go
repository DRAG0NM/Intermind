package app_test

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"testing"

	"github.com/DRAG0NM/Intermind/services/control-plane/kernel"
	"github.com/DRAG0NM/Intermind/services/control-plane/modules/topology/internal/app"
	"github.com/DRAG0NM/Intermind/services/control-plane/modules/topology/internal/domain"
	"github.com/DRAG0NM/Intermind/services/control-plane/pkg/contracts"
)

func TestFederatedTopology5ClusterBlastRadiusSoak(t *testing.T) {
	ctx := context.Background()
	workspaces := []contracts.WorkspaceID{
		"ws_fed_soak_alpha",
		"ws_fed_soak_beta",
		"ws_fed_soak_gamma",
		"ws_fed_soak_delta",
	}
	wsSentinel := contracts.WorkspaceID("ws_fed_soak_empty")

	clusters := []struct {
		id     string
		region string
	}{
		{id: "prod-us-east", region: "us-east-1"},
		{id: "prod-us-west", region: "us-west-2"},
		{id: "prod-eu-west", region: "eu-west-1"},
		{id: "prod-ap-sg", region: "ap-southeast-1"},
		{id: "prod-ap-tyo", region: "ap-northeast-1"},
	}

	const (
		totalWorkers    = 16
		workersPerWS    = totalWorkers / 4
		upsertsPerWkr   = 35
		queriesPerWkr   = 12
		spokeBurstNodes = 560 // Exceeds MaxReturnedNodes (500) to verify hard cap under concurrency.
	)

	pub := kernel.NewInMemoryEventPublisher()
	outbox := kernel.NewInMemoryOutboxStore()
	svc := app.NewService(nil, pub).WithOutboxStore(outbox)

	seedURNFor := func(ws contracts.WorkspaceID) string {
		return fmt.Sprintf("urn:k8s:%s/%s/svc/hub", ws, clusters[0].id)
	}

	// Pre-seed each workspace with an isolated 5-cluster spine chain (hub -> c1 -> c2 -> c3 -> c4)
	// plus a cross-cluster spoke fan-out to exercise MaxReturnedNodes=500 truncation concurrently.
	for _, ws := range workspaces {
		var prevURN string
		for ci, cl := range clusters {
			urn := fmt.Sprintf("urn:k8s:%s/%s/svc/hub", ws, cl.id)
			if _, err := svc.UpsertNode(ctx, app.UpsertNodeInput{
				WorkspaceID: ws,
				URN:         urn,
				EntityKind:  "service",
				Name:        fmt.Sprintf("hub-%s-%s", ws, cl.id),
				ClusterID:   cl.id,
				Region:      cl.region,
				Labels:      map[string]string{"ws": ws.String(), "cluster": cl.id},
			}); err != nil {
				t.Fatalf("seed hub %s: %v", urn, err)
			}
			if prevURN != "" {
				if _, err := svc.UpsertEdge(ctx, app.UpsertEdgeInput{
					WorkspaceID:  ws,
					SourceWS:     ws,
					SourceURN:    prevURN,
					RelationType: "replicates_to",
					TargetWS:     ws,
					TargetURN:    urn,
				}); err != nil {
					t.Fatalf("seed cross-cluster edge %s->%s: %v", prevURN, urn, err)
				}
			}
			prevURN = urn
			// Attach a small ring inside each cluster for realistic multi-hop traversal.
			if ci == 0 {
				for s := 0; s < 3; s++ {
					leaf := fmt.Sprintf("urn:k8s:%s/%s/svc/leaf-%02d", ws, cl.id, s)
					if _, err := svc.UpsertNode(ctx, app.UpsertNodeInput{
						WorkspaceID: ws,
						URN:         leaf,
						EntityKind:  "service",
						Name:        fmt.Sprintf("leaf-%02d", s),
						ClusterID:   cl.id,
						Region:      cl.region,
					}); err != nil {
						t.Fatalf("seed leaf %s: %v", leaf, err)
					}
					if _, err := svc.UpsertEdge(ctx, app.UpsertEdgeInput{
						WorkspaceID:  ws,
						SourceWS:     ws,
						SourceURN:    urn,
						RelationType: "calls",
						TargetWS:     ws,
						TargetURN:    leaf,
					}); err != nil {
						t.Fatalf("seed leaf edge %s: %v", leaf, err)
					}
				}
			}
		}

		// Attach a >500-node spoke burst on workspace alpha's last cluster hub to verify hard caps.
		if ws == workspaces[0] {
			burstHub := fmt.Sprintf("urn:k8s:%s/%s/svc/hub", ws, clusters[len(clusters)-1].id)
			for i := 0; i < spokeBurstNodes; i++ {
				spoke := fmt.Sprintf("urn:k8s:%s/%s/svc/burst-%04d", ws, clusters[len(clusters)-1].id, i)
				if _, err := svc.UpsertNode(ctx, app.UpsertNodeInput{
					WorkspaceID: ws,
					URN:         spoke,
					EntityKind:  "pod",
					Name:        fmt.Sprintf("burst-%04d", i),
					ClusterID:   clusters[len(clusters)-1].id,
					Region:      clusters[len(clusters)-1].region,
				}); err != nil {
					t.Fatalf("seed burst node %s: %v", spoke, err)
				}
				if _, err := svc.UpsertEdge(ctx, app.UpsertEdgeInput{
					WorkspaceID:  ws,
					SourceWS:     ws,
					SourceURN:    burstHub,
					RelationType: "hosts",
					TargetWS:     ws,
					TargetURN:    spoke,
				}); err != nil {
					t.Fatalf("seed burst edge %s: %v", spoke, err)
				}
			}
		}
	}

	var wg sync.WaitGroup
	errCh := make(chan error, totalWorkers)

	// 16 concurrent goroutines (4 per workspace) mixing live node/edge upserts across all 5 clusters
	// with concurrent hop-bounded blast-radius, neighbor, and cluster-summary queries.
	for w := 0; w < totalWorkers; w++ {
		wg.Add(1)
		go func(workerID int) {
			defer wg.Done()
			ws := workspaces[workerID%len(workspaces)]
			seedURN := seedURNFor(ws)
			wsPrefix := fmt.Sprintf("urn:k8s:%s/", ws)

			for i := 0; i < upsertsPerWkr; i++ {
				cl := clusters[(workerID+i)%len(clusters)]
				nodeURN := fmt.Sprintf("urn:k8s:%s/%s/svc/live-w%02d-n%02d", ws, cl.id, workerID, i)
				if _, err := svc.UpsertNode(ctx, app.UpsertNodeInput{
					WorkspaceID: ws,
					URN:         nodeURN,
					EntityKind:  "service",
					Name:        fmt.Sprintf("live-%02d-%02d", workerID, i),
					ClusterID:   cl.id,
					Region:      cl.region,
					Properties:  map[string]any{"worker": workerID, "iter": i},
				}); err != nil {
					errCh <- fmt.Errorf("worker %d UpsertNode %d: %w", workerID, i, err)
					return
				}
				targetHub := fmt.Sprintf("urn:k8s:%s/%s/svc/hub", ws, cl.id)
				if _, err := svc.UpsertEdge(ctx, app.UpsertEdgeInput{
					WorkspaceID:  ws,
					SourceWS:     ws,
					SourceURN:    nodeURN,
					RelationType: "depends_on",
					TargetWS:     ws,
					TargetURN:    targetHub,
				}); err != nil {
					errCh <- fmt.Errorf("worker %d UpsertEdge %d: %w", workerID, i, err)
					return
				}

				// Interleave live federated blast-radius and k-hop neighbor queries with extreme hop requests.
				if i%3 == 0 {
					reqHops := 1_000_000 // Must strictly clamp to domain.MaxAllowedHops (8).
					if i%6 == 0 {
						reqHops = 5
					}
					br, err := svc.GetFederatedBlastRadius(ctx, ws, seedURN, reqHops)
					if err != nil {
						errCh <- fmt.Errorf("worker %d GetFederatedBlastRadius: %w", workerID, err)
						return
					}
					if br.MaxHops > domain.MaxAllowedHops || br.MaxHops < 1 {
						errCh <- fmt.Errorf("worker %d MaxHops out of bounds: got %d (max %d)", workerID, br.MaxHops, domain.MaxAllowedHops)
						return
					}
					if len(br.ImpactedEntities) > domain.MaxReturnedNodes {
						errCh <- fmt.Errorf("worker %d ImpactedEntities exceeded %d: got %d", workerID, domain.MaxReturnedNodes, len(br.ImpactedEntities))
						return
					}
					for _, n := range br.ImpactedEntities {
						if n.WorkspaceID != ws || !strings.HasPrefix(n.URN, wsPrefix) {
							errCh <- fmt.Errorf("worker %d cross-workspace entity leak in %s: %+v", workerID, ws, n)
							return
						}
					}
					for _, hop := range br.CrossClusterHops {
						if !strings.HasPrefix(hop.SourceURN, wsPrefix) || !strings.HasPrefix(hop.TargetURN, wsPrefix) {
							errCh <- fmt.Errorf("worker %d cross-workspace hop leak in %s: %+v", workerID, ws, hop)
							return
						}
					}
				}
			}

			for q := 0; q < queriesPerWkr; q++ {
				nbrs, err := svc.GetNeighbors(ctx, ws, seedURN, 999)
				if err != nil {
					errCh <- fmt.Errorf("worker %d GetNeighbors: %w", workerID, err)
					return
				}
				if nbrs.Hops > domain.MaxAllowedHops || len(nbrs.Nodes) > domain.MaxReturnedNodes {
					errCh <- fmt.Errorf("worker %d GetNeighbors exceeded bounds: hops=%d nodes=%d", workerID, nbrs.Hops, len(nbrs.Nodes))
					return
				}
				for _, n := range nbrs.Nodes {
					if n.WorkspaceID != ws {
						errCh <- fmt.Errorf("worker %d GetNeighbors leaked node from %s into %s", workerID, n.WorkspaceID, ws)
						return
					}
				}

				summaries, err := svc.ListClusters(ctx, ws)
				if err != nil {
					errCh <- fmt.Errorf("worker %d ListClusters: %w", workerID, err)
					return
				}
				if len(summaries) != len(clusters) {
					errCh <- fmt.Errorf("worker %d expected %d clusters, got %d", workerID, len(clusters), len(summaries))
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

	// Post-soak exact invariants per workspace.
	for idx, ws := range workspaces {
		br, err := svc.GetFederatedBlastRadius(ctx, ws, seedURNFor(ws), 999)
		if err != nil {
			t.Fatalf("post-soak GetFederatedBlastRadius %s: %v", ws, err)
		}
		if br.MaxHops != domain.MaxAllowedHops {
			t.Fatalf("ws %s expected clamped MaxHops=%d, got %d", ws, domain.MaxAllowedHops, br.MaxHops)
		}
		if len(br.ImpactedEntities) > domain.MaxReturnedNodes {
			t.Fatalf("ws %s expected <= %d impacted entities, got %d", ws, domain.MaxReturnedNodes, len(br.ImpactedEntities))
		}
		if len(br.AffectedClusters) != len(clusters) {
			t.Fatalf("ws %s expected all %d clusters affected, got %v", ws, len(clusters), br.AffectedClusters)
		}
		if len(br.CrossClusterHops) != len(clusters)-1 {
			t.Fatalf("ws %s expected %d cross-cluster hops, got %d", ws, len(clusters)-1, len(br.CrossClusterHops))
		}
		// Workspace alpha has 560+ burst spokes attached, so it MUST report Truncated=true and hit the cap.
		if idx == 0 && (!br.Truncated || len(br.ImpactedEntities) != domain.MaxReturnedNodes) {
			t.Fatalf("ws %s expected Truncated=true and %d impacted entities, got truncated=%v len=%d", ws, domain.MaxReturnedNodes, br.Truncated, len(br.ImpactedEntities))
		}

		summaries, err := svc.ListClusters(ctx, ws)
		if err != nil {
			t.Fatalf("post-soak ListClusters %s: %v", ws, err)
		}
		totalNodes := 0
		for _, s := range summaries {
			totalNodes += s.NodeCount
		}
		wantTotal := len(clusters) + 3 + workersPerWS*upsertsPerWkr
		if idx == 0 {
			wantTotal += spokeBurstNodes
		}
		if totalNodes != wantTotal {
			t.Fatalf("ws %s total node count mismatch: got %d, want %d", ws, totalNodes, wantTotal)
		}
	}

	// Sentinel empty workspace must have zero leaked nodes or clusters.
	emptyClusters, err := svc.ListClusters(ctx, wsSentinel)
	if err != nil || len(emptyClusters) != 0 {
		t.Fatalf("sentinel workspace leaked %d clusters (err=%v)", len(emptyClusters), err)
	}
	emptyBR, err := svc.GetFederatedBlastRadius(ctx, wsSentinel, seedURNFor(workspaces[0]), 8)
	if err != nil || len(emptyBR.ImpactedEntities) != 0 || len(emptyBR.AffectedClusters) != 0 {
		t.Fatalf("sentinel workspace leaked blast-radius data: %+v (err=%v)", emptyBR, err)
	}
}
