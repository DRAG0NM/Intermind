package app_test

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/DRAG0NM/Intermind/services/control-plane/kernel"
	"github.com/DRAG0NM/Intermind/services/control-plane/modules/topology/internal/app"
	"github.com/DRAG0NM/Intermind/services/control-plane/modules/topology/internal/domain"
	"github.com/DRAG0NM/Intermind/services/control-plane/modules/topology/internal/repo"
	"github.com/DRAG0NM/Intermind/services/control-plane/pkg/contracts"
)

func TestFailoverConcurrencySoakMultiWorkspace(t *testing.T) {
	ctx := context.Background()
	workspaces := []contracts.WorkspaceID{
		"11111111-1111-1111-1111-111111111101",
		"22222222-2222-2222-2222-222222222202",
		"33333333-3333-3333-3333-333333333303",
		"44444444-4444-4444-4444-444444444404",
	}

	pub := kernel.NewInMemoryEventPublisher()
	outbox := kernel.NewInMemoryOutboxStore()
	topoSvc := app.NewService(nil, pub).WithOutboxStore(outbox)
	sharedRepo := repo.NewInMemoryFailoverRepo()
	svc := app.NewFailoverService(sharedRepo, topoSvc, pub).WithOutboxStore(outbox)

	// Seed isolated topology nodes and acquire initial us-east-1 active lease per workspace.
	initialLeases := make(map[contracts.WorkspaceID]domain.RegionLease, len(workspaces))
	seenInitTokens := make(map[string]contracts.WorkspaceID, len(workspaces))
	for i, ws := range workspaces {
		if _, err := topoSvc.UpsertNode(ctx, app.UpsertNodeInput{
			WorkspaceID: ws,
			URN:         fmt.Sprintf("urn:k8s:ws-%d-us/svc/api", i),
			EntityKind:  "service",
			Name:        fmt.Sprintf("api-ws-%d", i),
			ClusterID:   fmt.Sprintf("cluster-ws-%d-us", i),
			Region:      "us-east-1",
		}); err != nil {
			t.Fatalf("seed node for ws %s: %v", ws, err)
		}

		lease, err := svc.AcquireLease(ctx, domain.AcquireLeaseRequest{
			WorkspaceID:      ws,
			Region:           "us-east-1",
			LeaderInstanceID: fmt.Sprintf("cp-us-%d", i),
			TTL:              60 * time.Second,
		})
		if err != nil {
			t.Fatalf("acquire initial lease for ws %s: %v", ws, err)
		}
		if lease.Epoch != 1 {
			t.Fatalf("expected epoch 1 for ws %s, got %d", ws, lease.Epoch)
		}
		if prevWS, dup := seenInitTokens[lease.LeaseToken]; dup {
			t.Fatalf("duplicate CSPRNG lease token across workspaces %s and %s", prevWS, ws)
		}
		seenInitTokens[lease.LeaseToken] = ws
		initialLeases[ws] = lease
	}

	// Phase 1: 16 concurrent goroutines (4 per workspace) race on AcquireLease for ap-southeast-1.
	t.Run("concurrent_acquire_lease_isolation", func(t *testing.T) {
		var (
			wg      sync.WaitGroup
			startCh = make(chan struct{})
			wins    = make([]atomic.Int32, len(workspaces))
			held    = make([]atomic.Int32, len(workspaces))
		)

		const contendersPerWS = 4
		wg.Add(len(workspaces) * contendersPerWS)
		for wsIdx, ws := range workspaces {
			for j := 0; j < contendersPerWS; j++ {
				go func(idx int, w contracts.WorkspaceID, node int) {
					defer wg.Done()
					<-startCh
					_, err := svc.AcquireLease(ctx, domain.AcquireLeaseRequest{
						WorkspaceID:      w,
						Region:           "ap-southeast-1",
						LeaderInstanceID: fmt.Sprintf("cp-ap-%d-%d", idx, node),
						TTL:              45 * time.Second,
					})
					switch {
					case err == nil:
						wins[idx].Add(1)
					case errors.Is(err, domain.ErrLeaseHeldByOther):
						held[idx].Add(1)
					default:
						t.Errorf("ws=%s node=%d unexpected AcquireLease err: %v", w, node, err)
					}
				}(wsIdx, ws, j)
			}
		}
		close(startCh)
		wg.Wait()

		for i, ws := range workspaces {
			if got := wins[i].Load(); got != 1 {
				t.Fatalf("ws %s expected strictly 1 election winner, got %d", ws, got)
			}
			if got := held[i].Load(); got != contendersPerWS-1 {
				t.Fatalf("ws %s expected %d ErrLeaseHeldByOther, got %d", ws, contendersPerWS-1, got)
			}
		}
	})

	// Phase 2: 16 concurrent goroutines across 4 workspaces share the SAME idempotency_key string
	// per workspace (also identical across workspaces to verify cross-workspace isolation),
	// alongside racing conflicting expected_epoch, stale fencing token, dry-run, and VerifyFencingToken.
	t.Run("shared_idempotency_key_and_conflicting_races", func(t *testing.T) {
		const sharedKey = "soak-shared-failover-key"
		const retriesPerWS = 4

		type foOutcome struct {
			res domain.FailoverResult
			err error
		}

		outcomes := make([][]foOutcome, len(workspaces))
		for i := range outcomes {
			outcomes[i] = make([]foOutcome, retriesPerWS)
		}

		var (
			wg             sync.WaitGroup
			startCh        = make(chan struct{})
			epochMismatches atomic.Int32
			authDenied     atomic.Int32
			dryRunOK       atomic.Int32
			verifyOK       atomic.Int32
		)

		// 16 primary goroutines (4 per workspace) racing on the exact same valid failover request.
		wg.Add(len(workspaces) * retriesPerWS)
		for wsIdx, ws := range workspaces {
			initLease := initialLeases[ws]
			req := domain.TriggerFailoverRequest{
				WorkspaceID:      ws,
				SourceRegion:     "us-east-1",
				TargetRegion:     "eu-west-1",
				TargetInstanceID: fmt.Sprintf("cp-eu-%d", wsIdx),
				Reason:           "soak multi-region failover",
				ExpectedEpoch:    initLease.Epoch,
				LeaseToken:       initLease.LeaseToken,
				IdempotencyKey:   sharedKey,
				DryRun:           false,
			}
			for j := 0; j < retriesPerWS; j++ {
				go func(idx, slot int, r domain.TriggerFailoverRequest) {
					defer wg.Done()
					<-startCh
					res, err := svc.TriggerRegionFailover(ctx, r)
					outcomes[idx][slot] = foOutcome{res: res, err: err}
				}(wsIdx, j, req)
			}
		}

		// Concurrent adversarial & read probes per workspace: conflicting expected_epoch,
		// stale fencing token, dry-run preview, and VerifyFencingToken.
		wg.Add(len(workspaces) * 4)
		for wsIdx, ws := range workspaces {
			initLease := initialLeases[ws]
			// Conflicting expected_epoch.
			go func(idx int, w contracts.WorkspaceID, l domain.RegionLease) {
				defer wg.Done()
				<-startCh
				_, err := svc.TriggerRegionFailover(ctx, domain.TriggerFailoverRequest{
					WorkspaceID:      w,
					SourceRegion:     "us-east-1",
					TargetRegion:     "eu-west-1",
					TargetInstanceID: fmt.Sprintf("cp-eu-bad-epoch-%d", idx),
					ExpectedEpoch:    l.Epoch + 7,
					LeaseToken:       l.LeaseToken,
					IdempotencyKey:   fmt.Sprintf("soak-bad-epoch-%d", idx),
				})
				if errors.Is(err, domain.ErrEpochMismatch) {
					epochMismatches.Add(1)
				} else {
					t.Errorf("ws=%s expected ErrEpochMismatch, got %v", w, err)
				}
			}(wsIdx, ws, initLease)

			// Stale fencing token.
			go func(idx int, w contracts.WorkspaceID, l domain.RegionLease) {
				defer wg.Done()
				<-startCh
				_, err := svc.TriggerRegionFailover(ctx, domain.TriggerFailoverRequest{
					WorkspaceID:      w,
					SourceRegion:     "us-east-1",
					TargetRegion:     "eu-west-1",
					TargetInstanceID: fmt.Sprintf("cp-eu-stale-%d", idx),
					ExpectedEpoch:    l.Epoch,
					LeaseToken:       "ftok_stale_forged_token",
					IdempotencyKey:   fmt.Sprintf("soak-stale-tok-%d", idx),
				})
				if errors.Is(err, domain.ErrFailoverAuthRequired) {
					authDenied.Add(1)
				} else {
					t.Errorf("ws=%s expected ErrFailoverAuthRequired, got %v", w, err)
				}
			}(wsIdx, ws, initLease)

			// Dry-run preview must always succeed without mutating state.
			go func(idx int, w contracts.WorkspaceID) {
				defer wg.Done()
				<-startCh
				res, err := svc.TriggerRegionFailover(ctx, domain.TriggerFailoverRequest{
					WorkspaceID:      w,
					SourceRegion:     "us-east-1",
					TargetRegion:     "eu-west-1",
					TargetInstanceID: fmt.Sprintf("cp-eu-dry-%d", idx),
					Reason:           "soak dry-run",
					DryRun:           true,
				})
				if err != nil {
					t.Errorf("ws=%s dry-run err: %v", w, err)
					return
				}
				if !res.DryRun || res.DataPlaneSwitched || !res.ControlPlaneLeaseOnly {
					t.Errorf("ws=%s unexpected dry-run flags: %+v", w, res)
					return
				}
				if res.ImpactedEntityCount != 1 || len(res.ImpactedClusters) != 1 || res.ImpactedClusters[0] != fmt.Sprintf("cluster-ws-%d-us", idx) {
					t.Errorf("ws=%s dry-run leaked topology or missed node: %+v", w, res)
					return
				}
				dryRunOK.Add(1)
			}(wsIdx, ws)

			// Concurrent VerifyFencingToken probe (must never error or panic).
			go func(w contracts.WorkspaceID, l domain.RegionLease) {
				defer wg.Done()
				<-startCh
				if _, err := svc.VerifyFencingToken(ctx, w, "us-east-1", l.LeaseToken, 1); err != nil {
					t.Errorf("ws=%s VerifyFencingToken err: %v", w, err)
					return
				}
				verifyOK.Add(1)
			}(ws, initLease)
		}

		close(startCh)
		wg.Wait()

		if epochMismatches.Load() != int32(len(workspaces)) {
			t.Fatalf("expected %d ErrEpochMismatch, got %d", len(workspaces), epochMismatches.Load())
		}
		if authDenied.Load() != int32(len(workspaces)) {
			t.Fatalf("expected %d ErrFailoverAuthRequired, got %d", len(workspaces), authDenied.Load())
		}
		if dryRunOK.Load() != int32(len(workspaces)) {
			t.Fatalf("expected %d successful dry-runs, got %d", len(workspaces), dryRunOK.Load())
		}
		if verifyOK.Load() != int32(len(workspaces)) {
			t.Fatalf("expected %d clean VerifyFencingToken probes, got %d", len(workspaces), verifyOK.Load())
		}

		// Assert strictly 1 live failover execution (Replayed==false) and 3 clean replays per workspace,
		// identical NewEpoch (no double-increment!), source fenced, old token rejected, target token verified,
		// and 100% cross-workspace token isolation.
		seenTargetTokens := make(map[string]contracts.WorkspaceID, len(workspaces))
		for wsIdx, ws := range workspaces {
			var (
				liveCount   int
				replayCount int
				firstEpoch  int64
				firstToken  string
			)
			for slot, out := range outcomes[wsIdx] {
				if out.err != nil {
					t.Fatalf("ws=%s slot=%d unexpected failover error: %v", ws, slot, out.err)
				}
				if out.res.WorkspaceID != ws {
					t.Fatalf("ws=%s cross-workspace result leak: %+v", ws, out.res)
				}
				if out.res.NewEpoch != 2 {
					t.Fatalf("ws=%s expected exact NewEpoch=2 (zero double-increment), got %d", ws, out.res.NewEpoch)
				}
				if firstEpoch == 0 {
					firstEpoch = out.res.NewEpoch
					firstToken = out.res.TargetLease.LeaseToken
				} else {
					if out.res.NewEpoch != firstEpoch || out.res.TargetLease.LeaseToken != firstToken {
						t.Fatalf("ws=%s inconsistent replay: got epoch=%d tok=%q, want epoch=%d tok=%q",
							ws, out.res.NewEpoch, out.res.TargetLease.LeaseToken, firstEpoch, firstToken)
					}
				}
				if out.res.Replayed {
					replayCount++
				} else {
					liveCount++
				}
			}

			if liveCount != 1 || replayCount != retriesPerWS-1 {
				t.Fatalf("ws=%s expected 1 live + %d replays, got live=%d replay=%d",
					ws, retriesPerWS-1, liveCount, replayCount)
			}
			if prevWS, dup := seenTargetTokens[firstToken]; dup {
				t.Fatalf("duplicate target fencing token across workspaces %s and %s", prevWS, ws)
			}
			seenTargetTokens[firstToken] = ws

			// Source region must be fenced and old token rejected.
			srcLease, err := svc.GetLease(ctx, ws, "us-east-1")
			if err != nil || srcLease.HealthState != domain.RegionHealthFenced {
				t.Fatalf("ws=%s expected fenced source lease, got lease=%+v err=%v", ws, srcLease, err)
			}
			oldCheck, err := svc.VerifyFencingToken(ctx, ws, "us-east-1", initialLeases[ws].LeaseToken, 1)
			if err != nil || oldCheck.Valid || oldCheck.HealthState != domain.RegionHealthFenced {
				t.Fatalf("ws=%s old source token must be rejected, got res=%+v err=%v", ws, oldCheck, err)
			}

			// Target region must be active at epoch 2 with failover_count=1 and token verified.
			dstLease, err := svc.GetLease(ctx, ws, "eu-west-1")
			if err != nil || dstLease.HealthState != domain.RegionHealthActive || dstLease.Epoch != 2 || dstLease.FailoverCount != 1 {
				t.Fatalf("ws=%s unexpected target lease: %+v err=%v", ws, dstLease, err)
			}
			newCheck, err := svc.VerifyFencingToken(ctx, ws, "eu-west-1", firstToken, 2)
			if err != nil || !newCheck.Valid || newCheck.CurrentEpoch != 2 {
				t.Fatalf("ws=%s target token verification failed: %+v err=%v", ws, newCheck, err)
			}

			// Cross-workspace isolation: target token must NOT verify against any other workspace.
			for otherIdx, otherWS := range workspaces {
				if otherIdx == wsIdx {
					continue
				}
				crossCheck, err := svc.VerifyFencingToken(ctx, otherWS, "eu-west-1", firstToken, 1)
				if err != nil || crossCheck.Valid {
					t.Fatalf("cross-workspace token accepted: owner=%s checked_against=%s res=%+v err=%v",
						ws, otherWS, crossCheck, err)
				}
			}
		}

		// OutboxRelay should publish strictly 1 region.failover event per workspace (4 total),
		// alongside the 4 topology node upsert events seeded earlier (8 total).
		relay := kernel.NewOutboxRelay(outbox, pub, 32, time.Second, 5*time.Second)
		stats, err := relay.DispatchBatch(ctx)
		if err != nil || stats.Failed != 0 || stats.Published < len(workspaces) {
			t.Fatalf("expected clean outbox relay with at least %d events, got stats=%+v err=%v", len(workspaces), stats, err)
		}
		failoverEventsByWS := make(map[contracts.WorkspaceID]int, len(workspaces))
		for _, evt := range pub.Events() {
			if evt.Type == app.EventTypeRegionFailover {
				failoverEventsByWS[evt.WorkspaceID]++
			}
		}
		if len(failoverEventsByWS) != len(workspaces) {
			t.Fatalf("expected %d distinct workspaces with failover events, got %+v", len(workspaces), failoverEventsByWS)
		}
		for _, ws := range workspaces {
			if got := failoverEventsByWS[ws]; got != 1 {
				t.Fatalf("ws=%s expected strictly 1 %s event, got %d", ws, app.EventTypeRegionFailover, got)
			}
		}
	})
}
