package app_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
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

func TestFailoverDomainValidationAndTTLClamping(t *testing.T) {
	ws := contracts.WorkspaceID("11111111-1111-1111-1111-111111111111")

	// Reject non-positive TTL.
	if _, err := (domain.AcquireLeaseRequest{
		WorkspaceID:      ws,
		Region:           "us-east-1",
		LeaderInstanceID: "cp-1",
		TTL:              0,
	}).ValidateAndNormalize(); err == nil {
		t.Fatal("expected error for zero TTL")
	}
	if _, err := (domain.AcquireLeaseRequest{
		WorkspaceID:      ws,
		Region:           "us-east-1",
		LeaderInstanceID: "cp-1",
		TTL:              -5 * time.Second,
	}).ValidateAndNormalize(); err == nil {
		t.Fatal("expected error for negative TTL")
	}

	// Clamp small TTL up to MinLeaseTTL.
	small, err := (domain.AcquireLeaseRequest{
		WorkspaceID:      ws,
		Region:           " us-east-1 ",
		LeaderInstanceID: " cp-1 ",
		TTL:              500 * time.Millisecond,
	}).ValidateAndNormalize()
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if small.TTL != domain.MinLeaseTTL {
		t.Fatalf("expected TTL clamped to %s, got %s", domain.MinLeaseTTL, small.TTL)
	}
	if small.Region != "us-east-1" || small.LeaderInstanceID != "cp-1" {
		t.Fatalf("expected trimmed region/instance, got %q / %q", small.Region, small.LeaderInstanceID)
	}

	// Clamp huge TTL down to MaxLeaseTTL.
	huge, err := (domain.AcquireLeaseRequest{
		WorkspaceID:      ws,
		Region:           "us-east-1",
		LeaderInstanceID: "cp-1",
		TTL:              24 * time.Hour,
	}).ValidateAndNormalize()
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if huge.TTL != domain.MaxLeaseTTL {
		t.Fatalf("expected TTL clamped to %s, got %s", domain.MaxLeaseTTL, huge.TTL)
	}

	// Reject empty region / instance / workspace.
	if _, err := (domain.AcquireLeaseRequest{WorkspaceID: "", Region: "us-east-1", LeaderInstanceID: "cp-1", TTL: 10 * time.Second}).ValidateAndNormalize(); err == nil {
		t.Fatal("expected error for empty workspace")
	}
	if _, err := (domain.AcquireLeaseRequest{WorkspaceID: ws, Region: "", LeaderInstanceID: "cp-1", TTL: 10 * time.Second}).ValidateAndNormalize(); err == nil {
		t.Fatal("expected error for empty region")
	}
	if _, err := (domain.AcquireLeaseRequest{WorkspaceID: ws, Region: "us-east-1", LeaderInstanceID: "", TTL: 10 * time.Second}).ValidateAndNormalize(); err == nil {
		t.Fatal("expected error for empty instance")
	}

	// Reject identical source & target regions on failover.
	if _, err := (domain.TriggerFailoverRequest{
		WorkspaceID:      ws,
		SourceRegion:     "us-east-1",
		TargetRegion:     "us-east-1",
		TargetInstanceID: "cp-2",
	}).ValidateAndNormalize(); !errors.Is(err, domain.ErrInvalidFailoverTarget) {
		t.Fatalf("expected ErrInvalidFailoverTarget, got %v", err)
	}

	// Validate RegionHealthState parsing.
	for _, valid := range []string{"active", "degraded", "draining", "fenced"} {
		if _, err := domain.ParseRegionHealthState(valid); err != nil {
			t.Fatalf("expected %q to be valid health state: %v", valid, err)
		}
	}
	if _, err := domain.ParseRegionHealthState("zombie"); err == nil {
		t.Fatal("expected invalid health state error")
	}
}

func TestInMemoryFailoverRepoLeaseElectionFencingAndExpiry(t *testing.T) {
	ctx := context.Background()
	ws := contracts.WorkspaceID("11111111-1111-1111-1111-111111111111")
	wsOther := contracts.WorkspaceID("22222222-2222-2222-2222-222222222222")

	now := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	mem := repo.NewInMemoryFailoverRepo().WithClock(func() time.Time { return now })

	// 1. Initial acquisition -> epoch 1, server generates fresh CSPRNG token ignoring client LeaseToken.
	l1, err := mem.AcquireLease(ctx, domain.AcquireLeaseRequest{
		WorkspaceID:      ws,
		Region:           "us-east-1",
		LeaderInstanceID: "cp-us-1",
		TTL:              30 * time.Second,
		LeaseToken:       "attacker-chosen-token",
	})
	if err != nil {
		t.Fatalf("initial AcquireLease failed: %v", err)
	}
	if l1.Epoch != 1 || l1.HealthState != domain.RegionHealthActive || l1.LeaseToken == "" || l1.LeaseToken == "attacker-chosen-token" {
		t.Fatalf("unexpected initial lease: %+v", l1)
	}

	// 2. Competing instance cannot steal active lease.
	if _, err := mem.AcquireLease(ctx, domain.AcquireLeaseRequest{
		WorkspaceID:      ws,
		Region:           "us-east-1",
		LeaderInstanceID: "cp-us-2",
		TTL:              30 * time.Second,
	}); !errors.Is(err, domain.ErrLeaseHeldByOther) {
		t.Fatalf("expected ErrLeaseHeldByOther, got %v", err)
	}

	// 3a. Renewal without valid proof lease_token MUST fail with ErrStaleFencingToken.
	if _, err := mem.AcquireLease(ctx, domain.AcquireLeaseRequest{
		WorkspaceID:      ws,
		Region:           "us-east-1",
		LeaderInstanceID: "cp-us-1",
		TTL:              30 * time.Second,
	}); !errors.Is(err, domain.ErrStaleFencingToken) {
		t.Fatalf("expected ErrStaleFencingToken when renewing without proof token, got %v", err)
	}

	// 3b. Same leader renewing with valid proof lease_token extends expiry while keeping epoch & token.
	now = now.Add(10 * time.Second)
	l1Renew, err := mem.AcquireLease(ctx, domain.AcquireLeaseRequest{
		WorkspaceID:      ws,
		Region:           "us-east-1",
		LeaderInstanceID: "cp-us-1",
		TTL:              30 * time.Second,
		LeaseToken:       l1.LeaseToken,
	})
	if err != nil {
		t.Fatalf("renew AcquireLease failed: %v", err)
	}
	if l1Renew.Epoch != 1 || l1Renew.LeaseToken != l1.LeaseToken || !l1Renew.ExpiresAt.After(l1.ExpiresAt) {
		t.Fatalf("unexpected renewed lease: %+v", l1Renew)
	}

	// 4. Fencing token verification enforces minEpoch >= 1 and rejects wrong token / high epoch.
	verZeroEpoch, err := mem.VerifyFencingToken(ctx, ws, "us-east-1", l1.LeaseToken, 0)
	if err != nil || verZeroEpoch.Valid {
		t.Fatalf("expected minEpoch=0 rejection, got res=%+v err=%v", verZeroEpoch, err)
	}
	verNegEpoch, err := mem.VerifyFencingToken(ctx, ws, "us-east-1", l1.LeaseToken, -3)
	if err != nil || verNegEpoch.Valid {
		t.Fatalf("expected negative minEpoch rejection, got res=%+v err=%v", verNegEpoch, err)
	}
	verOK, err := mem.VerifyFencingToken(ctx, ws, "us-east-1", l1.LeaseToken, 1)
	if err != nil || !verOK.Valid {
		t.Fatalf("expected valid fencing token, got res=%+v err=%v", verOK, err)
	}
	verBadTok, err := mem.VerifyFencingToken(ctx, ws, "us-east-1", "ftok_stale", 1)
	if err != nil || verBadTok.Valid {
		t.Fatalf("expected stale token rejection, got res=%+v err=%v", verBadTok, err)
	}
	verHighEpoch, err := mem.VerifyFencingToken(ctx, ws, "us-east-1", l1.LeaseToken, 2)
	if err != nil || verHighEpoch.Valid {
		t.Fatalf("expected minEpoch rejection, got res=%+v err=%v", verHighEpoch, err)
	}

	// 5. Workspace isolation: wsOther cannot verify or list ws's lease, and can acquire same region independently.
	otherLeases, err := mem.ListLeases(ctx, wsOther)
	if err != nil || len(otherLeases) != 0 {
		t.Fatalf("expected 0 leases in other workspace, got %+v err=%v", otherLeases, err)
	}
	otherLease, err := mem.AcquireLease(ctx, domain.AcquireLeaseRequest{
		WorkspaceID:      wsOther,
		Region:           "us-east-1",
		LeaderInstanceID: "cp-other-1",
		TTL:              30 * time.Second,
	})
	if err != nil || otherLease.Epoch != 1 {
		t.Fatalf("expected independent lease in other workspace, got %+v err=%v", otherLease, err)
	}

	// 6. After expiry, competing leader takes over with epoch+1 and fresh CSPRNG token (even if passing old T1!).
	now = l1Renew.ExpiresAt.Add(1 * time.Second)
	verExpired, err := mem.VerifyFencingToken(ctx, ws, "us-east-1", l1.LeaseToken, 1)
	if err != nil || verExpired.Valid {
		t.Fatalf("expected expired lease rejection, got res=%+v err=%v", verExpired, err)
	}

	l2, err := mem.AcquireLease(ctx, domain.AcquireLeaseRequest{
		WorkspaceID:      ws,
		Region:           "us-east-1",
		LeaderInstanceID: "cp-us-2",
		TTL:              30 * time.Second,
		LeaseToken:       l1.LeaseToken, // attempt to reuse T1 must be ignored!
	})
	if err != nil {
		t.Fatalf("post-expiry takeover failed: %v", err)
	}
	if l2.Epoch != 2 || l2.LeaseToken == l1.LeaseToken || l2.LeaderInstanceID != "cp-us-2" {
		t.Fatalf("unexpected takeover lease: %+v", l2)
	}
	verStale, err := mem.VerifyFencingToken(ctx, ws, "us-east-1", l1.LeaseToken, 1)
	if err != nil || verStale.Valid || verStale.CurrentEpoch != 2 {
		t.Fatalf("expected split-brain old token rejected at epoch 2, got %+v err=%v", verStale, err)
	}
}

func TestFailoverServiceDryRunAndLiveFailoverWithReroutePlan(t *testing.T) {
	ctx := context.Background()
	ws := contracts.WorkspaceID("11111111-1111-1111-1111-111111111111")

	pub := kernel.NewInMemoryEventPublisher()
	topoSvc := app.NewService(nil, pub)
	failoverRepo := repo.NewInMemoryFailoverRepo()
	failoverSvc := app.NewFailoverService(failoverRepo, topoSvc, pub)

	// Seed multi-region topology nodes.
	nodes := []app.UpsertNodeInput{
		{WorkspaceID: ws, URN: "urn:k8s:prod-us-east/svc/checkout", EntityKind: "service", Name: "checkout", ClusterID: "prod-us-east-a", Region: "us-east-1"},
		{WorkspaceID: ws, URN: "urn:k8s:prod-us-east/db/orders", EntityKind: "database", Name: "orders", ClusterID: "prod-us-east-b", Region: "us-east-1"},
		{WorkspaceID: ws, URN: "urn:k8s:prod-eu-west/svc/checkout", EntityKind: "service", Name: "checkout-eu", ClusterID: "prod-eu-west", Region: "eu-west-1"},
	}
	for _, n := range nodes {
		if _, err := topoSvc.UpsertNode(ctx, n); err != nil {
			t.Fatalf("UpsertNode failed: %v", err)
		}
	}

	// Acquire active lease on us-east-1.
	usLease, err := failoverSvc.AcquireLease(ctx, domain.AcquireLeaseRequest{
		WorkspaceID:      ws,
		Region:           "us-east-1",
		LeaderInstanceID: "cp-us-primary",
		TTL:              45 * time.Second,
	})
	if err != nil {
		t.Fatalf("AcquireLease us-east-1 failed: %v", err)
	}

	eventsBefore := len(pub.Events())

	// 1. Dry-run failover previews impacted clusters, service URNs, and reroute_targets without mutating lease state.
	preview, err := failoverSvc.TriggerRegionFailover(ctx, domain.TriggerFailoverRequest{
		WorkspaceID:      ws,
		SourceRegion:     "us-east-1",
		TargetRegion:     "eu-west-1",
		TargetInstanceID: "cp-eu-standby",
		Reason:           "planned regional evacuation drill",
		DryRun:           true,
	})
	if err != nil {
		t.Fatalf("dry-run failover failed: %v", err)
	}
	if !preview.DryRun || preview.DataPlaneSwitched || !preview.ControlPlaneLeaseOnly {
		t.Fatalf("expected dry-run control-plane-only flags, got %+v", preview)
	}
	if preview.PreviousEpoch != 1 || preview.NewEpoch != 2 {
		t.Fatalf("expected epochs 1 -> 2, got %d -> %d", preview.PreviousEpoch, preview.NewEpoch)
	}
	if preview.ImpactedEntityCount != 2 || len(preview.ImpactedClusters) != 2 || len(preview.ImpactedServices) != 2 || len(preview.RerouteTargets) != 2 {
		t.Fatalf("expected 2 impacted entities across 2 clusters, got %+v", preview)
	}
	if preview.ImpactedClusters[0] != "prod-us-east-a" || preview.ImpactedClusters[1] != "prod-us-east-b" {
		t.Fatalf("unexpected impacted clusters: %+v", preview.ImpactedClusters)
	}
	if preview.RerouteTargets[1].Action != "promote_replica_and_reroute" {
		t.Fatalf("expected database reroute action promote_replica_and_reroute, got %+v", preview.RerouteTargets[1])
	}
	// Verify dry-run emitted no failover event and did NOT fence us-east-1.
	if len(pub.Events()) != eventsBefore {
		t.Fatalf("dry-run must not publish failover event")
	}
	stillValid, err := failoverSvc.VerifyFencingToken(ctx, ws, "us-east-1", usLease.LeaseToken, 1)
	if err != nil || !stillValid.Valid {
		t.Fatalf("dry-run must not mutate active us-east-1 lease: res=%+v err=%v", stillValid, err)
	}

	// 2a. Live failover rejects wrong expected_epoch.
	if _, err := failoverSvc.TriggerRegionFailover(ctx, domain.TriggerFailoverRequest{
		WorkspaceID:      ws,
		SourceRegion:     "us-east-1",
		TargetRegion:     "eu-west-1",
		TargetInstanceID: "cp-eu-standby",
		ExpectedEpoch:    99,
		LeaseToken:       usLease.LeaseToken,
	}); !errors.Is(err, domain.ErrEpochMismatch) {
		t.Fatalf("expected ErrEpochMismatch, got %v", err)
	}

	// 2b. Live failover fences us-east-1, promotes eu-west-1 with epoch 2 & failover_count 1, emits event.
	live, err := failoverSvc.TriggerRegionFailover(ctx, domain.TriggerFailoverRequest{
		WorkspaceID:      ws,
		SourceRegion:     "us-east-1",
		TargetRegion:     "eu-west-1",
		TargetInstanceID: "cp-eu-standby",
		Reason:           "us-east-1 availability zone outage",
		ExpectedEpoch:    usLease.Epoch,
		LeaseToken:       usLease.LeaseToken,
		IdempotencyKey:   "fo-live-1",
		DryRun:           false,
	})
	if err != nil {
		t.Fatalf("live failover failed: %v", err)
	}
	if live.DryRun || live.DataPlaneSwitched || !live.ControlPlaneLeaseOnly {
		t.Fatalf("expected live control-plane-only flags, got %+v", live)
	}
	if live.SourceLease == nil || live.SourceLease.HealthState != domain.RegionHealthFenced {
		t.Fatalf("expected fenced source lease, got %+v", live.SourceLease)
	}
	if live.TargetLease.HealthState != domain.RegionHealthActive || live.TargetLease.Epoch != 2 || live.TargetLease.FailoverCount != 1 {
		t.Fatalf("unexpected promoted target lease: %+v", live.TargetLease)
	}
	if len(pub.Events()) != eventsBefore+1 {
		t.Fatalf("expected 1 failover CloudEvent published, got %d", len(pub.Events())-eventsBefore)
	}

	// 2c. Reusing same idempotency key with different parameters MUST fail with ErrIdempotencyConflict.
	if _, err := failoverSvc.TriggerRegionFailover(ctx, domain.TriggerFailoverRequest{
		WorkspaceID:      ws,
		SourceRegion:     "us-east-1",
		TargetRegion:     "ap-southeast-1",
		TargetInstanceID: "cp-ap-1",
		ExpectedEpoch:    usLease.Epoch,
		LeaseToken:       usLease.LeaseToken,
		IdempotencyKey:   "fo-live-1",
	}); !errors.Is(err, domain.ErrIdempotencyConflict) {
		t.Fatalf("expected ErrIdempotencyConflict, got %v", err)
	}

	// 3. Old us-east-1 fencing token MUST be rejected (region is fenced).
	fencedCheck, err := failoverSvc.VerifyFencingToken(ctx, ws, "us-east-1", usLease.LeaseToken, 1)
	if err != nil || fencedCheck.Valid || fencedCheck.HealthState != domain.RegionHealthFenced {
		t.Fatalf("expected fenced rejection for old token, got %+v err=%v", fencedCheck, err)
	}

	// 4. New eu-west-1 fencing token MUST pass verification at epoch 2.
	newCheck, err := failoverSvc.VerifyFencingToken(ctx, ws, "eu-west-1", live.TargetLease.LeaseToken, 2)
	if err != nil || !newCheck.Valid || newCheck.CurrentEpoch != 2 {
		t.Fatalf("expected valid target fencing token at epoch 2, got %+v err=%v", newCheck, err)
	}

	// 5. Fenced us-east-1 can later be re-acquired by a recovered instance with strictly higher epoch (epoch 2).
	recovered, err := failoverSvc.AcquireLease(ctx, domain.AcquireLeaseRequest{
		WorkspaceID:      ws,
		Region:           "us-east-1",
		LeaderInstanceID: "cp-us-recovered",
		TTL:              30 * time.Second,
	})
	if err != nil {
		t.Fatalf("re-acquire fenced region failed: %v", err)
	}
	if recovered.Epoch != 2 || recovered.HealthState != domain.RegionHealthActive || recovered.LeaseToken == usLease.LeaseToken {
		t.Fatalf("unexpected recovered lease: %+v", recovered)
	}

	// 6. Second failover eu-west-1 -> us-east-1 using audited ForceFence advances epoch monotonically to 3.
	failback, err := failoverSvc.TriggerRegionFailover(ctx, domain.TriggerFailoverRequest{
		WorkspaceID:      ws,
		SourceRegion:     "eu-west-1",
		TargetRegion:     "us-east-1",
		TargetInstanceID: "cp-us-recovered",
		Reason:           "failback",
		ExpectedEpoch:    live.TargetLease.Epoch,
		ForceFence:       true,
		DryRun:           false,
	})
	if err != nil {
		t.Fatalf("failback failed: %v", err)
	}
	if failback.NewEpoch != 3 || failback.TargetLease.FailoverCount != 1 || !failback.ForceFenced {
		t.Fatalf("expected epoch 3, failover_count 1, force_fenced=true on us-east-1, got %+v", failback)
	}
}

func TestInMemoryFailoverRepoConcurrentElectionRaceSafe(t *testing.T) {
	ctx := context.Background()
	ws := contracts.WorkspaceID("11111111-1111-1111-1111-111111111111")
	mem := repo.NewInMemoryFailoverRepo()

	const contenders = 16
	var (
		wg      sync.WaitGroup
		winners int32
		heldErr int32
	)
	wg.Add(contenders)
	for i := 0; i < contenders; i++ {
		id := fmt.Sprintf("cp-node-%02d", i)
		go func(instanceID string) {
			defer wg.Done()
			_, err := mem.AcquireLease(ctx, domain.AcquireLeaseRequest{
				WorkspaceID:      ws,
				Region:           "ap-southeast-1",
				LeaderInstanceID: instanceID,
				TTL:              30 * time.Second,
			})
			switch {
			case err == nil:
				atomic.AddInt32(&winners, 1)
			case errors.Is(err, domain.ErrLeaseHeldByOther):
				atomic.AddInt32(&heldErr, 1)
			default:
				t.Errorf("unexpected error from %s: %v", instanceID, err)
			}
		}(id)
	}
	wg.Wait()

	if winners != 1 {
		t.Fatalf("expected exactly 1 election winner, got %d (held=%d)", winners, heldErr)
	}
	if heldErr != contenders-1 {
		t.Fatalf("expected %d ErrLeaseHeldByOther contenders, got %d", contenders-1, heldErr)
	}
}

func TestFailoverRoutesEventsThroughOutboxWithoutDoublePublish(t *testing.T) {
	ctx := context.Background()
	ws := contracts.WorkspaceID("11111111-1111-1111-1111-111111111111")

	pub := kernel.NewInMemoryEventPublisher()
	outbox := kernel.NewInMemoryOutboxStore()
	topoSvc := app.NewService(nil, pub).WithOutboxStore(outbox)
	failoverRepo := repo.NewInMemoryFailoverRepo()
	failoverSvc := app.NewFailoverService(failoverRepo, topoSvc, pub).WithOutboxStore(outbox)

	lease, err := failoverSvc.AcquireLease(ctx, domain.AcquireLeaseRequest{
		WorkspaceID:      ws,
		Region:           "us-east-1",
		LeaderInstanceID: "cp-us-1",
		TTL:              45 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}

	res, err := failoverSvc.TriggerRegionFailover(ctx, domain.TriggerFailoverRequest{
		WorkspaceID:      ws,
		SourceRegion:     "us-east-1",
		TargetRegion:     "eu-west-1",
		TargetInstanceID: "cp-eu-1",
		ExpectedEpoch:    lease.Epoch,
		LeaseToken:       lease.LeaseToken,
		IdempotencyKey:   "fo-outbox-1",
	})
	if err != nil || res.NewEpoch != 2 {
		t.Fatalf("failover failed: res=%+v err=%v", res, err)
	}

	// Direct publisher MUST have 0 events before OutboxRelay runs (no double-publish).
	if len(pub.Events()) != 0 {
		t.Fatalf("expected 0 direct publishes when outboxStore is configured, got %d", len(pub.Events()))
	}

	relay := kernel.NewOutboxRelay(outbox, pub, 10, time.Second, 5*time.Second)
	stats, err := relay.DispatchBatch(ctx)
	if err != nil || stats.Published != 1 {
		t.Fatalf("expected OutboxRelay to publish 1 region.failover event, got stats=%+v err=%v", stats, err)
	}
	if len(pub.Events()) != 1 || pub.Events()[0].Type != app.EventTypeRegionFailover {
		t.Fatalf("unexpected relayed failover event: %+v", pub.Events())
	}
}

func TestFailoverConcurrentTwoServicesSharingRepoNeverDoubleExecute(t *testing.T) {
	ctx := context.Background()
	ws := contracts.WorkspaceID("11111111-1111-1111-1111-111111111111")
	sharedRepo := repo.NewInMemoryFailoverRepo()

	svcA := app.NewFailoverService(sharedRepo, nil, nil)
	svcB := app.NewFailoverService(sharedRepo, nil, nil)

	lease, err := svcA.AcquireLease(ctx, domain.AcquireLeaseRequest{
		WorkspaceID:      ws,
		Region:           "us-east-1",
		LeaderInstanceID: "cp-us-1",
		TTL:              45 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}

	// Two concurrent services sharing the same repository execute the SAME idempotency_key:
	// exactly one performs the transition (replayed=false) and the other replays (replayed=true), both epoch 2.
	req := domain.TriggerFailoverRequest{
		WorkspaceID:      ws,
		SourceRegion:     "us-east-1",
		TargetRegion:     "eu-west-1",
		TargetInstanceID: "cp-eu-1",
		ExpectedEpoch:    lease.Epoch,
		LeaseToken:       lease.LeaseToken,
		IdempotencyKey:   "shared-concurrent-idem-1",
	}

	var (
		wg       sync.WaitGroup
		resA     domain.FailoverResult
		resB     domain.FailoverResult
		errA     error
		errB     error
		startCh  = make(chan struct{})
	)
	wg.Add(2)
	go func() {
		defer wg.Done()
		<-startCh
		resA, errA = svcA.TriggerRegionFailover(ctx, req)
	}()
	go func() {
		defer wg.Done()
		<-startCh
		resB, errB = svcB.TriggerRegionFailover(ctx, req)
	}()
	close(startCh)
	wg.Wait()

	if errA != nil || errB != nil {
		t.Fatalf("unexpected errors: errA=%v errB=%v", errA, errB)
	}
	if resA.NewEpoch != 2 || resB.NewEpoch != 2 {
		t.Fatalf("expected both results at epoch 2 (single execution), got A=%d B=%d", resA.NewEpoch, resB.NewEpoch)
	}
	if resA.Replayed == resB.Replayed {
		t.Fatalf("expected exactly one fresh execution and one replay, got A.Replayed=%v B.Replayed=%v", resA.Replayed, resB.Replayed)
	}
	finalTarget, err := sharedRepo.GetLease(ctx, ws, "eu-west-1")
	if err != nil || finalTarget.FailoverCount != 1 || finalTarget.Epoch != 2 {
		t.Fatalf("expected failover_count=1 epoch=2, got %+v err=%v", finalTarget, err)
	}
}

// Compile-time check that *repo.PGXFailoverRepository satisfies app.TransactionalOutboxFailoverRepository.
var _ app.TransactionalOutboxFailoverRepository = (*repo.PGXFailoverRepository)(nil)

type flakyOutboxWriter struct {
	mu       sync.Mutex
	inner    *kernel.InMemoryOutboxStore
	failNext int32
	appends  int
	lastID   string
}

func (f *flakyOutboxWriter) Append(ctx context.Context, rec kernel.OutboxRecord) error {
	f.mu.Lock()
	f.appends++
	f.lastID = rec.ID
	shouldFail := f.failNext > 0
	if shouldFail {
		f.failNext--
	}
	f.mu.Unlock()
	if shouldFail {
		return errors.New("transient outbox append failure")
	}
	return f.inner.Append(ctx, rec)
}

func TestFailoverReplayRecoversFromTransientOutboxAppendFailureWithoutDuplicates(t *testing.T) {
	ctx := context.Background()
	ws := contracts.WorkspaceID("11111111-1111-1111-1111-111111111111")
	uuidV5Pattern := regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-5[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)

	pub := kernel.NewInMemoryEventPublisher()
	store := kernel.NewInMemoryOutboxStore()
	flaky := &flakyOutboxWriter{inner: store, failNext: 1}
	failoverRepo := repo.NewInMemoryFailoverRepo()
	svc := app.NewFailoverService(failoverRepo, nil, pub).WithOutboxStore(flaky)

	lease, err := svc.AcquireLease(ctx, domain.AcquireLeaseRequest{
		WorkspaceID:      ws,
		Region:           "us-east-1",
		LeaderInstanceID: "cp-us-1",
		TTL:              45 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}

	req := domain.TriggerFailoverRequest{
		WorkspaceID:      ws,
		SourceRegion:     "us-east-1",
		TargetRegion:     "eu-west-1",
		TargetInstanceID: "cp-eu-1",
		ExpectedEpoch:    lease.Epoch,
		LeaseToken:       lease.LeaseToken,
		IdempotencyKey:   "fo-retry-recover-1",
	}

	// Attempt 1: failover commits in repo, then outbox Append fails transiently.
	if _, err := svc.TriggerRegionFailover(ctx, req); err == nil || !errors.Is(err, errors.Unwrap(err)) && err.Error() != "transient outbox append failure" {
		t.Fatalf("expected transient outbox failure on attempt 1, got %v", err)
	}
	firstEventID := flaky.lastID
	if !uuidV5Pattern.MatchString(firstEventID) {
		t.Fatalf("expected canonical RFC 4122 UUIDv5 event ID, got %q", firstEventID)
	}

	// Attempt 2: replay returns replayed=true AND still idempotently appends the event with the SAME deterministic ID.
	res2, err := svc.TriggerRegionFailover(ctx, req)
	if err != nil {
		t.Fatalf("expected retry replay to recover outbox append, got %v", err)
	}
	if !res2.Replayed || res2.NewEpoch != 2 {
		t.Fatalf("expected replayed=true epoch=2, got %+v", res2)
	}
	if flaky.lastID != firstEventID {
		t.Fatalf("expected deterministic event ID %q on replay, got %q", firstEventID, flaky.lastID)
	}

	// Attempt 3: replaying after a successful append MUST NOT duplicate outbox events.
	res3, err := svc.TriggerRegionFailover(ctx, req)
	if err != nil || !res3.Replayed {
		t.Fatalf("expected idempotent replay on attempt 3, got res=%+v err=%v", res3, err)
	}

	relay := kernel.NewOutboxRelay(store, pub, 10, time.Second, 5*time.Second)
	stats, err := relay.DispatchBatch(ctx)
	if err != nil || stats.Published != 1 {
		t.Fatalf("expected exactly 1 relayed failover event, got stats=%+v err=%v", stats, err)
	}
	if len(pub.Events()) != 1 || pub.Events()[0].ID != firstEventID || pub.Events()[0].Type != app.EventTypeRegionFailover {
		t.Fatalf("unexpected relayed event: %+v", pub.Events())
	}
}

type fakeTxOutboxFailoverRepo struct {
	*repo.InMemoryFailoverRepo
	txCalls        int
	buildOutboxRec kernel.OutboxRecord
}

func (f *fakeTxOutboxFailoverRepo) ExecuteFailoverAtomicWithOutbox(
	ctx context.Context,
	req domain.TriggerFailoverRequest,
	newLeaseToken string,
	buildOutbox func(sourceLease, targetLease domain.RegionLease) (kernel.OutboxRecord, error),
) (domain.RegionLease, domain.RegionLease, bool, error) {
	f.txCalls++
	src, dst, replayed, err := f.InMemoryFailoverRepo.ExecuteFailoverAtomic(ctx, req, newLeaseToken)
	if err != nil {
		return src, dst, replayed, err
	}
	if !replayed && buildOutbox != nil {
		rec, bErr := buildOutbox(src, dst)
		if bErr != nil {
			return domain.RegionLease{}, domain.RegionLease{}, false, bErr
		}
		f.buildOutboxRec = rec
	}
	return src, dst, replayed, nil
}

func TestFailoverServiceUsesTransactionalOutboxRepoWithoutDoubleAppend(t *testing.T) {
	ctx := context.Background()
	ws := contracts.WorkspaceID("11111111-1111-1111-1111-111111111111")
	uuidV5Pattern := regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-5[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)

	fakeRepo := &fakeTxOutboxFailoverRepo{InMemoryFailoverRepo: repo.NewInMemoryFailoverRepo()}
	outbox := kernel.NewInMemoryOutboxStore()
	spyOutbox := &flakyOutboxWriter{inner: outbox}
	pub := kernel.NewInMemoryEventPublisher()
	svc := app.NewFailoverService(fakeRepo, nil, pub).WithOutboxStore(spyOutbox)

	lease, err := svc.AcquireLease(ctx, domain.AcquireLeaseRequest{
		WorkspaceID:      ws,
		Region:           "us-east-1",
		LeaderInstanceID: "cp-us-1",
		TTL:              45 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}

	res, err := svc.TriggerRegionFailover(ctx, domain.TriggerFailoverRequest{
		WorkspaceID:      ws,
		SourceRegion:     "us-east-1",
		TargetRegion:     "eu-west-1",
		TargetInstanceID: "cp-eu-1",
		ExpectedEpoch:    lease.Epoch,
		LeaseToken:       lease.LeaseToken,
		IdempotencyKey:   "fo-tx-outbox-1",
	})
	if err != nil || res.NewEpoch != 2 {
		t.Fatalf("failover failed: res=%+v err=%v", res, err)
	}
	if fakeRepo.txCalls != 1 {
		t.Fatalf("expected ExecuteFailoverAtomicWithOutbox to be called once, got %d", fakeRepo.txCalls)
	}
	if spyOutbox.appends != 0 {
		t.Fatalf("expected FailoverService NOT to call outboxStore.Append when tx-outbox repo committed it, got %d", spyOutbox.appends)
	}
	if !uuidV5Pattern.MatchString(fakeRepo.buildOutboxRec.ID) {
		t.Fatalf("expected canonical UUIDv5 outbox record ID, got %q", fakeRepo.buildOutboxRec.ID)
	}
	var decoded kernel.CloudEvent
	if err := json.Unmarshal(fakeRepo.buildOutboxRec.Payload, &decoded); err != nil {
		t.Fatalf("expected valid CloudEvent JSON payload, got %v", err)
	}
	if decoded.ID != fakeRepo.buildOutboxRec.ID || decoded.Type != app.EventTypeRegionFailover {
		t.Fatalf("unexpected outbox CloudEvent: %+v", decoded)
	}
	if len(pub.Events()) != 0 {
		t.Fatalf("expected 0 direct publishes when outboxStore is configured, got %d", len(pub.Events()))
	}
}
