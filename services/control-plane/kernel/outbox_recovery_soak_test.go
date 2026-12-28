package kernel_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/DRAG0NM/Intermind/services/control-plane/kernel"
	"github.com/DRAG0NM/Intermind/services/control-plane/pkg/contracts"
)

type recoveryOutboxStore struct {
	inner *kernel.InMemoryOutboxStore

	mu                sync.Mutex
	claimNow          map[string]time.Time
	injectClaimLost   map[string]bool
	claimLostInjected int
	publishedIDs      map[string]struct{}
	backoffs          []time.Duration
}

func newRecoveryOutboxStore(inner *kernel.InMemoryOutboxStore, injectClaimLost map[string]bool) *recoveryOutboxStore {
	return &recoveryOutboxStore{
		inner:           inner,
		claimNow:        make(map[string]time.Time),
		injectClaimLost: injectClaimLost,
		publishedIDs:    make(map[string]struct{}),
	}
}

func (s *recoveryOutboxStore) Append(ctx context.Context, record kernel.OutboxRecord) error {
	return s.inner.Append(ctx, record)
}

func (s *recoveryOutboxStore) ListUnpublished(ctx context.Context, now time.Time, limit int) ([]kernel.OutboxRecord, error) {
	recs, err := s.inner.ListUnpublished(ctx, now, limit)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	for _, r := range recs {
		s.claimNow[r.ID] = now
	}
	s.mu.Unlock()
	return recs, nil
}

func (s *recoveryOutboxStore) MarkPublished(ctx context.Context, id string, publishedAt time.Time) error {
	if err := s.inner.MarkPublished(ctx, id, publishedAt); err != nil {
		return err
	}
	s.mu.Lock()
	s.publishedIDs[id] = struct{}{}
	inject := s.injectClaimLost[id]
	if inject {
		delete(s.injectClaimLost, id)
		s.claimLostInjected++
	}
	s.mu.Unlock()
	if inject {
		// Simulates a peer committing the same row just ahead of this worker's stale update.
		return kernel.ErrOutboxClaimLost
	}
	return nil
}

func (s *recoveryOutboxStore) MarkFailed(ctx context.Context, id string, errMsg string, nextRetryAt time.Time, attempts int) error {
	s.mu.Lock()
	if base, ok := s.claimNow[id]; ok {
		s.backoffs = append(s.backoffs, nextRetryAt.Sub(base))
	}
	s.mu.Unlock()
	return s.inner.MarkFailed(ctx, id, errMsg, nextRetryAt, attempts)
}

func (s *recoveryOutboxStore) PublishedCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.publishedIDs)
}

func (s *recoveryOutboxStore) Snapshot() (claimLost int, backoffs []time.Duration) {
	s.mu.Lock()
	defer s.mu.Unlock()
	cp := make([]time.Duration, len(s.backoffs))
	copy(cp, s.backoffs)
	return s.claimLostInjected, cp
}

type recoveryFaultPublisher struct {
	mu                sync.Mutex
	remainingFailures map[string]int
	injectedFailures  int
	events            []kernel.CloudEvent
}

func (p *recoveryFaultPublisher) Publish(_ context.Context, evt kernel.CloudEvent) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if rem := p.remainingFailures[evt.ID]; rem > 0 {
		p.remainingFailures[evt.ID] = rem - 1
		p.injectedFailures++
		return errors.New("transient broker timeout")
	}
	p.events = append(p.events, evt)
	return nil
}

func (p *recoveryFaultPublisher) Snapshot() (failures int, events []kernel.CloudEvent) {
	p.mu.Lock()
	defer p.mu.Unlock()
	cp := make([]kernel.CloudEvent, len(p.events))
	copy(cp, p.events)
	return p.injectedFailures, cp
}

func TestOutboxRelayCrashRecoverySoak(t *testing.T) {
	const (
		totalEvents = 600
		numWorkers  = 4
		batchSize   = 25
		baseBackoff = 5 * time.Millisecond
		maxBackoff  = 25 * time.Millisecond
	)

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	secret := []byte("outbox-recovery-soak-secret-32by")
	wrongSecret := []byte("wrong-recovery-soak-secret-00000")

	workspaces := []contracts.WorkspaceID{
		"ws_rec_alpha",
		"ws_rec_beta",
		"ws_rec_gamma",
		"ws_rec_delta",
	}

	innerStore := kernel.NewInMemoryOutboxStore().WithLeaseDuration(5 * time.Second)
	injectClaimLost := make(map[string]bool)
	remainingFailures := make(map[string]int)
	expectedIDs := make(map[string]contracts.WorkspaceID, totalEvents)

	expectedFailed := 0
	expectedClaimLost := 0

	for i := 0; i < totalEvents; i++ {
		ws := workspaces[i%len(workspaces)]
		evt, err := kernel.NewCloudEvent(
			ws,
			"urn:intermind:cp:recovery-soak",
			"topology.entity.upserted.v1",
			fmt.Sprintf("intermind.v1.%s.topology.entity_upserted", ws),
			map[string]any{"seq": i, "recovery_soak": true},
		)
		if err != nil {
			t.Fatalf("new cloud event %d: %v", i, err)
		}
		payload, err := json.Marshal(evt)
		if err != nil {
			t.Fatalf("marshal cloud event %d: %v", i, err)
		}
		if err := innerStore.Append(ctx, kernel.OutboxRecord{
			ID:           evt.ID,
			WorkspaceID:  evt.WorkspaceID,
			EventType:    evt.Type,
			Subject:      evt.Subject,
			AggregateURN: fmt.Sprintf("urn:service:recovery/%03d", i),
			Payload:      payload,
			CreatedAt:    evt.Time,
		}); err != nil {
			t.Fatalf("append outbox record %d: %v", i, err)
		}
		expectedIDs[evt.ID] = ws

		if i%15 == 0 {
			remainingFailures[evt.ID] = 2
			expectedFailed += 2
		} else if i%5 == 0 {
			remainingFailures[evt.ID] = 1
			expectedFailed++
		}
		if i%10 == 3 {
			injectClaimLost[evt.ID] = true
			expectedClaimLost++
		}
	}

	store := newRecoveryOutboxStore(innerStore, injectClaimLost)
	pub := &recoveryFaultPublisher{remainingFailures: remainingFailures}

	type workerResult struct {
		id    int
		stats kernel.RelayStats
		err   error
	}
	results := make([]workerResult, numWorkers)
	var panics atomic.Int64
	start := make(chan struct{})
	var wg sync.WaitGroup

	for w := 0; w < numWorkers; w++ {
		wg.Add(1)
		go func(workerID int) {
			defer wg.Done()
			defer func() {
				if r := recover(); r != nil {
					panics.Add(1)
					results[workerID] = workerResult{id: workerID, err: fmt.Errorf("worker panic: %v", r)}
				}
			}()
			relay := kernel.NewOutboxRelay(store, pub, batchSize, baseBackoff, maxBackoff).
				WithMaxDrainBatches(4).
				WithSigningSecret(secret)
			<-start

			var agg kernel.RelayStats
			for store.PublishedCount() < totalEvents {
				if ctx.Err() != nil {
					results[workerID] = workerResult{id: workerID, stats: agg, err: ctx.Err()}
					return
				}
				st, err := relay.DrainTick(ctx)
				agg.Attempted += st.Attempted
				agg.Published += st.Published
				agg.Failed += st.Failed
				agg.ClaimLost += st.ClaimLost
				if err != nil {
					results[workerID] = workerResult{id: workerID, stats: agg, err: err}
					return
				}
				if st.Published == 0 && st.ClaimLost == 0 {
					time.Sleep(baseBackoff)
				}
			}
			results[workerID] = workerResult{id: workerID, stats: agg}
		}(w)
	}

	close(start)
	wg.Wait()

	if panics.Load() != 0 {
		t.Fatalf("expected 0 worker panics, got %d", panics.Load())
	}

	var totalStats kernel.RelayStats
	for _, res := range results {
		if res.err != nil {
			t.Fatalf("worker %d failed: %v", res.id, res.err)
		}
		totalStats.Attempted += res.stats.Attempted
		totalStats.Published += res.stats.Published
		totalStats.Failed += res.stats.Failed
		totalStats.ClaimLost += res.stats.ClaimLost
	}

	claimLostInjected, backoffs := store.Snapshot()
	injectedFailures, events := pub.Snapshot()

	if totalStats.Failed != expectedFailed || injectedFailures != expectedFailed {
		t.Fatalf("transient failure count mismatch: stats.Failed=%d injected=%d want=%d",
			totalStats.Failed, injectedFailures, expectedFailed)
	}
	if totalStats.ClaimLost != expectedClaimLost || claimLostInjected != expectedClaimLost {
		t.Fatalf("claim-lost contention mismatch: stats.ClaimLost=%d injected=%d want=%d",
			totalStats.ClaimLost, claimLostInjected, expectedClaimLost)
	}
	if totalStats.Published+totalStats.ClaimLost != totalEvents {
		t.Fatalf("completion mismatch: published=%d claim_lost=%d total=%d want=%d",
			totalStats.Published, totalStats.ClaimLost, totalStats.Published+totalStats.ClaimLost, totalEvents)
	}

	if len(backoffs) != expectedFailed {
		t.Fatalf("expected %d recorded backoff delays, got %d", expectedFailed, len(backoffs))
	}
	var minBackoff, maxObserved time.Duration
	for i, d := range backoffs {
		if d < baseBackoff || d > maxBackoff {
			t.Fatalf("backoff[%d]=%s out of bounds [%s, %s]", i, d, baseBackoff, maxBackoff)
		}
		if i == 0 || d < minBackoff {
			minBackoff = d
		}
		if d > maxObserved {
			maxObserved = d
		}
	}
	if maxObserved <= baseBackoff {
		t.Fatalf("expected exponential backoff growth above baseBackoff=%s, maxObserved=%s", baseBackoff, maxObserved)
	}

	remaining, err := innerStore.ListUnpublished(ctx, time.Now().UTC().Add(time.Minute), 10)
	if err != nil {
		t.Fatalf("check remaining unpublished: %v", err)
	}
	if len(remaining) != 0 {
		t.Fatalf("expected 0 remaining unpublished records, got %d", len(remaining))
	}

	seen := make(map[string]int, totalEvents)
	perWS := make(map[contracts.WorkspaceID]int, len(workspaces))
	duplicates := 0
	for i, evt := range events {
		seen[evt.ID]++
		if seen[evt.ID] > 1 {
			duplicates++
		}
		wantWS, ok := expectedIDs[evt.ID]
		if !ok {
			t.Fatalf("event %d has unexpected ID %q", i, evt.ID)
		}
		if evt.WorkspaceID != wantWS {
			t.Fatalf("event %d workspace mismatch: got %s, want %s", i, evt.WorkspaceID, wantWS)
		}
		perWS[evt.WorkspaceID]++
		if !kernel.VerifyCloudEventSignature(evt, secret) {
			t.Fatalf("event %d (%s) failed HMAC-SHA256 verification", i, evt.ID)
		}
		if kernel.VerifyCloudEventSignature(evt, wrongSecret) {
			t.Fatalf("event %d (%s) unexpectedly verified with wrong secret", i, evt.ID)
		}
	}

	if len(events) != totalEvents || len(seen) != totalEvents || duplicates != 0 {
		t.Fatalf("exact-once violation: delivered=%d unique=%d duplicates=%d want=%d/%d/0",
			len(events), len(seen), duplicates, totalEvents, totalEvents)
	}
	for _, ws := range workspaces {
		if perWS[ws] != totalEvents/len(workspaces) {
			t.Fatalf("workspace %s event count mismatch: got %d, want %d", ws, perWS[ws], totalEvents/len(workspaces))
		}
	}

	t.Logf("outbox recovery soak ok: workers=%d workspaces=%d total=%d attempted=%d published=%d failed=%d claim_lost=%d backoff=[%s,%s] duplicates=0",
		numWorkers, len(workspaces), totalEvents, totalStats.Attempted, totalStats.Published, totalStats.Failed, totalStats.ClaimLost, minBackoff, maxObserved)
}
