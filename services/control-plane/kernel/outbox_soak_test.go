package kernel_test

import (
	"context"
	"encoding/json"
	"fmt"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/DRAG0NM/Intermind/services/control-plane/kernel"
	"github.com/DRAG0NM/Intermind/services/control-plane/pkg/contracts"
)

type soakRecordingPublisher struct {
	mu     sync.Mutex
	events []kernel.CloudEvent
	onPub  func()
}

func (p *soakRecordingPublisher) Publish(_ context.Context, evt kernel.CloudEvent) error {
	p.mu.Lock()
	p.events = append(p.events, evt)
	p.mu.Unlock()
	if p.onPub != nil {
		p.onPub()
	}
	return nil
}

func (p *soakRecordingPublisher) Events() []kernel.CloudEvent {
	p.mu.Lock()
	defer p.mu.Unlock()
	cp := make([]kernel.CloudEvent, len(p.events))
	copy(cp, p.events)
	return cp
}

func TestOutboxRelayMultiWorkerSoakExactlyOnce(t *testing.T) {
	const (
		totalEvents = 500
		numWorkers  = 4
		batchSize   = 25
	)

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	secret := []byte("outbox-soak-hmac-signing-secret-32by")
	wrongSecret := []byte("wrong-hmac-signing-secret-0000000000")

	store := kernel.NewInMemoryOutboxStore().WithLeaseDuration(5 * time.Second)
	expectedIDs := make(map[string]struct{}, totalEvents)
	workspaces := []contracts.WorkspaceID{
		"ws_soak_alpha",
		"ws_soak_beta",
		"ws_soak_gamma",
		"ws_soak_delta",
	}

	for i := 0; i < totalEvents; i++ {
		ws := workspaces[i%len(workspaces)]
		evt, err := kernel.NewCloudEvent(
			ws,
			"urn:intermind:cp:soak",
			"topology.entity.upserted.v1",
			fmt.Sprintf("intermind.v1.%s.topology.entity_upserted", ws),
			map[string]any{"seq": i, "worker_test": true},
		)
		if err != nil {
			t.Fatalf("new cloud event %d: %v", i, err)
		}
		payload, err := json.Marshal(evt)
		if err != nil {
			t.Fatalf("marshal cloud event %d: %v", i, err)
		}
		if err := store.Append(ctx, kernel.OutboxRecord{
			ID:           evt.ID,
			WorkspaceID:  evt.WorkspaceID,
			EventType:    evt.Type,
			Subject:      evt.Subject,
			AggregateURN: fmt.Sprintf("urn:service:soak/%03d", i),
			Payload:      payload,
			CreatedAt:    evt.Time,
		}); err != nil {
			t.Fatalf("append outbox record %d: %v", i, err)
		}
		expectedIDs[evt.ID] = struct{}{}
	}

	var publishedCount atomic.Int64
	pub := &soakRecordingPublisher{
		onPub: func() {
			publishedCount.Add(1)
		},
	}

	type workerResult struct {
		id    int
		stats kernel.RelayStats
		err   error
	}
	results := make([]workerResult, numWorkers)
	start := make(chan struct{})
	var wg sync.WaitGroup

	for w := 0; w < numWorkers; w++ {
		wg.Add(1)
		go func(workerID int) {
			defer wg.Done()
			relay := kernel.NewOutboxRelay(store, pub, batchSize, 10*time.Millisecond, 100*time.Millisecond).
				WithMaxDrainBatches(4).
				WithSigningSecret(secret)
			<-start

			var agg kernel.RelayStats
			for publishedCount.Load() < totalEvents {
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
				if st.Attempted == 0 {
					runtime.Gosched()
				}
			}
			results[workerID] = workerResult{id: workerID, stats: agg}
		}(w)
	}

	close(start)
	wg.Wait()

	var totalStats kernel.RelayStats
	for _, res := range results {
		if res.err != nil {
			t.Fatalf("worker %d failed: %v", res.id, res.err)
		}
		totalStats.Attempted += res.stats.Attempted
		totalStats.Published += res.stats.Published
		totalStats.Failed += res.stats.Failed
		totalStats.ClaimLost += res.stats.ClaimLost
		t.Logf("worker %d stats: attempted=%d published=%d failed=%d claim_lost=%d",
			res.id, res.stats.Attempted, res.stats.Published, res.stats.Failed, res.stats.ClaimLost)
	}

	if totalStats.Published != totalEvents || totalStats.Failed != 0 || totalStats.ClaimLost != 0 {
		t.Fatalf("unexpected aggregate relay stats: %+v (want published=%d)", totalStats, totalEvents)
	}

	remaining, err := store.ListUnpublished(ctx, time.Now().UTC(), 10)
	if err != nil {
		t.Fatalf("check remaining unpublished: %v", err)
	}
	if len(remaining) != 0 {
		t.Fatalf("expected 0 remaining unpublished records, got %d", len(remaining))
	}

	events := pub.Events()
	totalPublished := len(events)
	seen := make(map[string]int, totalEvents)
	duplicates := 0
	for i, evt := range events {
		seen[evt.ID]++
		if seen[evt.ID] > 1 {
			duplicates++
		}
		if _, ok := expectedIDs[evt.ID]; !ok {
			t.Fatalf("event %d has unexpected ID %q", i, evt.ID)
		}
		if !kernel.VerifyCloudEventSignature(evt, secret) {
			t.Fatalf("event %d (%s) failed HMAC-SHA256 verification", i, evt.ID)
		}
		if kernel.VerifyCloudEventSignature(evt, wrongSecret) {
			t.Fatalf("event %d (%s) unexpectedly verified with wrong secret", i, evt.ID)
		}
	}

	uniqueIDs := len(seen)
	if totalPublished != totalEvents || uniqueIDs != totalEvents || duplicates != 0 {
		t.Fatalf("exactly-once violation: totalPublished=%d uniqueIDs=%d duplicates=%d (want %d/%d/0)",
			totalPublished, uniqueIDs, duplicates, totalEvents, totalEvents)
	}
}
