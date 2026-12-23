package kernel_test

import (
	"context"
	"encoding/json"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/DRAG0NM/Intermind/services/control-plane/kernel"
)

type flakyPublisher struct {
	mu          sync.Mutex
	failCount   int
	calls       int
	published   []kernel.CloudEvent
	transientEr error
}

func (f *flakyPublisher) Publish(_ context.Context, evt kernel.CloudEvent) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	if f.calls <= f.failCount {
		return f.transientEr
	}
	f.published = append(f.published, evt)
	return nil
}

func TestOutboxRelayDeliversAfterTransientFailureAndIsIdempotent(t *testing.T) {
	ctx := context.Background()
	store := kernel.NewInMemoryOutboxStore()
	pub := &flakyPublisher{failCount: 1, transientEr: errors.New("nats temporarily unreachable")}

	evt, err := kernel.NewCloudEvent("ws_prod_01", "urn:intermind:cp:topology", "topology.entity.upserted.v1", "intermind.v1.ws_prod_01.topology.entity_upserted", map[string]any{"ok": true})
	if err != nil {
		t.Fatal(err)
	}
	payload, err := json.Marshal(evt)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Append(ctx, kernel.OutboxRecord{
		ID:           evt.ID,
		WorkspaceID:  evt.WorkspaceID,
		EventType:    evt.Type,
		Subject:      evt.Subject,
		AggregateURN: "urn:k8s:prod/svc/api",
		Payload:      payload,
		CreatedAt:    evt.Time,
	}); err != nil {
		t.Fatal(err)
	}

	curNow := time.Date(2026, 12, 22, 10, 0, 0, 0, time.UTC)
	relay := kernel.NewOutboxRelay(store, pub, 10, 5*time.Second, 30*time.Second).WithClock(func() time.Time {
		return curNow
	})

	// First attempt fails transiently and schedules backoff.
	stats, err := relay.DispatchBatch(ctx)
	if err != nil {
		t.Fatalf("DispatchBatch 1 unexpected error: %v", err)
	}
	if stats.Attempted != 1 || stats.Failed != 1 || stats.Published != 0 {
		t.Fatalf("unexpected stats after failure: %+v", stats)
	}

	// Before backoff elapses, record is skipped.
	curNow = curNow.Add(2 * time.Second)
	stats, err = relay.DispatchBatch(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if stats.Attempted != 0 {
		t.Fatalf("expected backoff skip, got %+v", stats)
	}

	// After backoff elapses, retry succeeds and marks published_at.
	curNow = curNow.Add(5 * time.Second)
	stats, err = relay.DispatchBatch(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if stats.Attempted != 1 || stats.Published != 1 || stats.Failed != 0 {
		t.Fatalf("unexpected stats after retry: %+v", stats)
	}
	rec, ok := store.Get(evt.ID)
	if !ok || rec.PublishedAt == nil {
		t.Fatalf("expected record to have published_at set, got %+v", rec)
	}

	// Subsequent dispatch does not republish (idempotent).
	stats, err = relay.DispatchBatch(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if stats.Attempted != 0 || len(pub.published) != 1 {
		t.Fatalf("expected single published event, stats=%+v published=%d", stats, len(pub.published))
	}
	// Idempotent MarkPublished call.
	if err := store.MarkPublished(ctx, evt.ID, curNow.Add(time.Minute)); err != nil {
		t.Fatalf("idempotent MarkPublished failed: %v", err)
	}
}

func TestConcurrentOutboxRelaysNeverDoublePublish(t *testing.T) {
	ctx := context.Background()
	store := kernel.NewInMemoryOutboxStore().WithLeaseDuration(30 * time.Second)
	pub := kernel.NewInMemoryEventPublisher()

	for i := 0; i < 20; i++ {
		evt, err := kernel.NewCloudEvent("ws_prod_01", "urn:intermind:cp:topology", "topology.entity.upserted.v1", "intermind.v1.ws_prod_01.topology.entity_upserted", map[string]any{"idx": i})
		if err != nil {
			t.Fatal(err)
		}
		payload, err := json.Marshal(evt)
		if err != nil {
			t.Fatal(err)
		}
		if err := store.Append(ctx, kernel.OutboxRecord{
			ID:           evt.ID,
			WorkspaceID:  evt.WorkspaceID,
			EventType:    evt.Type,
			Subject:      evt.Subject,
			AggregateURN: "urn:k8s:prod/svc/api",
			Payload:      payload,
			CreatedAt:    evt.Time,
		}); err != nil {
			t.Fatal(err)
		}
	}

	relayA := kernel.NewOutboxRelay(store, pub, 10, time.Second, 5*time.Second)
	relayB := kernel.NewOutboxRelay(store, pub, 10, time.Second, 5*time.Second)

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for i := 0; i < 5; i++ {
			_, _ = relayA.DispatchBatch(ctx)
		}
	}()
	go func() {
		defer wg.Done()
		for i := 0; i < 5; i++ {
			_, _ = relayB.DispatchBatch(ctx)
		}
	}()
	wg.Wait()

	if got := len(pub.Events()); got != 20 {
		t.Fatalf("expected exactly 20 published events across 2 concurrent relays (zero double-publish), got %d", got)
	}
}
