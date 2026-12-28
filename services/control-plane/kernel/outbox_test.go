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

type stubOutboxStore struct {
	records        []kernel.OutboxRecord
	lastLimit      int
	markPubErrByID map[string]error
	publishedIDs   []string
	failedRetries  map[string]time.Time
}

func (s *stubOutboxStore) Append(_ context.Context, _ kernel.OutboxRecord) error { return nil }

func (s *stubOutboxStore) ListUnpublished(_ context.Context, _ time.Time, limit int) ([]kernel.OutboxRecord, error) {
	s.lastLimit = limit
	return s.records, nil
}

func (s *stubOutboxStore) MarkPublished(_ context.Context, id string, _ time.Time) error {
	if err, ok := s.markPubErrByID[id]; ok {
		return err
	}
	s.publishedIDs = append(s.publishedIDs, id)
	return nil
}

func (s *stubOutboxStore) MarkFailed(_ context.Context, id string, _ string, nextRetryAt time.Time, _ int) error {
	if s.failedRetries == nil {
		s.failedRetries = make(map[string]time.Time)
	}
	s.failedRetries[id] = nextRetryAt
	return nil
}

func makeTestOutboxRecord(t *testing.T, id string) kernel.OutboxRecord {
	t.Helper()
	evt, err := kernel.NewCloudEvent("ws_prod_01", "urn:intermind:cp:topology", "topology.entity.upserted.v1", "intermind.v1.ws_prod_01.topology.entity_upserted", map[string]any{"id": id})
	if err != nil {
		t.Fatal(err)
	}
	evt.ID = id
	payload, err := json.Marshal(evt)
	if err != nil {
		t.Fatal(err)
	}
	return kernel.OutboxRecord{
		ID:           id,
		WorkspaceID:  evt.WorkspaceID,
		EventType:    evt.Type,
		Subject:      evt.Subject,
		AggregateURN: "urn:k8s:prod/svc/api",
		Payload:      payload,
		CreatedAt:    evt.Time,
		Attempts:     1,
	}
}

func TestOutboxRelayContinuesAfterClaimLostAndReturnsOtherStoreErrors(t *testing.T) {
	ctx := context.Background()
	store := &stubOutboxStore{
		records: []kernel.OutboxRecord{
			makeTestOutboxRecord(t, "rec-1"),
			makeTestOutboxRecord(t, "rec-2"),
		},
		markPubErrByID: map[string]error{
			"rec-1": kernel.ErrOutboxClaimLost,
		},
	}
	pub := kernel.NewInMemoryEventPublisher()
	relay := kernel.NewOutboxRelay(store, pub, 10, time.Second, 5*time.Second)

	stats, err := relay.DispatchBatch(ctx)
	if err != nil {
		t.Fatalf("expected nil error when claim lost on rec-1, got %v", err)
	}
	if stats.Attempted != 2 || stats.ClaimLost != 1 || stats.Published != 1 || stats.Failed != 0 {
		t.Fatalf("unexpected stats: %+v", stats)
	}
	if len(store.publishedIDs) != 1 || store.publishedIDs[0] != "rec-2" {
		t.Fatalf("expected only rec-2 published, got %v", store.publishedIDs)
	}

	// Non-claim-lost store errors still abort and return cleanly.
	boom := errors.New("db write failed")
	store2 := &stubOutboxStore{
		records: []kernel.OutboxRecord{
			makeTestOutboxRecord(t, "rec-err"),
			makeTestOutboxRecord(t, "rec-after"),
		},
		markPubErrByID: map[string]error{
			"rec-err": boom,
		},
	}
	relay2 := kernel.NewOutboxRelay(store2, pub, 10, time.Second, 5*time.Second)
	if _, err := relay2.DispatchBatch(ctx); !errors.Is(err, boom) {
		t.Fatalf("expected wrapped store error %v, got %v", boom, err)
	}
}

func TestOutboxRelayClampsBatchSizeAndNormalizesBackoff(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)
	rec := makeTestOutboxRecord(t, "rec-backoff")
	rec.Attempts = 3

	store := &stubOutboxStore{
		records: []kernel.OutboxRecord{rec},
	}
	pub := &flakyPublisher{failCount: 1, transientEr: errors.New("transient")}
	relay := kernel.NewOutboxRelay(store, pub, kernel.MaxOutboxBatchSize+250, 10*time.Second, 2*time.Second).WithClock(func() time.Time {
		return now
	})

	stats, err := relay.DispatchBatch(ctx)
	if err != nil {
		t.Fatalf("DispatchBatch unexpected error: %v", err)
	}
	if store.lastLimit != kernel.MaxOutboxBatchSize {
		t.Fatalf("expected batchSize clamped to %d, got %d", kernel.MaxOutboxBatchSize, store.lastLimit)
	}
	if stats.Failed != 1 {
		t.Fatalf("expected 1 failed record, got %+v", stats)
	}
	wantRetry := now.Add(10 * time.Second)
	if got := store.failedRetries["rec-backoff"]; !got.Equal(wantRetry) {
		t.Fatalf("expected normalized maxBackoff==baseBackoff retry at %s, got %s", wantRetry, got)
	}
}

func appendNTestRecords(t *testing.T, ctx context.Context, store *kernel.InMemoryOutboxStore, n int) {
	t.Helper()
	for i := 0; i < n; i++ {
		rec := makeTestOutboxRecord(t, "drain-rec-"+time.Now().UTC().Format("150405.000000000")+"-"+string(rune('a'+(i%26)))+"-"+itoa(i))
		if err := store.Append(ctx, rec); err != nil {
			t.Fatalf("append record %d: %v", i, err)
		}
	}
}

func itoa(v int) string {
	if v == 0 {
		return "0"
	}
	buf := make([]byte, 0, 12)
	for v > 0 {
		buf = append(buf, byte('0'+v%10))
		v /= 10
	}
	for i, j := 0, len(buf)-1; i < j; i, j = i+1, j-1 {
		buf[i], buf[j] = buf[j], buf[i]
	}
	return string(buf)
}

func TestOutboxRelayDrainTickDrainsBacklogInSingleTick(t *testing.T) {
	ctx := context.Background()
	const batchSize = 5
	const total = 3 * batchSize

	store := kernel.NewInMemoryOutboxStore()
	appendNTestRecords(t, ctx, store, total)
	pub := kernel.NewInMemoryEventPublisher()
	relay := kernel.NewOutboxRelay(store, pub, batchSize, time.Second, 5*time.Second)

	stats, err := relay.DrainTick(ctx)
	if err != nil {
		t.Fatalf("DrainTick unexpected error: %v", err)
	}
	if stats.Attempted != total || stats.Published != total || stats.Failed != 0 || stats.ClaimLost != 0 {
		t.Fatalf("expected all %d records drained in single DrainTick, got %+v", total, stats)
	}
	if got := len(pub.Events()); got != total {
		t.Fatalf("expected %d published events, got %d", total, got)
	}
}

type countingStubOutboxStore struct {
	mu      sync.Mutex
	calls   int
	records []kernel.OutboxRecord
}

func (s *countingStubOutboxStore) Append(_ context.Context, _ kernel.OutboxRecord) error { return nil }

func (s *countingStubOutboxStore) ListUnpublished(_ context.Context, _ time.Time, _ int) ([]kernel.OutboxRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.calls++
	return s.records, nil
}

func (s *countingStubOutboxStore) MarkPublished(_ context.Context, _ string, _ time.Time) error {
	return nil
}

func (s *countingStubOutboxStore) MarkFailed(_ context.Context, _ string, _ string, _ time.Time, _ int) error {
	return nil
}

func TestOutboxRelayDrainTickStopsOnFailingPublisher(t *testing.T) {
	ctx := context.Background()
	const batchSize = 5

	records := make([]kernel.OutboxRecord, batchSize)
	for i := 0; i < batchSize; i++ {
		records[i] = makeTestOutboxRecord(t, "fail-rec-"+itoa(i))
	}
	store := &countingStubOutboxStore{records: records}
	pub := &flakyPublisher{failCount: batchSize * 10, transientEr: errors.New("broker unavailable")}
	relay := kernel.NewOutboxRelay(store, pub, batchSize, time.Second, 5*time.Second).WithMaxDrainBatches(8)

	stats, err := relay.DrainTick(ctx)
	if err != nil {
		t.Fatalf("DrainTick unexpected error: %v", err)
	}
	if store.calls != 1 {
		t.Fatalf("expected DrainTick to stop after 1 ListUnpublished call on failing publisher, got %d", store.calls)
	}
	if stats.Attempted != batchSize || stats.Failed != batchSize || stats.Published != 0 {
		t.Fatalf("expected DrainTick to stop after 1 failing batch (%d), got %+v", batchSize, stats)
	}
}

func TestOutboxRelayDrainTickStopsWhenAllClaimsLost(t *testing.T) {
	ctx := context.Background()
	const batchSize = 3

	records := make([]kernel.OutboxRecord, batchSize)
	markErr := make(map[string]error, batchSize)
	for i := 0; i < batchSize; i++ {
		id := "lost-rec-" + itoa(i)
		records[i] = makeTestOutboxRecord(t, id)
		markErr[id] = kernel.ErrOutboxClaimLost
	}
	calls := 0
	store := &claimLostCountingStore{
		records:        records,
		markPubErrByID: markErr,
		onList:         func() { calls++ },
	}
	pub := kernel.NewInMemoryEventPublisher()
	relay := kernel.NewOutboxRelay(store, pub, batchSize, time.Second, 5*time.Second).WithMaxDrainBatches(8)

	stats, err := relay.DrainTick(ctx)
	if err != nil {
		t.Fatalf("DrainTick unexpected error: %v", err)
	}
	if calls != 1 {
		t.Fatalf("expected DrainTick to stop after 1 batch when all claims lost, got %d calls", calls)
	}
	if stats.Attempted != batchSize || stats.ClaimLost != batchSize || stats.Published != 0 {
		t.Fatalf("unexpected stats: %+v", stats)
	}
}

type claimLostCountingStore struct {
	records        []kernel.OutboxRecord
	markPubErrByID map[string]error
	onList         func()
}

func (s *claimLostCountingStore) Append(_ context.Context, _ kernel.OutboxRecord) error { return nil }
func (s *claimLostCountingStore) ListUnpublished(_ context.Context, _ time.Time, _ int) ([]kernel.OutboxRecord, error) {
	if s.onList != nil {
		s.onList()
	}
	return s.records, nil
}
func (s *claimLostCountingStore) MarkPublished(_ context.Context, id string, _ time.Time) error {
	return s.markPubErrByID[id]
}
func (s *claimLostCountingStore) MarkFailed(_ context.Context, _ string, _ string, _ time.Time, _ int) error {
	return nil
}

func TestOutboxRelayDrainTickRespectsMaxDrainBatchesCapAndClamp(t *testing.T) {
	ctx := context.Background()
	const batchSize = 4
	const total = 5 * batchSize

	store := kernel.NewInMemoryOutboxStore()
	appendNTestRecords(t, ctx, store, total)
	pub := kernel.NewInMemoryEventPublisher()
	relay := kernel.NewOutboxRelay(store, pub, batchSize, time.Second, 5*time.Second).WithMaxDrainBatches(2)

	stats, err := relay.DrainTick(ctx)
	if err != nil {
		t.Fatalf("DrainTick unexpected error: %v", err)
	}
	if stats.Attempted != 2*batchSize || stats.Published != 2*batchSize {
		t.Fatalf("expected DrainTick capped at 2 batches (%d), got %+v", 2*batchSize, stats)
	}

	// WithMaxDrainBatches clamps <=0 to 1.
	relayOne := kernel.NewOutboxRelay(store, pub, batchSize, time.Second, 5*time.Second).WithMaxDrainBatches(0)
	statsOne, err := relayOne.DrainTick(ctx)
	if err != nil {
		t.Fatalf("DrainTick clamped to 1 unexpected error: %v", err)
	}
	if statsOne.Attempted != batchSize || statsOne.Published != batchSize {
		t.Fatalf("expected WithMaxDrainBatches(0) to clamp to 1 batch (%d), got %+v", batchSize, statsOne)
	}
}

type failingMarkFailedStore struct {
	records []kernel.OutboxRecord
	err     error
}

func (s *failingMarkFailedStore) Append(_ context.Context, _ kernel.OutboxRecord) error { return nil }
func (s *failingMarkFailedStore) ListUnpublished(_ context.Context, _ time.Time, _ int) ([]kernel.OutboxRecord, error) {
	return s.records, nil
}
func (s *failingMarkFailedStore) MarkPublished(_ context.Context, _ string, _ time.Time) error {
	return nil
}
func (s *failingMarkFailedStore) MarkFailed(_ context.Context, _ string, _ string, _ time.Time, _ int) error {
	return s.err
}

func TestOutboxRelayPropagatesMarkFailedErrorsAndHandlesClaimLost(t *testing.T) {
	ctx := context.Background()
	rec := makeTestOutboxRecord(t, "rec-mf")
	pub := &flakyPublisher{failCount: 5, transientEr: errors.New("broker down")}

	// Unexpected MarkFailed error must propagate cleanly.
	dbErr := errors.New("db mark failed boom")
	storeErr := &failingMarkFailedStore{records: []kernel.OutboxRecord{rec}, err: dbErr}
	relayErr := kernel.NewOutboxRelay(storeErr, pub, 5, time.Second, 5*time.Second)
	if _, err := relayErr.DispatchBatch(ctx); !errors.Is(err, dbErr) {
		t.Fatalf("expected MarkFailed error %v to propagate, got %v", dbErr, err)
	}

	// ErrOutboxClaimLost on MarkFailed increments ClaimLost and returns nil.
	storeLost := &failingMarkFailedStore{records: []kernel.OutboxRecord{rec}, err: kernel.ErrOutboxClaimLost}
	relayLost := kernel.NewOutboxRelay(storeLost, pub, 5, time.Second, 5*time.Second)
	stats, err := relayLost.DispatchBatch(ctx)
	if err != nil {
		t.Fatalf("expected nil error on MarkFailed claim lost, got %v", err)
	}
	if stats.ClaimLost != 1 || stats.Failed != 0 {
		t.Fatalf("expected ClaimLost=1 Failed=0, got %+v", stats)
	}
}
