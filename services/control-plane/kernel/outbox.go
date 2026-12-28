package kernel

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/DRAG0NM/Intermind/services/control-plane/pkg/contracts"
)

// DefaultMaxInMemoryOutbox caps the InMemoryOutboxStore to prevent unbounded memory growth.
const DefaultMaxInMemoryOutbox = 4096

// MaxOutboxBatchSize caps the maximum batch size allowed for OutboxRelay.
const MaxOutboxBatchSize = 500

// ErrOutboxClaimLost is returned when MarkPublished or MarkFailed cannot update
// the expected row because its claim lease expired or it was already published.
var ErrOutboxClaimLost = errors.New("outbox claim lease lost or record already published")

// OutboxRecord mirrors a row written atomically to cp.outbox_events inside a
// domain database transaction before asynchronous NATS JetStream relay.
type OutboxRecord struct {
	ID             string
	WorkspaceID    contracts.WorkspaceID
	EventType      string
	Subject        string
	AggregateURN   string
	Payload        json.RawMessage
	CreatedAt      time.Time
	PublishedAt    *time.Time
	Attempts       int
	AttemptCount   int
	LastError      string
	NextRetryAt    time.Time
	ClaimOwner     string
	ClaimExpiresAt *time.Time
}

// OutboxWriter is the port for appending outbox records inside the caller's
// active database transaction.
type OutboxWriter interface {
	Append(ctx context.Context, record OutboxRecord) error
}

// OutboxStore persists outbox records and tracks relay publication state.
type OutboxStore interface {
	OutboxWriter
	ListUnpublished(ctx context.Context, now time.Time, limit int) ([]OutboxRecord, error)
	MarkPublished(ctx context.Context, id string, publishedAt time.Time) error
	MarkFailed(ctx context.Context, id string, errMsg string, nextRetryAt time.Time, attempts int) error
}

// RelayStats reports the outcome of a single OutboxRelay.DispatchBatch call.
type RelayStats struct {
	Attempted int
	Published int
	Failed    int
	ClaimLost int
}

// DefaultMaxConsecutiveDrainBatches caps the number of consecutive batches
// DrainTick will process in a single tick when a backlog exists.
const DefaultMaxConsecutiveDrainBatches = 16

// MaxConsecutiveDrainBatches is the hard upper bound for WithMaxDrainBatches.
const MaxConsecutiveDrainBatches = 64

// OutboxRelay drains unpublished outbox records and delivers them idempotently
// to an EventPublisher with exponential retry backoff.
type OutboxRelay struct {
	store           OutboxStore
	publisher       EventPublisher
	batchSize       int
	maxDrainBatches int
	baseBackoff     time.Duration
	maxBackoff      time.Duration
	nowFn           func() time.Time
	signingSecret   []byte
}

// NewOutboxRelay constructs an OutboxRelay with sensible defaults.
func NewOutboxRelay(store OutboxStore, publisher EventPublisher, batchSize int, baseBackoff, maxBackoff time.Duration) *OutboxRelay {
	if batchSize <= 0 {
		batchSize = 100
	} else if batchSize > MaxOutboxBatchSize {
		batchSize = MaxOutboxBatchSize
	}
	if baseBackoff <= 0 {
		baseBackoff = 500 * time.Millisecond
	}
	if maxBackoff <= 0 {
		maxBackoff = 30 * time.Second
	}
	if maxBackoff < baseBackoff {
		maxBackoff = baseBackoff
	}
	var signingSecret []byte
	if raw := strings.TrimSpace(os.Getenv(EventSigningSecretEnvVar)); raw != "" {
		signingSecret = []byte(raw)
	}
	return &OutboxRelay{
		store:           store,
		publisher:       publisher,
		batchSize:       batchSize,
		maxDrainBatches: DefaultMaxConsecutiveDrainBatches,
		baseBackoff:     baseBackoff,
		maxBackoff:      maxBackoff,
		nowFn:           func() time.Time { return time.Now().UTC() },
		signingSecret:   signingSecret,
	}
}

// WithMaxDrainBatches configures the maximum number of consecutive batches
// DrainTick processes per tick, clamped to [1, MaxConsecutiveDrainBatches].
func (r *OutboxRelay) WithMaxDrainBatches(n int) *OutboxRelay {
	if n < 1 {
		n = 1
	} else if n > MaxConsecutiveDrainBatches {
		n = MaxConsecutiveDrainBatches
	}
	r.maxDrainBatches = n
	return r
}

// WithSigningSecret configures the HMAC-SHA256 secret used to sign relayed CloudEvents.
func (r *OutboxRelay) WithSigningSecret(secret []byte) *OutboxRelay {
	if len(secret) > 0 {
		cp := make([]byte, len(secret))
		copy(cp, secret)
		r.signingSecret = cp
	} else {
		r.signingSecret = nil
	}
	return r
}

// WithClock overrides the relay clock (useful for deterministic retry tests).
func (r *OutboxRelay) WithClock(nowFn func() time.Time) *OutboxRelay {
	if nowFn != nil {
		r.nowFn = nowFn
	}
	return r
}

// DefaultOutboxPollInterval is the default polling cadence for OutboxRelay.Run.
const DefaultOutboxPollInterval = 250 * time.Millisecond

// Run polls DrainTick on every interval tick until ctx is canceled.
// It returns nil on graceful context cancellation.
func (r *OutboxRelay) Run(ctx context.Context, interval time.Duration, onError func(error)) error {
	if r == nil || r.store == nil || r.publisher == nil {
		return errors.New("outbox relay requires both store and publisher")
	}
	if interval <= 0 {
		interval = DefaultOutboxPollInterval
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
			if _, err := r.DrainTick(ctx); err != nil && !errors.Is(err, context.Canceled) && ctx.Err() == nil {
				if onError != nil {
					onError(err)
				}
			}
		}
	}
}

// DrainTick dispatches up to maxDrainBatches consecutive batches in a single
// tick while a backlog exists, stopping early on errors, context cancellation,
// a partial batch (queue drained), or zero progress (all failed or claim-lost).
func (r *OutboxRelay) DrainTick(ctx context.Context) (RelayStats, error) {
	if r == nil || r.store == nil || r.publisher == nil {
		return RelayStats{}, errors.New("outbox relay requires both store and publisher")
	}
	maxBatches := r.maxDrainBatches
	if maxBatches <= 0 {
		maxBatches = DefaultMaxConsecutiveDrainBatches
	} else if maxBatches > MaxConsecutiveDrainBatches {
		maxBatches = MaxConsecutiveDrainBatches
	}
	var total RelayStats
	for i := 0; i < maxBatches; i++ {
		batch, err := r.DispatchBatch(ctx)
		total.Attempted += batch.Attempted
		total.Published += batch.Published
		total.Failed += batch.Failed
		total.ClaimLost += batch.ClaimLost
		if err != nil {
			return total, err
		}
		if ctx.Err() != nil || batch.Attempted < r.batchSize || batch.Published == 0 {
			break
		}
	}
	return total, nil
}

// PollOnce executes one relay polling cycle by delegating to DispatchBatch.
func (r *OutboxRelay) PollOnce(ctx context.Context) (RelayStats, error) {
	return r.DispatchBatch(ctx)
}

// DispatchBatch fetches eligible unpublished records, publishes each CloudEvent,
// and marks published records idempotently (or schedules exponential backoff on failure).
func (r *OutboxRelay) DispatchBatch(ctx context.Context) (RelayStats, error) {
	if r.store == nil || r.publisher == nil {
		return RelayStats{}, errors.New("outbox relay requires both store and publisher")
	}
	now := r.nowFn()
	records, err := r.store.ListUnpublished(ctx, now, r.batchSize)
	if err != nil {
		return RelayStats{}, fmt.Errorf("list unpublished outbox records: %w", err)
	}
	var stats RelayStats
	for _, rec := range records {
		if ctx.Err() != nil {
			return stats, ctx.Err()
		}
		stats.Attempted++
		evt, err := decodeOutboxEvent(rec)
		if err != nil {
			attempts := rec.Attempts
			if attempts <= 0 {
				attempts = 1
			}
			if markErr := r.store.MarkFailed(ctx, rec.ID, err.Error(), now.Add(r.backoffFor(attempts)), attempts); markErr != nil {
				if errors.Is(markErr, ErrOutboxClaimLost) {
					stats.ClaimLost++
					continue
				}
				return stats, fmt.Errorf("mark outbox record %q failed: %w", rec.ID, markErr)
			}
			stats.Failed++
			continue
		}
		if len(r.signingSecret) > 0 {
			SignCloudEvent(&evt, r.signingSecret)
		}
		if err := r.publisher.Publish(ctx, evt); err != nil {
			attempts := rec.Attempts
			if attempts <= 0 {
				attempts = 1
			}
			if markErr := r.store.MarkFailed(ctx, rec.ID, err.Error(), now.Add(r.backoffFor(attempts)), attempts); markErr != nil {
				if errors.Is(markErr, ErrOutboxClaimLost) {
					stats.ClaimLost++
					continue
				}
				return stats, fmt.Errorf("mark outbox record %q failed: %w", rec.ID, markErr)
			}
			stats.Failed++
			continue
		}
		if err := r.store.MarkPublished(ctx, rec.ID, now); err != nil {
			if errors.Is(err, ErrOutboxClaimLost) {
				stats.ClaimLost++
				continue
			}
			return stats, fmt.Errorf("mark outbox record %q published: %w", rec.ID, err)
		}
		stats.Published++
	}
	return stats, nil
}

func (r *OutboxRelay) backoffFor(attempts int) time.Duration {
	if attempts <= 1 {
		return r.baseBackoff
	}
	delay := r.baseBackoff
	for i := 1; i < attempts; i++ {
		if delay >= r.maxBackoff/2 {
			return r.maxBackoff
		}
		delay *= 2
	}
	if delay > r.maxBackoff {
		return r.maxBackoff
	}
	return delay
}

func decodeOutboxEvent(rec OutboxRecord) (CloudEvent, error) {
	var evt CloudEvent
	if err := json.Unmarshal(rec.Payload, &evt); err != nil {
		return CloudEvent{}, fmt.Errorf("decode outbox payload: %w", err)
	}
	if evt.ID == "" {
		evt.ID = rec.ID
	}
	if evt.WorkspaceID == "" {
		evt.WorkspaceID = rec.WorkspaceID
	}
	if evt.Type == "" {
		evt.Type = rec.EventType
	}
	if evt.Subject == "" {
		evt.Subject = rec.Subject
	}
	if evt.Time.IsZero() {
		evt.Time = rec.CreatedAt
	}
	return evt, nil
}

// InMemoryOutboxStore is a bounded thread-safe OutboxStore for unit tests and local operation
// with two-phase claim leases preventing concurrent relay double-publish.
type InMemoryOutboxStore struct {
	mu            sync.Mutex
	maxRecords    int
	order         []string
	records       map[string]OutboxRecord
	leaseDuration time.Duration
	claimSeq      uint64
}

// NewInMemoryOutboxStore creates an empty bounded InMemoryOutboxStore.
func NewInMemoryOutboxStore() *InMemoryOutboxStore {
	return &InMemoryOutboxStore{
		maxRecords:    DefaultMaxInMemoryOutbox,
		records:       make(map[string]OutboxRecord),
		leaseDuration: 30 * time.Second,
	}
}

// WithLeaseDuration sets the claim lease duration for concurrent relay isolation.
func (s *InMemoryOutboxStore) WithLeaseDuration(d time.Duration) *InMemoryOutboxStore {
	if d > 0 {
		s.mu.Lock()
		s.leaseDuration = d
		s.mu.Unlock()
	}
	return s
}

func (s *InMemoryOutboxStore) Append(_ context.Context, record OutboxRecord) error {
	if record.ID == "" {
		return errors.New("outbox record id is required")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, exists := s.records[record.ID]; exists {
		return nil // idempotent append
	}
	limit := s.maxRecords
	if limit <= 0 {
		limit = DefaultMaxInMemoryOutbox
	}
	for len(s.records) >= limit && len(s.order) > 0 {
		evictIdx := 0
		for i, id := range s.order {
			if rec, ok := s.records[id]; ok && rec.PublishedAt != nil {
				evictIdx = i
				break
			}
		}
		evictID := s.order[evictIdx]
		delete(s.records, evictID)
		copy(s.order[evictIdx:], s.order[evictIdx+1:])
		s.order[len(s.order)-1] = ""
		s.order = s.order[:len(s.order)-1]
	}
	cp := record
	cp.Payload = append(json.RawMessage(nil), record.Payload...)
	s.order = append(s.order, record.ID)
	s.records[record.ID] = cp
	return nil
}

func (s *InMemoryOutboxStore) ListUnpublished(_ context.Context, now time.Time, limit int) ([]OutboxRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if now.IsZero() {
		now = time.Now().UTC()
	}
	leaseDur := s.leaseDuration
	if leaseDur <= 0 {
		leaseDur = 30 * time.Second
	}
	s.claimSeq++
	owner := fmt.Sprintf("mem-relay-%d", s.claimSeq)
	expires := now.UTC().Add(leaseDur)

	out := make([]OutboxRecord, 0)
	for _, id := range s.order {
		rec := s.records[id]
		if rec.PublishedAt != nil {
			continue
		}
		if !rec.NextRetryAt.IsZero() && rec.NextRetryAt.After(now) {
			continue
		}
		if rec.ClaimExpiresAt != nil && rec.ClaimExpiresAt.After(now) {
			continue
		}
		expCopy := expires
		rec.ClaimOwner = owner
		rec.ClaimExpiresAt = &expCopy
		rec.AttemptCount++
		rec.Attempts = rec.AttemptCount
		s.records[id] = rec
		out = append(out, rec)
		if limit > 0 && len(out) >= limit {
			break
		}
	}
	return out, nil
}

func (s *InMemoryOutboxStore) MarkPublished(_ context.Context, id string, publishedAt time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	rec, ok := s.records[id]
	if !ok {
		return fmt.Errorf("outbox record %q not found", id)
	}
	if rec.PublishedAt != nil {
		return nil // idempotent mark
	}
	ts := publishedAt.UTC()
	rec.PublishedAt = &ts
	rec.LastError = ""
	rec.ClaimOwner = ""
	rec.ClaimExpiresAt = nil
	s.records[id] = rec
	return nil
}

func (s *InMemoryOutboxStore) MarkFailed(_ context.Context, id string, errMsg string, nextRetryAt time.Time, attempts int) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	rec, ok := s.records[id]
	if !ok {
		return fmt.Errorf("outbox record %q not found", id)
	}
	rec.LastError = errMsg
	rec.NextRetryAt = nextRetryAt.UTC()
	rec.Attempts = attempts
	if attempts > rec.AttemptCount {
		rec.AttemptCount = attempts
	}
	rec.ClaimOwner = ""
	rec.ClaimExpiresAt = nil
	s.records[id] = rec
	return nil
}

// Get returns a copy of the stored OutboxRecord by ID.
func (s *InMemoryOutboxStore) Get(id string) (OutboxRecord, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rec, ok := s.records[id]
	return rec, ok
}
