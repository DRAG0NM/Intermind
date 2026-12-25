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
	"unicode"

	"github.com/nats-io/nats.go"
)

const (
	// DefaultJetStreamName is the canonical NATS JetStream stream for control-plane events.
	DefaultJetStreamName = "INTERMIND_EVENTS"

	// DefaultJetStreamMaxAge caps JetStream message retention duration (H3-04).
	DefaultJetStreamMaxAge = 72 * time.Hour

	// DefaultJetStreamMaxBytes caps JetStream stream storage size (1 GiB).
	DefaultJetStreamMaxBytes int64 = 1 << 30

	// DefaultJetStreamMaxMsgs caps JetStream total retained message count.
	DefaultJetStreamMaxMsgs int64 = 1_000_000

	// DefaultMaxInMemoryEvents caps the InMemoryEventPublisher ring buffer to prevent OOM.
	DefaultMaxInMemoryEvents = 4096

	// MaxCloudEventPayloadBytes caps serialized CloudEvent payloads published to JetStream (1 MiB).
	MaxCloudEventPayloadBytes = 1 << 20

	// MaxCloudEventSubjectLength caps NATS subject length to prevent injection and bloat.
	MaxCloudEventSubjectLength = 256
)

// ErrCloudEventPayloadTooLarge is returned when a marshaled CloudEvent exceeds MaxCloudEventPayloadBytes.
var ErrCloudEventPayloadTooLarge = errors.New("cloudevent payload exceeds 1 MiB limit")

// DefaultJetStreamConfig returns the canonical bounded StreamConfig for streamName.
func DefaultJetStreamConfig(streamName string) *nats.StreamConfig {
	if streamName == "" {
		streamName = DefaultJetStreamName
	}
	return &nats.StreamConfig{
		Name:     streamName,
		Subjects: []string{SubjectPrefix + ".>"},
		Storage:  nats.FileStorage,
		MaxAge:   DefaultJetStreamMaxAge,
		MaxBytes: DefaultJetStreamMaxBytes,
		MaxMsgs:  DefaultJetStreamMaxMsgs,
	}
}

// ValidateCloudEvent checks required CloudEvents 1.0 fields and validates the NATS subject
// against prefix violations, wildcards, whitespace, control characters, empty tokens, and excessive length.
func ValidateCloudEvent(evt CloudEvent) error {
	if evt.SpecVersion != CloudEventSpecVersion {
		return fmt.Errorf("cloudevent specversion must be %q, got %q", CloudEventSpecVersion, evt.SpecVersion)
	}
	if evt.ID == "" {
		return errors.New("cloudevent id is required")
	}
	if evt.Source == "" {
		return errors.New("cloudevent source is required")
	}
	if evt.Type == "" {
		return errors.New("cloudevent type is required")
	}
	if evt.DataContentType != CloudEventContentJSON {
		return fmt.Errorf("cloudevent datacontenttype must be %q, got %q", CloudEventContentJSON, evt.DataContentType)
	}
	if err := evt.WorkspaceID.Validate(); err != nil {
		return fmt.Errorf("cloudevent workspaceid invalid: %w", err)
	}
	if err := validateEventSubject(evt.Subject); err != nil {
		return err
	}
	if evt.Time.IsZero() {
		return errors.New("cloudevent time is required")
	}
	return nil
}

func validateEventSubject(subject string) error {
	if subject == "" || !strings.HasPrefix(subject, SubjectPrefix+".") {
		return fmt.Errorf("cloudevent subject %q must start with %q", subject, SubjectPrefix+".")
	}
	if len(subject) > MaxCloudEventSubjectLength {
		return fmt.Errorf("cloudevent subject exceeds maximum length of %d bytes", MaxCloudEventSubjectLength)
	}
	for _, r := range subject {
		if r < 0x20 || r == 0x7f || unicode.IsSpace(r) {
			return errors.New("cloudevent subject must not contain whitespace or control characters")
		}
	}
	if strings.ContainsAny(subject, "*>") {
		return errors.New("cloudevent subject must not contain NATS wildcards")
	}
	if strings.HasSuffix(subject, ".") || strings.Contains(subject, "..") {
		return errors.New("cloudevent subject must not contain empty tokens or trailing dot")
	}
	return nil
}

// NATSJetStreamPublisher publishes CloudEvents 1.0 JSON envelopes to NATS JetStream
// on subject intermind.v1.<workspace_id>.<domain>.<event_name>.
type NATSJetStreamPublisher struct {
	conn          *nats.Conn
	js            nats.JetStreamContext
	own           bool
	signingSecret []byte
}

// NewNATSJetStreamPublisher connects to url, acquires a JetStream context, and ensures
// the event stream covers intermind.v1.>.
func NewNATSJetStreamPublisher(url string, opts ...nats.Option) (*NATSJetStreamPublisher, error) {
	if hasASCIIControlChars(url) {
		return nil, errors.New("invalid nats url: contains control characters")
	}
	if strings.TrimSpace(url) == "" {
		return nil, errors.New("nats url is required")
	}
	conn, err := nats.Connect(url, opts...)
	if err != nil {
		return nil, fmt.Errorf("connect nats: %s", RedactDSN(err.Error()))
	}
	pub, err := NewNATSJetStreamPublisherFromConn(conn)
	if err != nil {
		conn.Close()
		return nil, err
	}
	pub.own = true
	return pub, nil
}

// NewNATSJetStreamPublisherFromConn wraps an existing NATS connection with JetStream publishing.
func NewNATSJetStreamPublisherFromConn(conn *nats.Conn) (*NATSJetStreamPublisher, error) {
	if conn == nil {
		return nil, errors.New("nats connection is nil")
	}
	js, err := conn.JetStream()
	if err != nil {
		return nil, fmt.Errorf("acquire jetstream context: %w", err)
	}
	var signingSecret []byte
	if raw := strings.TrimSpace(os.Getenv(EventSigningSecretEnvVar)); raw != "" {
		signingSecret = []byte(raw)
	}
	return &NATSJetStreamPublisher{
		conn:          conn,
		js:            js,
		signingSecret: signingSecret,
	}, nil
}

// WithSigningSecret configures the HMAC-SHA256 secret used to sign published CloudEvents.
func (p *NATSJetStreamPublisher) WithSigningSecret(secret []byte) *NATSJetStreamPublisher {
	if len(secret) > 0 {
		cp := make([]byte, len(secret))
		copy(cp, secret)
		p.signingSecret = cp
	} else {
		p.signingSecret = nil
	}
	return p
}

// EnsureStream creates the JetStream stream if it does not already exist.
func (p *NATSJetStreamPublisher) EnsureStream(streamName string) error {
	if streamName == "" {
		streamName = DefaultJetStreamName
	}
	if _, err := p.js.StreamInfo(streamName); err == nil {
		return nil
	} else if !errors.Is(err, nats.ErrStreamNotFound) {
		return fmt.Errorf("inspect jetstream stream %q: %w", streamName, err)
	}
	_, err := p.js.AddStream(DefaultJetStreamConfig(streamName))
	if err != nil {
		return fmt.Errorf("create jetstream stream %q: %w", streamName, err)
	}
	return nil
}

// Publish validates, optionally signs, marshals, and publishes a CloudEvent to NATS
// JetStream with Nats-Msg-Id deduplication.
func (p *NATSJetStreamPublisher) Publish(ctx context.Context, evt CloudEvent) error {
	if err := ValidateCloudEvent(evt); err != nil {
		return err
	}
	if len(p.signingSecret) > 0 {
		SignCloudEvent(&evt, p.signingSecret)
	}
	payload, err := json.Marshal(evt)
	if err != nil {
		return fmt.Errorf("marshal cloudevent: %w", err)
	}
	if len(payload) > MaxCloudEventPayloadBytes {
		return ErrCloudEventPayloadTooLarge
	}

	msg := nats.NewMsg(evt.Subject)
	msg.Data = payload
	msg.Header.Set("Nats-Msg-Id", evt.ID)
	msg.Header.Set("ce-specversion", evt.SpecVersion)
	msg.Header.Set("ce-type", evt.Type)
	msg.Header.Set("ce-source", evt.Source)
	msg.Header.Set("ce-id", evt.ID)
	msg.Header.Set("Content-Type", CloudEventContentJSON)
	sig := strings.TrimSpace(evt.IMEventSig)
	if sig == "" && len(evt.Extensions) > 0 {
		sig = strings.TrimSpace(evt.Extensions[CloudEventSignatureExtension])
	}
	if sig != "" {
		msg.Header.Set("ce-im-event-sig", sig)
	}

	if _, err := p.js.PublishMsg(msg, nats.Context(ctx)); err != nil {
		return fmt.Errorf("jetstream publish %q: %w", evt.Subject, err)
	}
	return nil
}

// Close closes the underlying NATS connection if owned by this publisher.
func (p *NATSJetStreamPublisher) Close() {
	if p != nil && p.own && p.conn != nil {
		p.conn.Close()
	}
}

// InMemoryEventPublisher is a bounded thread-safe EventPublisher used in unit tests and
// local runs without a live NATS JetStream broker.
type InMemoryEventPublisher struct {
	mu            sync.RWMutex
	maxEvents     int
	signingSecret []byte
	events        []CloudEvent
}

// NewInMemoryEventPublisher creates an empty bounded InMemoryEventPublisher.
func NewInMemoryEventPublisher() *InMemoryEventPublisher {
	return NewBoundedInMemoryEventPublisher(DefaultMaxInMemoryEvents)
}

// NewBoundedInMemoryEventPublisher creates an InMemoryEventPublisher capped at maxEvents
// with oldest-entry eviction.
func NewBoundedInMemoryEventPublisher(maxEvents int) *InMemoryEventPublisher {
	if maxEvents <= 0 {
		maxEvents = DefaultMaxInMemoryEvents
	}
	return &InMemoryEventPublisher{maxEvents: maxEvents}
}

// WithMaxEvents overrides the buffer capacity with oldest-entry eviction.
func (p *InMemoryEventPublisher) WithMaxEvents(maxEvents int) *InMemoryEventPublisher {
	if maxEvents <= 0 {
		return p
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.maxEvents = maxEvents
	if len(p.events) > maxEvents {
		drop := len(p.events) - maxEvents
		copy(p.events, p.events[drop:])
		var zero CloudEvent
		for i := maxEvents; i < len(p.events); i++ {
			p.events[i] = zero
		}
		p.events = p.events[:maxEvents]
	}
	return p
}

// WithSigningSecret configures optional HMAC-SHA256 signing on in-memory publishes.
func (p *InMemoryEventPublisher) WithSigningSecret(secret []byte) *InMemoryEventPublisher {
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(secret) > 0 {
		cp := make([]byte, len(secret))
		copy(cp, secret)
		p.signingSecret = cp
	} else {
		p.signingSecret = nil
	}
	return p
}

// Publish validates and records the CloudEvent in memory, evicting the oldest entry
// if the buffer is at capacity.
func (p *InMemoryEventPublisher) Publish(_ context.Context, evt CloudEvent) error {
	if err := ValidateCloudEvent(evt); err != nil {
		return err
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.signingSecret) > 0 {
		SignCloudEvent(&evt, p.signingSecret)
	}
	limit := p.maxEvents
	if limit <= 0 {
		limit = DefaultMaxInMemoryEvents
	}
	if len(p.events) >= limit {
		drop := len(p.events) - limit + 1
		copy(p.events, p.events[drop:])
		var zero CloudEvent
		for i := len(p.events) - drop; i < len(p.events); i++ {
			p.events[i] = zero
		}
		p.events = p.events[:len(p.events)-drop]
	}
	p.events = append(p.events, evt)
	return nil
}

// Events returns a snapshot copy of all published CloudEvents.
func (p *InMemoryEventPublisher) Events() []CloudEvent {
	p.mu.RLock()
	defer p.mu.RUnlock()
	out := make([]CloudEvent, len(p.events))
	copy(out, p.events)
	return out
}

// Reset clears all recorded events.
func (p *InMemoryEventPublisher) Reset() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.events = nil
}
