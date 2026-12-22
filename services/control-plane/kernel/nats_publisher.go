package kernel

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"

	"github.com/nats-io/nats.go"
)

const (
	// DefaultJetStreamName is the canonical NATS JetStream stream for control-plane events.
	DefaultJetStreamName = "INTERMIND_EVENTS"
)

// ValidateCloudEvent checks required CloudEvents 1.0 fields and subject prefix.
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
	if evt.Subject == "" || !strings.HasPrefix(evt.Subject, SubjectPrefix+".") {
		return fmt.Errorf("cloudevent subject %q must start with %q", evt.Subject, SubjectPrefix+".")
	}
	if evt.Time.IsZero() {
		return errors.New("cloudevent time is required")
	}
	return nil
}

// NATSJetStreamPublisher publishes CloudEvents 1.0 JSON envelopes to NATS JetStream
// on subject intermind.v1.<workspace_id>.<domain>.<event_name>.
type NATSJetStreamPublisher struct {
	conn *nats.Conn
	js   nats.JetStreamContext
	own  bool
}

// NewNATSJetStreamPublisher connects to url, acquires a JetStream context, and ensures
// the event stream covers intermind.v1.>.
func NewNATSJetStreamPublisher(url string, opts ...nats.Option) (*NATSJetStreamPublisher, error) {
	if strings.TrimSpace(url) == "" {
		return nil, errors.New("nats url is required")
	}
	conn, err := nats.Connect(url, opts...)
	if err != nil {
		return nil, fmt.Errorf("connect nats: %w", err)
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
	return &NATSJetStreamPublisher{
		conn: conn,
		js:   js,
	}, nil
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
	_, err := p.js.AddStream(&nats.StreamConfig{
		Name:     streamName,
		Subjects: []string{SubjectPrefix + ".>"},
		Storage:  nats.FileStorage,
	})
	if err != nil {
		return fmt.Errorf("create jetstream stream %q: %w", streamName, err)
	}
	return nil
}

// Publish validates, marshals, and publishes a CloudEvent to NATS JetStream with
// Nats-Msg-Id deduplication.
func (p *NATSJetStreamPublisher) Publish(ctx context.Context, evt CloudEvent) error {
	if err := ValidateCloudEvent(evt); err != nil {
		return err
	}
	payload, err := json.Marshal(evt)
	if err != nil {
		return fmt.Errorf("marshal cloudevent: %w", err)
	}

	msg := nats.NewMsg(evt.Subject)
	msg.Data = payload
	msg.Header.Set("Nats-Msg-Id", evt.ID)
	msg.Header.Set("ce-specversion", evt.SpecVersion)
	msg.Header.Set("ce-type", evt.Type)
	msg.Header.Set("ce-source", evt.Source)
	msg.Header.Set("ce-id", evt.ID)
	msg.Header.Set("Content-Type", CloudEventContentJSON)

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

// InMemoryEventPublisher is a thread-safe EventPublisher used in unit tests and
// local runs without a live NATS JetStream broker.
type InMemoryEventPublisher struct {
	mu     sync.RWMutex
	events []CloudEvent
}

// NewInMemoryEventPublisher creates an empty InMemoryEventPublisher.
func NewInMemoryEventPublisher() *InMemoryEventPublisher {
	return &InMemoryEventPublisher{}
}

// Publish validates and records the CloudEvent in memory.
func (p *InMemoryEventPublisher) Publish(_ context.Context, evt CloudEvent) error {
	if err := ValidateCloudEvent(evt); err != nil {
		return err
	}
	p.mu.Lock()
	defer p.mu.Unlock()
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
