// Package kernel provides the thin technical microkernel for the control plane.
// It contains zero business entities.
package kernel

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"time"

	"github.com/DRAG0NM/Intermind/services/control-plane/pkg/contracts"
)

const (
	CloudEventSpecVersion  = "1.0"
	CloudEventContentJSON  = "application/json"
	SubjectPrefix          = "intermind.v1"
)

var subjectSegmentPattern = regexp.MustCompile(`^[a-z0-9_]+$`)

// CloudEvent represents the CloudEvents 1.0 JSON envelope defined in
// contracts/events/cloudevent.schema.json.
type CloudEvent struct {
	SpecVersion     string                `json:"specversion"`
	ID              string                `json:"id"`
	Source          string                `json:"source"`
	Type            string                `json:"type"`
	Subject         string                `json:"subject,omitempty"`
	Time            time.Time             `json:"time"`
	DataContentType string                `json:"datacontenttype"`
	WorkspaceID     contracts.WorkspaceID `json:"workspaceid"`
	TraceParent     string                `json:"traceparent,omitempty"`
	IMEventSig      string                `json:"im_event_sig,omitempty"`
	Extensions      map[string]string     `json:"extensions,omitempty"`
	Data            any                   `json:"data"`
}

// BuildSubject formats a NATS JetStream subject using the canonical convention:
// intermind.v1.<workspace_id>.<domain>.<event_name>.
func BuildSubject(ws contracts.WorkspaceID, domain, eventName string) (string, error) {
	if err := ws.Validate(); err != nil {
		return "", err
	}
	if !subjectSegmentPattern.MatchString(domain) {
		return "", fmt.Errorf("subject domain %q must match ^[a-z0-9_]+$", domain)
	}
	if !subjectSegmentPattern.MatchString(eventName) {
		return "", fmt.Errorf("subject event_name %q must match ^[a-z0-9_]+$", eventName)
	}
	return fmt.Sprintf("%s.%s.%s.%s", SubjectPrefix, ws, domain, eventName), nil
}

// NewCloudEvent constructs a CloudEvents 1.0 envelope with validated subject fields.
func NewCloudEvent(
	ws contracts.WorkspaceID,
	source string,
	eventType string,
	subject string,
	data any,
) (CloudEvent, error) {
	if err := ws.Validate(); err != nil {
		return CloudEvent{}, err
	}
	if source == "" {
		return CloudEvent{}, errors.New("cloudevent source is required")
	}
	if eventType == "" {
		return CloudEvent{}, errors.New("cloudevent type is required")
	}
	id, err := newEventID()
	if err != nil {
		return CloudEvent{}, err
	}
	return CloudEvent{
		SpecVersion:     CloudEventSpecVersion,
		ID:              id,
		Source:          source,
		Type:            eventType,
		Subject:         subject,
		Time:            time.Now().UTC(),
		DataContentType: CloudEventContentJSON,
		WorkspaceID:     ws,
		Data:            data,
	}, nil
}

// EventPublisher defines the port for publishing CloudEvents to the event bus.
type EventPublisher interface {
	Publish(ctx context.Context, evt CloudEvent) error
}

func newEventID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("generate event id: %w", err)
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	encoded := hex.EncodeToString(b[:])
	return fmt.Sprintf("%s-%s-%s-%s-%s",
		encoded[0:8], encoded[8:12], encoded[12:16], encoded[16:20], encoded[20:32],
	), nil
}
