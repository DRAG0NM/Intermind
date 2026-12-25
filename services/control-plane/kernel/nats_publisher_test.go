package kernel_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/DRAG0NM/Intermind/services/control-plane/kernel"
	"github.com/DRAG0NM/Intermind/services/control-plane/pkg/contracts"
)

func TestDefaultJetStreamConfigRetentionCaps(t *testing.T) {
	cfg := kernel.DefaultJetStreamConfig("")
	if cfg.Name != kernel.DefaultJetStreamName {
		t.Fatalf("expected stream name %q, got %q", kernel.DefaultJetStreamName, cfg.Name)
	}
	if cfg.MaxAge != 72*time.Hour {
		t.Fatalf("expected MaxAge=72h, got %s", cfg.MaxAge)
	}
	if cfg.MaxBytes != 1<<30 {
		t.Fatalf("expected MaxBytes=1GiB, got %d", cfg.MaxBytes)
	}
	if cfg.MaxMsgs != 1_000_000 {
		t.Fatalf("expected MaxMsgs=1_000_000, got %d", cfg.MaxMsgs)
	}
}

func TestInMemoryEventPublisher(t *testing.T) {
	pub := kernel.NewInMemoryEventPublisher()
	ws := contracts.WorkspaceID("ws_prod_01")
	subj, err := kernel.BuildSubject(ws, "topology", "entity_upserted")
	if err != nil {
		t.Fatalf("BuildSubject failed: %v", err)
	}
	evt, err := kernel.NewCloudEvent(ws, "urn:intermind:control-plane:topology", "topology.entity.upserted.v1", subj, map[string]any{"name": "api"})
	if err != nil {
		t.Fatalf("NewCloudEvent failed: %v", err)
	}
	if err := pub.Publish(context.Background(), evt); err != nil {
		t.Fatalf("Publish failed: %v", err)
	}

	got := pub.Events()
	if len(got) != 1 {
		t.Fatalf("expected 1 event, got %d", len(got))
	}
	if got[0].Subject != "intermind.v1.ws_prod_01.topology.entity_upserted" {
		t.Fatalf("unexpected subject: %q", got[0].Subject)
	}

	pub.Reset()
	if len(pub.Events()) != 0 {
		t.Fatalf("expected empty events after reset")
	}
}

func TestValidateCloudEventRejectsInvalid(t *testing.T) {
	pub := kernel.NewInMemoryEventPublisher()
	err := pub.Publish(context.Background(), kernel.CloudEvent{
		SpecVersion: "1.0",
		ID:          "evt-1",
		Source:      "urn:intermind:test",
		Type:        "topology.entity.upserted.v1",
		Subject:     "wrong.prefix.subject",
		WorkspaceID: "ws_1",
	})
	if err == nil {
		t.Fatalf("expected validation error for bad subject prefix")
	}

	now := time.Now().UTC()
	baseEvent := func(subject string) kernel.CloudEvent {
		return kernel.CloudEvent{
			SpecVersion:     kernel.CloudEventSpecVersion,
			ID:              "evt-1",
			Source:          "urn:intermind:test",
			Type:            "topology.entity.upserted.v1",
			DataContentType: kernel.CloudEventContentJSON,
			Subject:         subject,
			WorkspaceID:     "ws_1",
			Time:            now,
		}
	}

	invalidSubjects := []struct {
		name    string
		subject string
	}{
		{name: "empty", subject: ""},
		{name: "wrong prefix", subject: "other.v1.ws_1.topology.upserted"},
		{name: "prefix only", subject: kernel.SubjectPrefix + "."},
		{name: "wildcard star", subject: "intermind.v1.*.topology.upserted"},
		{name: "wildcard gt", subject: "intermind.v1.ws_1.>"},
		{name: "space", subject: "intermind.v1.ws_1.topo logy.upserted"},
		{name: "tab", subject: "intermind.v1.ws_1.topology\tupserted"},
		{name: "newline", subject: "intermind.v1.ws_1.topology.upserted\n"},
		{name: "carriage return", subject: "intermind.v1.ws_1.topology\r.upserted"},
		{name: "nul byte", subject: "intermind.v1.ws_1.topology\x00.upserted"},
		{name: "unicode whitespace", subject: "intermind.v1.ws_1.topology\u00a0.upserted"},
		{name: "empty token double dot", subject: "intermind.v1.ws_1..topology.upserted"},
		{name: "trailing dot", subject: "intermind.v1.ws_1.topology.upserted."},
		{name: "over max length", subject: "intermind.v1.ws_1." + strings.Repeat("a", 256-len("intermind.v1.ws_1.")+1)},
	}
	for _, tc := range invalidSubjects {
		t.Run("subject_"+tc.name, func(t *testing.T) {
			if err := kernel.ValidateCloudEvent(baseEvent(tc.subject)); err == nil {
				t.Fatalf("expected validation error for subject %q", tc.subject)
			}
		})
	}

	maxValidSubject := "intermind.v1.ws_1." + strings.Repeat("a", kernel.MaxCloudEventSubjectLength-len("intermind.v1.ws_1."))
	if err := kernel.ValidateCloudEvent(baseEvent(maxValidSubject)); err != nil {
		t.Fatalf("expected exact max-length subject (%d bytes) to pass, got %v", len(maxValidSubject), err)
	}
}

func TestNATSJetStreamPublisherRejectsOversizedPayload(t *testing.T) {
	ws := contracts.WorkspaceID("ws_prod_01")
	subj, err := kernel.BuildSubject(ws, "topology", "entity_upserted")
	if err != nil {
		t.Fatalf("BuildSubject failed: %v", err)
	}
	evt, err := kernel.NewCloudEvent(
		ws,
		"urn:intermind:control-plane:topology",
		"topology.entity.upserted.v1",
		subj,
		map[string]string{"blob": strings.Repeat("x", kernel.MaxCloudEventPayloadBytes+1)},
	)
	if err != nil {
		t.Fatalf("NewCloudEvent failed: %v", err)
	}

	var pub kernel.NATSJetStreamPublisher
	err = pub.Publish(context.Background(), evt)
	if !errors.Is(err, kernel.ErrCloudEventPayloadTooLarge) {
		t.Fatalf("expected ErrCloudEventPayloadTooLarge, got %v", err)
	}
}

func TestNewNATSJetStreamPublisherValidation(t *testing.T) {
	if _, err := kernel.NewNATSJetStreamPublisher(""); err == nil {
		t.Fatalf("expected error for empty nats url")
	}
	if _, err := kernel.NewNATSJetStreamPublisherFromConn(nil); err == nil {
		t.Fatalf("expected error for nil nats conn")
	}

	const secret = "SuperSecretNatsPass999"
	cases := []struct {
		name string
		url  string
	}{
		{name: "newline control char", url: "nats://admin:" + secret + "@127.0.0.1:4222\n"},
		{name: "cr control char", url: "nats://admin:" + secret + "@127.0.0.1:4222\r"},
		{name: "nul control char", url: "nats://admin:" + secret + "@127.0.0.1:4222\x00"},
		{name: "malformed host redacts password", url: "nats://admin:" + secret + "@bad host:4222"},
		{name: "unreachable host redacts password", url: "nats://admin:" + secret + "@127.0.0.1:1"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			pub, err := kernel.NewNATSJetStreamPublisher(tc.url)
			if pub != nil {
				pub.Close()
				t.Fatalf("expected nil publisher for %q", tc.url)
			}
			if err == nil {
				t.Fatalf("expected error for %q", tc.url)
			}
			if strings.Contains(err.Error(), secret) {
				t.Fatalf("NewNATSJetStreamPublisher(%q) leaked secret in error: %v", tc.url, err)
			}
		})
	}
}
