package kernel_test

import (
	"context"
	"testing"

	"github.com/intermind-ai/intermind/v2/services/control-plane/kernel"
	"github.com/intermind-ai/intermind/v2/services/control-plane/pkg/contracts"
)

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
}

func TestNewNATSJetStreamPublisherValidation(t *testing.T) {
	if _, err := kernel.NewNATSJetStreamPublisher(""); err == nil {
		t.Fatalf("expected error for empty nats url")
	}
	if _, err := kernel.NewNATSJetStreamPublisherFromConn(nil); err == nil {
		t.Fatalf("expected error for nil nats conn")
	}
}
