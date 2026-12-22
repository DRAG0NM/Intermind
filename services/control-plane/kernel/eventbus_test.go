package kernel_test

import (
	"testing"

	"github.com/intermind-ai/intermind/v2/services/control-plane/kernel"
	"github.com/intermind-ai/intermind/v2/services/control-plane/pkg/contracts"
)

func TestBuildSubject(t *testing.T) {
	subj, err := kernel.BuildSubject("ws_prod_01", "topology", "entity_upserted")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	want := "intermind.v1.ws_prod_01.topology.entity_upserted"
	if subj != want {
		t.Fatalf("got %q, want %q", subj, want)
	}

	if _, err := kernel.BuildSubject("ws_prod_01", "Topology", "entity_upserted"); err == nil {
		t.Fatalf("expected uppercase domain to fail")
	}
	if _, err := kernel.BuildSubject("", "topology", "entity_upserted"); err == nil {
		t.Fatalf("expected empty workspace to fail")
	}
	if _, err := kernel.BuildSubject("ws_prod_01", "topology", "entity.upserted"); err == nil {
		t.Fatalf("expected dotted event_name to fail")
	}
}

func TestNewCloudEventDefaults(t *testing.T) {
	subj, err := kernel.BuildSubject("ws_prod_01", "telemetry", "alert_observed")
	if err != nil {
		t.Fatalf("BuildSubject failed: %v", err)
	}
	evt, err := kernel.NewCloudEvent(
		"ws_prod_01",
		"urn:intermind:control-plane:telemetry",
		"telemetry.alert.observed.v1",
		subj,
		map[string]any{"severity": "high"},
	)
	if err != nil {
		t.Fatalf("NewCloudEvent failed: %v", err)
	}
	if evt.SpecVersion != "1.0" {
		t.Fatalf("got specversion %q, want 1.0", evt.SpecVersion)
	}
	if evt.DataContentType != "application/json" {
		t.Fatalf("got datacontenttype %q, want application/json", evt.DataContentType)
	}
	if evt.ID == "" || evt.Time.IsZero() {
		t.Fatalf("expected non-empty ID and Time")
	}
	if evt.WorkspaceID != contracts.WorkspaceID("ws_prod_01") {
		t.Fatalf("unexpected workspaceid %q", evt.WorkspaceID)
	}
}
