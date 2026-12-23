package app_test

import (
	"context"
	"testing"

	"github.com/DRAG0NM/Intermind/services/control-plane/kernel"
	"github.com/DRAG0NM/Intermind/services/control-plane/modules/telemetry/internal/app"
	"github.com/DRAG0NM/Intermind/services/control-plane/modules/telemetry/internal/domain"
	"github.com/DRAG0NM/Intermind/services/control-plane/pkg/contracts"
)

func TestTelemetryIngestEmitsCloudEventAndQueries(t *testing.T) {
	pub := kernel.NewInMemoryEventPublisher()
	svc := app.NewService(nil, pub)
	ctx := context.Background()
	ws := contracts.WorkspaceID("ws_prod_01")

	alert, err := svc.IngestAlert(ctx, app.IngestAlertInput{
		WorkspaceID:  ws,
		AlertID:      "alt-checkout-502",
		Severity:     domain.SeverityCritical,
		Title:        "Checkout 502 spike",
		Summary:      "HTTP 5xx rate exceeded 5%",
		TargetURN:    "urn:k8s:prod:checkout/deployment/checkout-api",
		SourceSystem: "prometheus",
		Labels:       map[string]string{"env": "prod"},
	})
	if err != nil {
		t.Fatalf("IngestAlert failed: %v", err)
	}
	if alert.Fingerprint == "" {
		t.Fatalf("expected deterministic fingerprint to be computed")
	}

	events := pub.Events()
	if len(events) != 1 {
		t.Fatalf("expected 1 CloudEvent, got %d", len(events))
	}
	if events[0].Type != "telemetry.alert.observed.v1" {
		t.Fatalf("unexpected event type: %q", events[0].Type)
	}
	if events[0].Subject != "intermind.v1.ws_prod_01.telemetry.alert_observed" {
		t.Fatalf("unexpected subject: %q", events[0].Subject)
	}

	items, err := svc.QueryAlerts(ctx, app.AlertQuery{
		WorkspaceID: ws,
		Severity:    domain.SeverityCritical,
	})
	if err != nil {
		t.Fatalf("QueryAlerts failed: %v", err)
	}
	if len(items) != 1 || items[0].AlertID != "alt-checkout-502" {
		t.Fatalf("unexpected query result: %+v", items)
	}
}

func TestTelemetryBoundedBufferEvictsOldestAlerts(t *testing.T) {
	pub := kernel.NewBoundedInMemoryEventPublisher(3)
	svc := app.NewService(nil, pub).WithMaxBufferedAlerts(3)
	ctx := context.Background()
	ws := contracts.WorkspaceID("ws_tel_bound")

	for i := 0; i < 5; i++ {
		_, err := svc.IngestAlert(ctx, app.IngestAlertInput{
			WorkspaceID:  ws,
			AlertID:      "alert-" + string(rune('a'+i)),
			Severity:     domain.SeverityWarning,
			Title:        "High latency",
			TargetURN:    "urn:k8s:prod:api/deployment/gateway",
			SourceSystem: "prometheus",
		})
		if err != nil {
			t.Fatalf("IngestAlert %d failed: %v", i, err)
		}
	}

	items, err := svc.QueryAlerts(ctx, app.AlertQuery{WorkspaceID: ws, Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	if len(items) != 3 {
		t.Fatalf("expected bounded alert buffer length 3, got %d", len(items))
	}
	if items[0].AlertID != "alert-c" || items[1].AlertID != "alert-d" || items[2].AlertID != "alert-e" {
		t.Fatalf("expected oldest 2 alerts evicted, got [%s, %s, %s]", items[0].AlertID, items[1].AlertID, items[2].AlertID)
	}
}
