package repo_test

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/DRAG0NM/Intermind/services/control-plane/kernel"
	"github.com/DRAG0NM/Intermind/services/control-plane/modules/telemetry/internal/domain"
	"github.com/DRAG0NM/Intermind/services/control-plane/modules/telemetry/internal/repo"
	"github.com/DRAG0NM/Intermind/services/control-plane/pkg/contracts"
)

func TestAlertObservationModelDomainRoundTrip(t *testing.T) {
	starts := time.Date(2026, 12, 25, 10, 0, 0, 0, time.UTC)
	ends := starts.Add(5 * time.Minute)
	wsID := contracts.WorkspaceID("01944b5e-1111-7000-8000-000000000001")

	orig, err := domain.NewAlertObservation(
		"01944b5e-3333-7000-8000-000000000001",
		"alert-001",
		wsID,
		"",
		domain.SeverityCritical,
		"High CPU",
		"CPU usage above 95%",
		"urn:host:prod/node/web-01",
		"prometheus",
		starts,
		&ends,
		map[string]string{"env": "prod"},
		map[string]string{"runbook": "cpu-spike"},
	)
	if err != nil {
		t.Fatalf("NewAlertObservation failed: %v", err)
	}

	po, err := repo.FromDomain(orig)
	if err != nil {
		t.Fatalf("FromDomain failed: %v", err)
	}
	if po.TableName() != "cp.alert_observations" {
		t.Fatalf("unexpected table name: %s", po.TableName())
	}

	got, err := po.ToDomain()
	if err != nil {
		t.Fatalf("ToDomain failed: %v", err)
	}
	if got.ID != orig.ID || got.AlertID != orig.AlertID || got.Severity != orig.Severity || got.Labels["env"] != "prod" || got.Annotations["runbook"] != "cpu-spike" {
		t.Fatalf("round-trip mismatch: got=%+v orig=%+v", got, orig)
	}
	if got.EndsAt == nil || !got.EndsAt.Equal(ends) {
		t.Fatalf("expected EndsAt %v, got %v", ends, got.EndsAt)
	}

	// Empty maps marshal as "{}".
	empty, err := domain.NewAlertObservation(
		"01944b5e-3333-7000-8000-000000000002",
		"alert-002",
		wsID,
		"",
		domain.SeverityInfo,
		"Heartbeat",
		"ok",
		"urn:host:prod/node/web-02",
		"agent",
		starts,
		nil,
		nil,
		nil,
	)
	if err != nil {
		t.Fatal(err)
	}
	emptyPO, err := repo.FromDomain(empty)
	if err != nil {
		t.Fatal(err)
	}
	if string(emptyPO.LabelsJSON) != "{}" || string(emptyPO.AnnotationsJSON) != "{}" {
		t.Fatalf("expected empty JSON objects, got labels=%s annotations=%s", emptyPO.LabelsJSON, emptyPO.AnnotationsJSON)
	}

	// Corrupt JSON / severity fail ToDomain.
	badLabels := po
	badLabels.LabelsJSON = json.RawMessage(`{bad-json`)
	if _, err := badLabels.ToDomain(); err == nil {
		t.Fatal("expected ToDomain to reject corrupt labels JSON")
	}
	badAnnotations := po
	badAnnotations.AnnotationsJSON = json.RawMessage(`{bad-json`)
	if _, err := badAnnotations.ToDomain(); err == nil {
		t.Fatal("expected ToDomain to reject corrupt annotations JSON")
	}
	badSev := po
	badSev.Severity = "catastrophic"
	if _, err := badSev.ToDomain(); err == nil {
		t.Fatal("expected ToDomain to reject invalid severity")
	}
}

func TestOutboxFromRecord(t *testing.T) {
	loc := time.FixedZone("UTC-5", -5*3600)
	ts := time.Date(2026, 12, 25, 12, 0, 0, 0, loc)
	rec := kernel.OutboxRecord{
		ID:           "01944b5e-4444-7000-8000-000000000001",
		WorkspaceID:  contracts.WorkspaceID("01944b5e-1111-7000-8000-000000000001"),
		EventType:    "telemetry.alert_observed.v1",
		Subject:      "intermind.telemetry.alert",
		AggregateURN: "urn:host:prod/node/web-01",
		Payload:      json.RawMessage(`{"ok":true}`),
		CreatedAt:    ts,
	}
	po := repo.OutboxFromRecord(rec)
	if po.TableName() != "cp.outbox_events" {
		t.Fatalf("unexpected table name: %s", po.TableName())
	}
	if po.ID != rec.ID || po.WorkspaceID != rec.WorkspaceID.String() || po.EventType != rec.EventType || po.CreatedAt.Location() != time.UTC {
		t.Fatalf("unexpected outbox PO: %+v", po)
	}
}

func TestTelemetryRepositoryRejectsNonUUIDWorkspaceBeforeDB(t *testing.T) {
	r := repo.NewRepository(nil)
	if r == nil {
		t.Fatal("expected non-nil repository")
	}
	if !r.PersistsOutboxAtomically() {
		t.Fatal("expected telemetry Repository to report PersistsOutboxAtomically() == true")
	}
	ctx := context.Background()
	badWS := contracts.WorkspaceID("ws_not_a_uuid")

	if err := r.SaveWithOutbox(ctx, domain.AlertObservation{WorkspaceID: badWS}, kernel.OutboxRecord{}); err == nil {
		t.Fatal("expected SaveWithOutbox to reject non-UUID workspace")
	}
	if _, err := r.Query(ctx, domain.AlertQuery{WorkspaceID: badWS, Limit: 10}); err == nil {
		t.Fatal("expected Query to reject non-UUID workspace")
	}
}
