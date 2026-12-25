package domain_test

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/DRAG0NM/Intermind/services/control-plane/modules/telemetry/internal/domain"
	"github.com/DRAG0NM/Intermind/services/control-plane/pkg/contracts"
)

func TestNewAlertObservationTemporalAndSizeBounds(t *testing.T) {
	ws := contracts.WorkspaceID("ws_tel_bounds")
	start := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)
	before := start.Add(-1 * time.Second)
	after := start.Add(1 * time.Second)

	makeMap := func(n int) map[string]string {
		m := make(map[string]string, n)
		for i := 0; i < n; i++ {
			m[fmt.Sprintf("k%d", i)] = "v"
		}
		return m
	}

	// ends_at < starts_at rejected.
	if _, err := domain.NewAlertObservation(
		"id-1", "alert-1", ws, "", domain.SeverityWarning,
		"Valid title", "Valid summary", "urn:host:prod/node/a", "prometheus",
		start, &before, nil, nil,
	); err == nil || !strings.Contains(err.Error(), "ends_at must not precede starts_at") {
		t.Fatalf("expected ends_at temporal error, got %v", err)
	}

	// ends_at == starts_at and ends_at > starts_at accepted.
	for _, end := range []time.Time{start, after} {
		e := end
		if _, err := domain.NewAlertObservation(
			"id-ok", "alert-ok", ws, "", domain.SeverityInfo,
			strings.Repeat("t", domain.MaxAlertTitleBytes),
			strings.Repeat("s", domain.MaxAlertSummaryBytes),
			"urn:host:prod/node/a", "prometheus",
			start, &e, makeMap(domain.MaxAlertLabels), makeMap(domain.MaxAlertAnnotations),
		); err != nil {
			t.Fatalf("expected boundary alert to succeed (end=%s), got %v", end, err)
		}
	}

	// Oversized title rejected.
	if _, err := domain.NewAlertObservation(
		"id-2", "alert-2", ws, "", domain.SeverityWarning,
		strings.Repeat("t", domain.MaxAlertTitleBytes+1), "ok", "urn:host:prod/node/a", "prometheus",
		start, nil, nil, nil,
	); err == nil {
		t.Fatal("expected oversized title to be rejected")
	}

	// Oversized summary rejected.
	if _, err := domain.NewAlertObservation(
		"id-3", "alert-3", ws, "", domain.SeverityWarning,
		"ok", strings.Repeat("s", domain.MaxAlertSummaryBytes+1), "urn:host:prod/node/a", "prometheus",
		start, nil, nil, nil,
	); err == nil {
		t.Fatal("expected oversized summary to be rejected")
	}

	// >64 labels rejected.
	if _, err := domain.NewAlertObservation(
		"id-4", "alert-4", ws, "", domain.SeverityWarning,
		"ok", "ok", "urn:host:prod/node/a", "prometheus",
		start, nil, makeMap(domain.MaxAlertLabels+1), nil,
	); err == nil {
		t.Fatal("expected >64 labels to be rejected")
	}

	// >64 annotations rejected.
	if _, err := domain.NewAlertObservation(
		"id-5", "alert-5", ws, "", domain.SeverityWarning,
		"ok", "ok", "urn:host:prod/node/a", "prometheus",
		start, nil, nil, makeMap(domain.MaxAlertAnnotations+1),
	); err == nil {
		t.Fatal("expected >64 annotations to be rejected")
	}
}
