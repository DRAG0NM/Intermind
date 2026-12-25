// Package domain holds pure AlertObservation entities and deterministic fingerprinting.
package domain

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/DRAG0NM/Intermind/services/control-plane/pkg/contracts"
)

// AlertQuery captures workspace-scoped filtering criteria for alert observations.
type AlertQuery struct {
	WorkspaceID contracts.WorkspaceID
	TargetURN   string
	Severity    Severity
	Limit       int
}

const (
	// MaxAlertTitleBytes caps alert title length.
	MaxAlertTitleBytes = 512
	// MaxAlertSummaryBytes caps alert summary length.
	MaxAlertSummaryBytes = 4096
	// MaxAlertLabels caps the number of alert labels.
	MaxAlertLabels = 64
	// MaxAlertAnnotations caps the number of alert annotations.
	MaxAlertAnnotations = 64
)

// Severity matches contracts/events/telemetry.alert_observed.v1.schema.json.
type Severity string

const (
	SeverityInfo     Severity = "info"
	SeverityWarning  Severity = "warning"
	SeverityError    Severity = "error"
	SeverityCritical Severity = "critical"
)

func (s Severity) Valid() bool {
	switch s {
	case SeverityInfo, SeverityWarning, SeverityError, SeverityCritical:
		return true
	default:
		return false
	}
}

// AlertObservation represents a normalized alert observed by cp.telemetry.
type AlertObservation struct {
	ID           string
	AlertID      string
	WorkspaceID  contracts.WorkspaceID
	Fingerprint  string
	Severity     Severity
	Title        string
	Summary      string
	TargetURN    string
	SourceSystem string
	StartsAt     time.Time
	EndsAt       *time.Time
	Labels       map[string]string
	Annotations  map[string]string
}

// ComputeFingerprint builds a deterministic SHA-256 alert fingerprint.
func ComputeFingerprint(ws contracts.WorkspaceID, sourceSystem, targetURN, title string) string {
	h := sha256.Sum256([]byte(strings.Join([]string{ws.String(), sourceSystem, targetURN, title}, "|")))
	return hex.EncodeToString(h[:16])
}

// NewAlertObservation validates and normalizes an incoming alert observation.
func NewAlertObservation(
	id string,
	alertID string,
	ws contracts.WorkspaceID,
	fingerprint string,
	severity Severity,
	title string,
	summary string,
	targetURN string,
	sourceSystem string,
	startsAt time.Time,
	endsAt *time.Time,
	labels map[string]string,
	annotations map[string]string,
) (AlertObservation, error) {
	if id == "" {
		return AlertObservation{}, errors.New("alert record id is required")
	}
	if strings.TrimSpace(alertID) == "" {
		return AlertObservation{}, errors.New("alert_id is required")
	}
	if err := ws.Validate(); err != nil {
		return AlertObservation{}, fmt.Errorf("invalid alert workspace_id: %w", err)
	}
	severity = Severity(strings.ToLower(strings.TrimSpace(string(severity))))
	if !severity.Valid() {
		return AlertObservation{}, fmt.Errorf("invalid severity %q", severity)
	}
	if len(title) > MaxAlertTitleBytes {
		return AlertObservation{}, fmt.Errorf("alert title exceeds maximum length of %d bytes", MaxAlertTitleBytes)
	}
	title = strings.TrimSpace(title)
	if title == "" {
		return AlertObservation{}, errors.New("alert title is required")
	}
	if len(summary) > MaxAlertSummaryBytes {
		return AlertObservation{}, fmt.Errorf("alert summary exceeds maximum length of %d bytes", MaxAlertSummaryBytes)
	}
	if len(labels) > MaxAlertLabels {
		return AlertObservation{}, fmt.Errorf("alert labels count exceeds maximum of %d", MaxAlertLabels)
	}
	if len(annotations) > MaxAlertAnnotations {
		return AlertObservation{}, fmt.Errorf("alert annotations count exceeds maximum of %d", MaxAlertAnnotations)
	}
	if !strings.HasPrefix(targetURN, "urn:") {
		return AlertObservation{}, fmt.Errorf("target_urn %q must start with 'urn:'", targetURN)
	}
	sourceSystem = strings.TrimSpace(sourceSystem)
	if sourceSystem == "" {
		return AlertObservation{}, errors.New("source_system is required")
	}
	if strings.TrimSpace(fingerprint) == "" {
		fingerprint = ComputeFingerprint(ws, sourceSystem, targetURN, title)
	}
	if startsAt.IsZero() {
		startsAt = time.Now().UTC()
	}
	var copiedEnds *time.Time
	if endsAt != nil && !endsAt.IsZero() {
		t := endsAt.UTC()
		copiedEnds = &t
	}
	if copiedEnds != nil && copiedEnds.Before(startsAt.UTC()) {
		return AlertObservation{}, errors.New("ends_at must not precede starts_at")
	}
	return AlertObservation{
		ID:           id,
		AlertID:      alertID,
		WorkspaceID:  ws,
		Fingerprint:  fingerprint,
		Severity:     severity,
		Title:        title,
		Summary:      strings.TrimSpace(summary),
		TargetURN:    targetURN,
		SourceSystem: sourceSystem,
		StartsAt:     startsAt.UTC(),
		EndsAt:       copiedEnds,
		Labels:       cloneMap(labels),
		Annotations:  cloneMap(annotations),
	}, nil
}

func cloneMap(src map[string]string) map[string]string {
	if len(src) == 0 {
		return nil
	}
	dst := make(map[string]string, len(src))
	for k, v := range src {
		dst[k] = v
	}
	return dst
}
