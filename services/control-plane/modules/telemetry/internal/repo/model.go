// Package repo implements PostgreSQL persistence for telemetry alerts with atomic Outbox writes.
package repo

import (
	"encoding/json"
	"time"

	"github.com/intermind-ai/intermind/v2/services/control-plane/kernel"
	"github.com/intermind-ai/intermind/v2/services/control-plane/modules/telemetry/internal/domain"
	"github.com/intermind-ai/intermind/v2/services/control-plane/pkg/contracts"
)

type AlertObservationModel struct {
	ID              string          `gorm:"column:id;type:uuid;primaryKey"`
	WorkspaceID     string          `gorm:"column:workspace_id;type:uuid;not null;uniqueIndex:ux_alert_ws_id"`
	AlertID         string          `gorm:"column:alert_id;not null;uniqueIndex:ux_alert_ws_id"`
	Fingerprint     string          `gorm:"column:fingerprint;not null"`
	Severity        string          `gorm:"column:severity;not null"`
	Title           string          `gorm:"column:title;not null"`
	Summary         string          `gorm:"column:summary;not null"`
	TargetURN       string          `gorm:"column:target_urn;not null"`
	SourceSystem    string          `gorm:"column:source_system;not null"`
	StartsAt        time.Time       `gorm:"column:starts_at;not null"`
	EndsAt          *time.Time      `gorm:"column:ends_at"`
	LabelsJSON      json.RawMessage `gorm:"column:labels;type:jsonb;not null"`
	AnnotationsJSON json.RawMessage `gorm:"column:annotations;type:jsonb;not null"`
}

func (AlertObservationModel) TableName() string { return "cp.alert_observations" }

func (m AlertObservationModel) ToDomain() (domain.AlertObservation, error) {
	var labels map[string]string
	if len(m.LabelsJSON) > 0 {
		if err := json.Unmarshal(m.LabelsJSON, &labels); err != nil {
			return domain.AlertObservation{}, err
		}
	}
	var annotations map[string]string
	if len(m.AnnotationsJSON) > 0 {
		if err := json.Unmarshal(m.AnnotationsJSON, &annotations); err != nil {
			return domain.AlertObservation{}, err
		}
	}
	return domain.NewAlertObservation(
		m.ID, m.AlertID, contracts.WorkspaceID(m.WorkspaceID), m.Fingerprint,
		domain.Severity(m.Severity), m.Title, m.Summary, m.TargetURN,
		m.SourceSystem, m.StartsAt, m.EndsAt, labels, annotations,
	)
}

func FromDomain(a domain.AlertObservation) (AlertObservationModel, error) {
	labelsRaw, err := marshalMap(a.Labels)
	if err != nil {
		return AlertObservationModel{}, err
	}
	annotationsRaw, err := marshalMap(a.Annotations)
	if err != nil {
		return AlertObservationModel{}, err
	}
	return AlertObservationModel{
		ID:              a.ID,
		WorkspaceID:     a.WorkspaceID.String(),
		AlertID:         a.AlertID,
		Fingerprint:     a.Fingerprint,
		Severity:        string(a.Severity),
		Title:           a.Title,
		Summary:         a.Summary,
		TargetURN:       a.TargetURN,
		SourceSystem:    a.SourceSystem,
		StartsAt:        a.StartsAt.UTC(),
		EndsAt:          a.EndsAt,
		LabelsJSON:      labelsRaw,
		AnnotationsJSON: annotationsRaw,
	}, nil
}

func marshalMap(m map[string]string) (json.RawMessage, error) {
	if len(m) == 0 {
		return json.RawMessage(`{}`), nil
	}
	b, err := json.Marshal(m)
	if err != nil {
		return nil, err
	}
	return b, nil
}

type OutboxEventModel struct {
	ID           string          `gorm:"column:id;type:uuid;primaryKey"`
	WorkspaceID  string          `gorm:"column:workspace_id;type:uuid;not null"`
	EventType    string          `gorm:"column:event_type;not null"`
	Subject      string          `gorm:"column:subject;not null"`
	AggregateURN string          `gorm:"column:aggregate_urn;not null"`
	Payload      json.RawMessage `gorm:"column:payload;type:jsonb;not null"`
	CreatedAt    time.Time       `gorm:"column:created_at;primaryKey"`
}

func (OutboxEventModel) TableName() string { return "cp.outbox_events" }

func OutboxFromRecord(rec kernel.OutboxRecord) OutboxEventModel {
	return OutboxEventModel{
		ID:           rec.ID,
		WorkspaceID:  rec.WorkspaceID.String(),
		EventType:    rec.EventType,
		Subject:      rec.Subject,
		AggregateURN: rec.AggregateURN,
		Payload:      rec.Payload,
		CreatedAt:    rec.CreatedAt.UTC(),
	}
}
