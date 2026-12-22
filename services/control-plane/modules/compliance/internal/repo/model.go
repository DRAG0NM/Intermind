// Package repo implements PostgreSQL persistence for compliance with explicit PO <-> Domain mapping.
package repo

import (
	"encoding/json"
	"time"

	"github.com/intermind-ai/intermind/v2/services/control-plane/modules/compliance/internal/domain"
	"github.com/intermind-ai/intermind/v2/services/control-plane/pkg/contracts"
)

type AuditLogModel struct {
	ID          string          `gorm:"column:id;type:uuid;primaryKey"`
	WorkspaceID string          `gorm:"column:workspace_id;type:uuid;not null;index"`
	ActorID     string          `gorm:"column:actor_id;not null"`
	Action      string          `gorm:"column:action;not null"`
	ResourceURN string          `gorm:"column:resource_urn;not null"`
	Decision    string          `gorm:"column:decision;not null"`
	DetailsJSON json.RawMessage `gorm:"column:details;type:jsonb;not null"`
	RecordedAt  time.Time       `gorm:"column:recorded_at;not null"`
}

func (AuditLogModel) TableName() string { return "cp.audit_logs" }

func (m AuditLogModel) ToDomain() (domain.AuditEntry, error) {
	var details map[string]any
	if len(m.DetailsJSON) > 0 {
		if err := json.Unmarshal(m.DetailsJSON, &details); err != nil {
			return domain.AuditEntry{}, err
		}
	}
	return domain.NewAuditEntry(m.ID, contracts.WorkspaceID(m.WorkspaceID), m.ActorID, m.Action, m.ResourceURN, m.Decision, details, m.RecordedAt)
}

func AuditFromDomain(e domain.AuditEntry) (AuditLogModel, error) {
	raw := json.RawMessage(`{}`)
	if len(e.Details) > 0 {
		b, err := json.Marshal(e.Details)
		if err != nil {
			return AuditLogModel{}, err
		}
		raw = b
	}
	return AuditLogModel{
		ID:          e.ID,
		WorkspaceID: e.WorkspaceID.String(),
		ActorID:     e.ActorID,
		Action:      e.Action,
		ResourceURN: e.ResourceURN,
		Decision:    e.Decision,
		DetailsJSON: raw,
		RecordedAt:  e.RecordedAt.UTC(),
	}, nil
}

type LegalHoldModel struct {
	ID          string     `gorm:"column:id;type:uuid;primaryKey"`
	WorkspaceID string     `gorm:"column:workspace_id;type:uuid;not null;index"`
	TargetRef   string     `gorm:"column:target_ref;not null"`
	Reason      string     `gorm:"column:reason;not null"`
	CreatedBy   string     `gorm:"column:created_by;not null"`
	Active      bool       `gorm:"column:active;not null"`
	CreatedAt   time.Time  `gorm:"column:created_at;not null"`
	ReleasedAt  *time.Time `gorm:"column:released_at"`
}

func (LegalHoldModel) TableName() string { return "cp.legal_holds" }

func (m LegalHoldModel) ToDomain() (domain.LegalHold, error) {
	return domain.NewLegalHold(m.ID, contracts.WorkspaceID(m.WorkspaceID), m.TargetRef, m.Reason, m.CreatedBy, m.Active, m.CreatedAt, m.ReleasedAt)
}

func LegalHoldFromDomain(h domain.LegalHold) LegalHoldModel {
	return LegalHoldModel{
		ID:          h.ID,
		WorkspaceID: h.WorkspaceID.String(),
		TargetRef:   h.TargetRef,
		Reason:      h.Reason,
		CreatedBy:   h.CreatedBy,
		Active:      h.Active,
		CreatedAt:   h.CreatedAt.UTC(),
		ReleasedAt:  h.ReleasedAt,
	}
}
