// Package repo implements PostgreSQL persistence for guarded diagnostic console sessions.
package repo

import (
	"encoding/json"
	"time"

	"github.com/DRAG0NM/Intermind/services/control-plane/modules/console/internal/domain"
	"github.com/DRAG0NM/Intermind/services/control-plane/pkg/contracts"
)

// ConsoleSessionModel is the GORM PO for cp.console_sessions.
type ConsoleSessionModel struct {
	ID              string          `gorm:"column:id;type:uuid;primaryKey"`
	WorkspaceID     string          `gorm:"column:workspace_id;type:uuid;not null"`
	TargetURN       string          `gorm:"column:target_urn;not null"`
	ActorID         string          `gorm:"column:actor_id;not null"`
	Kind            string          `gorm:"column:kind;not null"`
	Status          string          `gorm:"column:status;not null"`
	ReadOnly        bool            `gorm:"column:read_only;not null"`
	EntriesJSON     json.RawMessage `gorm:"column:entries;type:jsonb;not null"`
	TranscriptHash  string          `gorm:"column:transcript_hash;not null"`
	BlockedAttempts int             `gorm:"column:blocked_attempts;not null"`
	CreatedAt       time.Time       `gorm:"column:created_at;not null"`
	ClosedAt        *time.Time      `gorm:"column:closed_at"`
}

func (ConsoleSessionModel) TableName() string { return "cp.console_sessions" }

func (m ConsoleSessionModel) ToDomain() (domain.ConsoleSession, error) {
	var entries []domain.TranscriptEntry
	if len(m.EntriesJSON) > 0 {
		if err := json.Unmarshal(m.EntriesJSON, &entries); err != nil {
			return domain.ConsoleSession{}, err
		}
	}
	return domain.NewConsoleSession(
		m.ID,
		contracts.WorkspaceID(m.WorkspaceID),
		m.TargetURN,
		m.ActorID,
		domain.SessionKind(m.Kind),
		domain.SessionStatus(m.Status),
		m.ReadOnly,
		entries,
		m.TranscriptHash,
		m.BlockedAttempts,
		m.CreatedAt,
		m.ClosedAt,
	)
}

func FromDomain(s domain.ConsoleSession) (ConsoleSessionModel, error) {
	entriesRaw := json.RawMessage(`[]`)
	if len(s.Entries) > 0 {
		b, err := json.Marshal(s.Entries)
		if err != nil {
			return ConsoleSessionModel{}, err
		}
		entriesRaw = b
	}
	return ConsoleSessionModel{
		ID:              s.ID,
		WorkspaceID:     s.WorkspaceID.String(),
		TargetURN:       s.TargetURN,
		ActorID:         s.ActorID,
		Kind:            string(s.Kind),
		Status:          string(s.Status),
		ReadOnly:        s.ReadOnly,
		EntriesJSON:     entriesRaw,
		TranscriptHash:  s.TranscriptHash,
		BlockedAttempts: s.BlockedAttempts,
		CreatedAt:       s.CreatedAt.UTC(),
		ClosedAt:        s.ClosedAt,
	}, nil
}
