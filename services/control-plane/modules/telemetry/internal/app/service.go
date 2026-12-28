// Package app implements telemetry alert ingestion and CloudEvents emission.
package app

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sync"
	"time"

	"github.com/DRAG0NM/Intermind/services/control-plane/kernel"
	"github.com/DRAG0NM/Intermind/services/control-plane/modules/telemetry/internal/domain"
	"github.com/DRAG0NM/Intermind/services/control-plane/pkg/contracts"
)

const (
	EventSourceTelemetry   = "urn:intermind:control-plane:telemetry"
	EventTypeAlertObserved = "telemetry.alert.observed.v1"

	// DefaultMaxBufferedAlerts caps the in-memory telemetry alert buffer to prevent OOM (M2-09).
	DefaultMaxBufferedAlerts = 4096
	// DefaultMaxBufferedOutbox caps the in-memory telemetry outbox buffer to prevent OOM (M2-09).
	DefaultMaxBufferedOutbox = 4096
)

// AlertQuery aliases domain.AlertQuery for callers of app.
type AlertQuery = domain.AlertQuery

type AlertRepository interface {
	SaveWithOutbox(ctx context.Context, alert domain.AlertObservation, rec kernel.OutboxRecord) error
	Query(ctx context.Context, q AlertQuery) ([]domain.AlertObservation, error)
}

type IngestAlertInput struct {
	WorkspaceID  contracts.WorkspaceID
	AlertID      string
	Fingerprint  string
	Severity     domain.Severity
	Title        string
	Summary      string
	TargetURN    string
	SourceSystem string
	StartsAt     time.Time
	EndsAt       *time.Time
	Labels       map[string]string
	Annotations  map[string]string
}

type atomicOutboxPersister interface {
	PersistsOutboxAtomically() bool
}

func (s *Service) repoPersistsOutboxAtomically() bool {
	p, ok := s.repo.(atomicOutboxPersister)
	return ok && p.PersistsOutboxAtomically()
}

type Service struct {
	repo              AlertRepository
	publisher         kernel.EventPublisher
	outboxStore       kernel.OutboxWriter
	outboxRelayActive bool
}

func NewService(repo AlertRepository, publisher kernel.EventPublisher) *Service {
	if repo == nil {
		repo = newMemoryRepo(DefaultMaxBufferedAlerts, DefaultMaxBufferedOutbox)
	}
	return &Service{repo: repo, publisher: publisher}
}

// WithOutboxStore routes telemetry alert CloudEvents through the configured outboxStore
// and suppresses direct publisher.Publish calls to prevent double-publishing (H3-04).
func (s *Service) WithOutboxStore(store kernel.OutboxWriter) *Service {
	if store != nil {
		s.outboxStore = store
		s.outboxRelayActive = true
	}
	return s
}

// WithOutboxRelayActive suppresses direct publisher.Publish calls when OutboxRelay is active.
func (s *Service) WithOutboxRelayActive(active bool) *Service {
	s.outboxRelayActive = active
	return s
}

// WithMaxBufferedAlerts overrides the bounded in-memory telemetry buffer capacity.
func (s *Service) WithMaxBufferedAlerts(maxAlerts int) *Service {
	if mr, ok := s.repo.(*memoryRepo); ok && maxAlerts > 0 {
		mr.setMaxAlerts(maxAlerts)
	}
	return s
}

func (s *Service) IngestAlert(ctx context.Context, in IngestAlertInput) (domain.AlertObservation, error) {
	id, err := newUUID()
	if err != nil {
		return domain.AlertObservation{}, err
	}
	alert, err := domain.NewAlertObservation(
		id,
		in.AlertID,
		in.WorkspaceID,
		in.Fingerprint,
		in.Severity,
		in.Title,
		in.Summary,
		in.TargetURN,
		in.SourceSystem,
		in.StartsAt,
		in.EndsAt,
		in.Labels,
		in.Annotations,
	)
	if err != nil {
		return domain.AlertObservation{}, err
	}

	subject, err := kernel.BuildSubject(alert.WorkspaceID, "telemetry", "alert_observed")
	if err != nil {
		return domain.AlertObservation{}, err
	}
	data := map[string]any{
		"alert_id":      alert.AlertID,
		"fingerprint":   alert.Fingerprint,
		"severity":      string(alert.Severity),
		"title":         alert.Title,
		"target_urn":    alert.TargetURN,
		"source_system": alert.SourceSystem,
		"starts_at":     alert.StartsAt.Format(time.RFC3339Nano),
	}
	if alert.Summary != "" {
		data["summary"] = alert.Summary
	}
	if alert.EndsAt != nil {
		data["ends_at"] = alert.EndsAt.Format(time.RFC3339Nano)
	}
	if len(alert.Labels) > 0 {
		data["labels"] = alert.Labels
	}
	if len(alert.Annotations) > 0 {
		data["annotations"] = alert.Annotations
	}

	evt, err := kernel.NewCloudEvent(alert.WorkspaceID, EventSourceTelemetry, EventTypeAlertObserved, subject, data)
	if err != nil {
		return domain.AlertObservation{}, err
	}
	payload, err := json.Marshal(evt)
	if err != nil {
		return domain.AlertObservation{}, err
	}
	rec := kernel.OutboxRecord{
		ID:           evt.ID,
		WorkspaceID:  alert.WorkspaceID,
		EventType:    evt.Type,
		Subject:      evt.Subject,
		AggregateURN: alert.TargetURN,
		Payload:      payload,
		CreatedAt:    evt.Time,
	}
	if err := s.repo.SaveWithOutbox(ctx, alert, rec); err != nil {
		return domain.AlertObservation{}, err
	}
	if s.outboxStore != nil && !s.repoPersistsOutboxAtomically() {
		if err := s.outboxStore.Append(ctx, rec); err != nil {
			return domain.AlertObservation{}, err
		}
	}
	// Only publish directly when no OutboxRelay is active (prevents double-publish).
	if s.publisher != nil && !s.outboxRelayActive {
		if err := s.publisher.Publish(ctx, evt); err != nil {
			return domain.AlertObservation{}, err
		}
	}
	return alert, nil
}

func (s *Service) QueryAlerts(ctx context.Context, q AlertQuery) ([]domain.AlertObservation, error) {
	if err := q.WorkspaceID.Validate(); err != nil {
		return nil, err
	}
	if q.Limit <= 0 || q.Limit > 500 {
		q.Limit = 50
	}
	return s.repo.Query(ctx, q)
}

type memoryRepo struct {
	mu        sync.RWMutex
	maxAlerts int
	maxOutbox int
	alerts    []domain.AlertObservation
	outbox    []kernel.OutboxRecord
}

func newMemoryRepo(maxAlerts, maxOutbox int) *memoryRepo {
	if maxAlerts <= 0 {
		maxAlerts = DefaultMaxBufferedAlerts
	}
	if maxOutbox <= 0 {
		maxOutbox = DefaultMaxBufferedOutbox
	}
	return &memoryRepo{maxAlerts: maxAlerts, maxOutbox: maxOutbox}
}

func (m *memoryRepo) setMaxAlerts(maxAlerts int) {
	if maxAlerts <= 0 {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.maxAlerts = maxAlerts
	if len(m.alerts) > maxAlerts {
		drop := len(m.alerts) - maxAlerts
		copy(m.alerts, m.alerts[drop:])
		var zero domain.AlertObservation
		for i := maxAlerts; i < len(m.alerts); i++ {
			m.alerts[i] = zero
		}
		m.alerts = m.alerts[:maxAlerts]
	}
}

func (m *memoryRepo) SaveWithOutbox(_ context.Context, alert domain.AlertObservation, rec kernel.OutboxRecord) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	alertLimit := m.maxAlerts
	if alertLimit <= 0 {
		alertLimit = DefaultMaxBufferedAlerts
	}
	if len(m.alerts) >= alertLimit {
		drop := len(m.alerts) - alertLimit + 1
		copy(m.alerts, m.alerts[drop:])
		var zero domain.AlertObservation
		for i := len(m.alerts) - drop; i < len(m.alerts); i++ {
			m.alerts[i] = zero
		}
		m.alerts = m.alerts[:len(m.alerts)-drop]
	}
	m.alerts = append(m.alerts, alert)

	outboxLimit := m.maxOutbox
	if outboxLimit <= 0 {
		outboxLimit = DefaultMaxBufferedOutbox
	}
	if len(m.outbox) >= outboxLimit {
		drop := len(m.outbox) - outboxLimit + 1
		copy(m.outbox, m.outbox[drop:])
		var zeroRec kernel.OutboxRecord
		for i := len(m.outbox) - drop; i < len(m.outbox); i++ {
			m.outbox[i] = zeroRec
		}
		m.outbox = m.outbox[:len(m.outbox)-drop]
	}
	m.outbox = append(m.outbox, rec)
	return nil
}

func (m *memoryRepo) Query(_ context.Context, q AlertQuery) ([]domain.AlertObservation, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]domain.AlertObservation, 0)
	for _, a := range m.alerts {
		if a.WorkspaceID != q.WorkspaceID {
			continue
		}
		if q.TargetURN != "" && a.TargetURN != q.TargetURN {
			continue
		}
		if q.Severity != "" && a.Severity != q.Severity {
			continue
		}
		out = append(out, a)
		if len(out) >= q.Limit {
			break
		}
	}
	return out, nil
}

func newUUID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("generate uuid: %w", err)
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	h := hex.EncodeToString(b[:])
	return fmt.Sprintf("%s-%s-%s-%s-%s", h[0:8], h[8:12], h[12:16], h[16:20], h[20:32]), nil
}
