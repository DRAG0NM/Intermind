// Package app implements compliance audit, legal hold, and evidence bundle use cases.
package app

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"sync"
	"time"

	"github.com/intermind-ai/intermind/v2/services/control-plane/modules/compliance/internal/domain"
	"github.com/intermind-ai/intermind/v2/services/control-plane/pkg/contracts"
)

type ComplianceRepository interface {
	AppendAudit(ctx context.Context, entry domain.AuditEntry) error
	ListAudit(ctx context.Context, ws contracts.WorkspaceID, limit int) ([]domain.AuditEntry, error)
	SaveLegalHold(ctx context.Context, hold domain.LegalHold) error
	ListLegalHolds(ctx context.Context, ws contracts.WorkspaceID) ([]domain.LegalHold, error)
}

type Service struct {
	repo    ComplianceRepository
	pubKey  ed25519.PublicKey
	privKey ed25519.PrivateKey
}

func NewService(repo ComplianceRepository) (*Service, error) {
	if repo == nil {
		repo = newMemoryRepo()
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate compliance signing key: %w", err)
	}
	return &Service{repo: repo, pubKey: pub, privKey: priv}, nil
}

func (s *Service) PublicKey() ed25519.PublicKey { return s.pubKey }

func (s *Service) AppendAudit(ctx context.Context, ws contracts.WorkspaceID, actorID, action, resourceURN, decision string, details map[string]any) (domain.AuditEntry, error) {
	id, err := newUUID()
	if err != nil {
		return domain.AuditEntry{}, err
	}
	entry, err := domain.NewAuditEntry(id, ws, actorID, action, resourceURN, decision, details, time.Now().UTC())
	if err != nil {
		return domain.AuditEntry{}, err
	}
	if err := s.repo.AppendAudit(ctx, entry); err != nil {
		return domain.AuditEntry{}, err
	}
	return entry, nil
}

func (s *Service) ListAudit(ctx context.Context, ws contracts.WorkspaceID, limit int) ([]domain.AuditEntry, error) {
	if err := ws.Validate(); err != nil {
		return nil, err
	}
	if limit <= 0 || limit > 500 {
		limit = 50
	}
	return s.repo.ListAudit(ctx, ws, limit)
}

func (s *Service) CreateLegalHold(ctx context.Context, ws contracts.WorkspaceID, targetRef, reason, createdBy string) (domain.LegalHold, error) {
	id, err := newUUID()
	if err != nil {
		return domain.LegalHold{}, err
	}
	hold, err := domain.NewLegalHold(id, ws, targetRef, reason, createdBy, true, time.Now().UTC(), nil)
	if err != nil {
		return domain.LegalHold{}, err
	}
	if err := s.repo.SaveLegalHold(ctx, hold); err != nil {
		return domain.LegalHold{}, err
	}
	return hold, nil
}

func (s *Service) ListLegalHolds(ctx context.Context, ws contracts.WorkspaceID) ([]domain.LegalHold, error) {
	if err := ws.Validate(); err != nil {
		return nil, err
	}
	return s.repo.ListLegalHolds(ctx, ws)
}

func (s *Service) AssertPurgeAllowed(ctx context.Context, ws contracts.WorkspaceID, targetRef string) error {
	holds, err := s.ListLegalHolds(ctx, ws)
	if err != nil {
		return err
	}
	return domain.CanPurge(holds, targetRef)
}

func (s *Service) BuildSignedEvidenceBundle(ctx context.Context, ws contracts.WorkspaceID, createdBy string, files []domain.EvidenceFileInput) (domain.EvidenceBundle, error) {
	bundleID, err := newUUID()
	if err != nil {
		return domain.EvidenceBundle{}, err
	}
	bundle, err := domain.BuildEvidenceBundle(bundleID, ws, createdBy, time.Now().UTC(), s.privKey, files)
	if err != nil {
		return domain.EvidenceBundle{}, err
	}
	_, _ = s.AppendAudit(ctx, ws, createdBy, "compliance.export_evidence_bundle", "urn:evidence:"+bundleID, "allow", map[string]any{
		"manifest_hash": bundle.ManifestHash,
		"file_count":    len(bundle.Files),
	})
	return bundle, nil
}

func (s *Service) VerifyEvidenceBundle(bundle domain.EvidenceBundle) error {
	return domain.VerifyEvidenceBundle(bundle, s.pubKey)
}

type memoryRepo struct {
	mu     sync.RWMutex
	audits []domain.AuditEntry
	holds  []domain.LegalHold
}

func newMemoryRepo() *memoryRepo { return &memoryRepo{} }

func (m *memoryRepo) AppendAudit(_ context.Context, entry domain.AuditEntry) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.audits = append(m.audits, entry)
	return nil
}

func (m *memoryRepo) ListAudit(_ context.Context, ws contracts.WorkspaceID, limit int) ([]domain.AuditEntry, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]domain.AuditEntry, 0)
	for i := len(m.audits) - 1; i >= 0 && len(out) < limit; i-- {
		if m.audits[i].WorkspaceID == ws {
			out = append(out, m.audits[i])
		}
	}
	return out, nil
}

func (m *memoryRepo) SaveLegalHold(_ context.Context, hold domain.LegalHold) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.holds = append(m.holds, hold)
	return nil
}

func (m *memoryRepo) ListLegalHolds(_ context.Context, ws contracts.WorkspaceID) ([]domain.LegalHold, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]domain.LegalHold, 0)
	for _, h := range m.holds {
		if h.WorkspaceID == ws {
			out = append(out, h)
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
