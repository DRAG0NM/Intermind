// Package app implements compliance audit, legal hold, and evidence bundle use cases.
package app

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/DRAG0NM/Intermind/services/control-plane/kernel"
	"github.com/DRAG0NM/Intermind/services/control-plane/modules/compliance/internal/domain"
	"github.com/DRAG0NM/Intermind/services/control-plane/pkg/contracts"
)

const (
	// ComplianceHMACKeyEnvVar provides the persistent HMAC/evidence signing key.
	ComplianceHMACKeyEnvVar = "INTERMIND_COMPLIANCE_HMAC_KEY"
	// IntermindEnvVar controls fail-closed production checks.
	IntermindEnvVar = kernel.IntermindEnvVar
	// DefaultMaxBufferedAudits caps in-memory audit logs to prevent OOM.
	DefaultMaxBufferedAudits = 4096
	// DefaultMaxBufferedLegalHolds caps in-memory legal holds to prevent OOM.
	DefaultMaxBufferedLegalHolds = 2048
	// MinComplianceHMACKeyBytes enforces minimum entropy length in production.
	MinComplianceHMACKeyBytes = 32
	// MaxEvidenceBundleFiles caps the number of files allowed in a single evidence bundle.
	MaxEvidenceBundleFiles = 256
	// MaxEvidenceBundleTotalBytes caps total raw file bytes allowed in a single evidence bundle.
	MaxEvidenceBundleTotalBytes = 16 * 1024 * 1024
)

// AuditGenesisPrevHash is the canonical prev_hash assigned to the first entry of a workspace audit chain.
const AuditGenesisPrevHash = domain.AuditGenesisPrevHash

// ErrComplianceKeyRequired is returned in production when INTERMIND_COMPLIANCE_HMAC_KEY is unset.
var ErrComplianceKeyRequired = errors.New("INTERMIND_COMPLIANCE_HMAC_KEY is required when INTERMIND_ENV=production (or prod)")

// ErrComplianceKeyWeak is returned in production when INTERMIND_COMPLIANCE_HMAC_KEY is shorter than 32 bytes.
var ErrComplianceKeyWeak = errors.New("INTERMIND_COMPLIANCE_HMAC_KEY must be at least 32 bytes when INTERMIND_ENV=production (or prod)")

// ErrEvidenceBundleTooLarge is returned when an evidence bundle exceeds file count or total byte bounds.
var ErrEvidenceBundleTooLarge = errors.New("evidence bundle exceeds maximum file count or total byte limit")

// ErrAuditChainTampered is re-exported from domain for callers verifying audit chain integrity.
var ErrAuditChainTampered = domain.ErrAuditChainTampered

type ComplianceRepository interface {
	AppendAudit(ctx context.Context, entry domain.AuditEntry) error
	ListAudit(ctx context.Context, ws contracts.WorkspaceID, limit int) ([]domain.AuditEntry, error)
	SaveLegalHold(ctx context.Context, hold domain.LegalHold) error
	ListLegalHolds(ctx context.Context, ws contracts.WorkspaceID) ([]domain.LegalHold, error)
}

type auditChainAppender interface {
	AppendAuditChained(ctx context.Context, entry domain.AuditEntry) (domain.AuditEntry, error)
}

type auditChainReader interface {
	ListAuditChronological(ctx context.Context, ws contracts.WorkspaceID) ([]domain.AuditEntry, error)
}

type auditChainAnchorReader interface {
	AuditChainAnchor(ws contracts.WorkspaceID) string
}

type Service struct {
	repo      ComplianceRepository
	pubKey    ed25519.PublicKey
	privKey   ed25519.PrivateKey
	hmacKey   []byte
	ephemeral bool
}

func NewService(repo ComplianceRepository) (*Service, error) {
	return NewServiceWithEnv(repo, os.Getenv)
}

// NewServiceWithEnv initializes compliance signing keys from INTERMIND_COMPLIANCE_HMAC_KEY.
// In INTERMIND_ENV=production, a missing key fails closed. In dev/test, an ephemeral
// 32-byte key is generated when unset.
func NewServiceWithEnv(repo ComplianceRepository, getenv func(string) string) (*Service, error) {
	if repo == nil {
		repo = newMemoryRepo()
	}
	if getenv == nil {
		getenv = func(string) string { return "" }
	}
	rawKey := strings.TrimSpace(getenv(ComplianceHMACKeyEnvVar))
	isProd := kernel.IsProductionEnv(getenv(IntermindEnvVar))
	if rawKey == "" && isProd {
		return nil, ErrComplianceKeyRequired
	}
	if isProd && len(rawKey) < MinComplianceHMACKeyBytes {
		return nil, ErrComplianceKeyWeak
	}

	var (
		hmacKey   []byte
		ephemeral bool
		priv      ed25519.PrivateKey
		pub       ed25519.PublicKey
	)
	if rawKey != "" {
		hmacKey = []byte(rawKey)
		// Derive deterministic persistent Ed25519 keypair from the configured secret so
		// evidence bundles remain verifiable across control-plane restarts.
		seed := sha256.Sum256(append([]byte("intermind-compliance-ed25519-v1:"), hmacKey...))
		priv = ed25519.NewKeyFromSeed(seed[:])
		pub = priv.Public().(ed25519.PublicKey)
	} else {
		hmacKey = make([]byte, 32)
		if _, err := rand.Read(hmacKey); err != nil {
			return nil, fmt.Errorf("generate ephemeral compliance hmac key: %w", err)
		}
		var err error
		pub, priv, err = ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return nil, fmt.Errorf("generate compliance signing key: %w", err)
		}
		ephemeral = true
	}
	return &Service{
		repo:      repo,
		pubKey:    pub,
		privKey:   priv,
		hmacKey:   hmacKey,
		ephemeral: ephemeral,
	}, nil
}

func (s *Service) PublicKey() ed25519.PublicKey { return s.pubKey }
func (s *Service) IsEphemeralKey() bool         { return s.ephemeral }

// WithRepository replaces the backing compliance repository (used when wiring pgxpool).
func (s *Service) WithRepository(repo ComplianceRepository) *Service {
	if repo != nil {
		s.repo = repo
	}
	return s
}

// WithMaxBufferedLegalHolds overrides the bounded in-memory legal hold limit.
func (s *Service) WithMaxBufferedLegalHolds(maxHolds int) *Service {
	if mr, ok := s.repo.(*MemoryComplianceRepository); ok && maxHolds > 0 {
		mr.setMaxHolds(maxHolds)
	}
	return s
}

// WithMaxBufferedAudits overrides the bounded in-memory audit log limit.
func (s *Service) WithMaxBufferedAudits(maxAudits int) *Service {
	if mr, ok := s.repo.(*MemoryComplianceRepository); ok && maxAudits > 0 {
		mr.setMaxAudits(maxAudits)
	}
	return s
}

func (s *Service) AppendAudit(ctx context.Context, ws contracts.WorkspaceID, actorID, action, resourceURN, decision string, details map[string]any) (domain.AuditEntry, error) {
	id, err := newUUID()
	if err != nil {
		return domain.AuditEntry{}, err
	}
	entry, err := domain.NewAuditEntry(id, ws, actorID, action, resourceURN, decision, details, time.Now().UTC())
	if err != nil {
		return domain.AuditEntry{}, err
	}
	if appender, ok := s.repo.(auditChainAppender); ok {
		return appender.AppendAuditChained(ctx, entry)
	}
	if err := s.repo.AppendAudit(ctx, entry); err != nil {
		return domain.AuditEntry{}, err
	}
	return entry, nil
}

// VerifyAuditChain verifies the per-workspace tamper-evident SHA-256 audit hash chain
// in chronological order (oldest to newest). Returns the verified entry count or ErrAuditChainTampered.
func (s *Service) VerifyAuditChain(ctx context.Context, ws contracts.WorkspaceID) (int, error) {
	if err := ws.Validate(); err != nil {
		return 0, err
	}
	var entries []domain.AuditEntry
	var err error
	if reader, ok := s.repo.(auditChainReader); ok {
		entries, err = reader.ListAuditChronological(ctx, ws)
	} else {
		var desc []domain.AuditEntry
		desc, err = s.repo.ListAudit(ctx, ws, 500)
		if err == nil {
			entries = make([]domain.AuditEntry, len(desc))
			for i := range desc {
				entries[len(desc)-1-i] = desc[i]
			}
		}
	}
	if err != nil {
		return 0, err
	}
	anchor := domain.AuditGenesisPrevHash
	if anchorReader, ok := s.repo.(auditChainAnchorReader); ok {
		if a := anchorReader.AuditChainAnchor(ws); a != "" {
			anchor = a
		}
	}
	return domain.VerifyAuditChainFromAnchor(ws, anchor, entries)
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
	if len(files) > MaxEvidenceBundleFiles {
		return domain.EvidenceBundle{}, ErrEvidenceBundleTooLarge
	}
	var totalBytes int64
	for _, f := range files {
		n := int64(len(f.Content))
		if n > MaxEvidenceBundleTotalBytes-totalBytes {
			return domain.EvidenceBundle{}, ErrEvidenceBundleTooLarge
		}
		totalBytes += n
	}
	bundleID, err := newUUID()
	if err != nil {
		return domain.EvidenceBundle{}, err
	}
	bundle, err := domain.BuildEvidenceBundle(bundleID, ws, createdBy, time.Now().UTC(), s.privKey, files)
	if err != nil {
		return domain.EvidenceBundle{}, err
	}
	if len(s.hmacKey) > 0 {
		bundle.HMACSignatureHex = domain.ComputeBundleHMAC(bundle, s.hmacKey)
	}
	if _, err := s.AppendAudit(ctx, ws, createdBy, "compliance.export_evidence_bundle", "urn:evidence:"+bundleID, "allow", map[string]any{
		"manifest_hash": bundle.ManifestHash,
		"file_count":    len(bundle.Files),
	}); err != nil {
		return domain.EvidenceBundle{}, fmt.Errorf("persist evidence bundle audit log: %w", err)
	}
	return bundle, nil
}

func (s *Service) VerifyEvidenceBundle(bundle domain.EvidenceBundle) error {
	if err := domain.VerifyEvidenceBundle(bundle, s.pubKey); err != nil {
		return err
	}
	if len(s.hmacKey) > 0 && !domain.VerifyBundleHMAC(bundle, s.hmacKey) {
		return fmt.Errorf("%w: hmac-sha256 signature verification failed", domain.ErrEvidenceTampered)
	}
	return nil
}

// MemoryComplianceRepository is the concurrency-safe in-memory ComplianceRepository
// with atomic per-workspace SHA-256 audit hash chaining and bounded FIFO buffers.
type MemoryComplianceRepository struct {
	mu                  sync.RWMutex
	maxAudits           int
	maxHolds            int
	audits              []domain.AuditEntry
	chainTips           map[contracts.WorkspaceID]string
	evictedBasePrevHash map[contracts.WorkspaceID]string
	holds               []domain.LegalHold
}

// NewMemoryComplianceRepository constructs a concurrency-safe hash-chained in-memory repository.
func NewMemoryComplianceRepository() *MemoryComplianceRepository {
	return &MemoryComplianceRepository{
		maxAudits:           DefaultMaxBufferedAudits,
		maxHolds:            DefaultMaxBufferedLegalHolds,
		chainTips:           make(map[contracts.WorkspaceID]string),
		evictedBasePrevHash: make(map[contracts.WorkspaceID]string),
	}
}

func newMemoryRepo() *MemoryComplianceRepository {
	return NewMemoryComplianceRepository()
}

func cloneAuditEntry(entry domain.AuditEntry) domain.AuditEntry {
	if len(entry.Details) == 0 {
		return entry
	}
	copied := make(map[string]any, len(entry.Details))
	for k, v := range entry.Details {
		copied[k] = v
	}
	entry.Details = copied
	return entry
}

func (m *MemoryComplianceRepository) setMaxHolds(maxHolds int) {
	if maxHolds <= 0 {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.maxHolds = maxHolds
	if len(m.holds) > maxHolds {
		drop := len(m.holds) - maxHolds
		copy(m.holds, m.holds[drop:])
		var zero domain.LegalHold
		for i := len(m.holds) - drop; i < len(m.holds); i++ {
			m.holds[i] = zero
		}
		m.holds = m.holds[:len(m.holds)-drop]
	}
}

func (m *MemoryComplianceRepository) setMaxAudits(maxAudits int) {
	if maxAudits <= 0 {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.maxAudits = maxAudits
	if m.evictedBasePrevHash == nil {
		m.evictedBasePrevHash = make(map[contracts.WorkspaceID]string)
	}
	if len(m.audits) > maxAudits {
		drop := len(m.audits) - maxAudits
		for i := 0; i < drop; i++ {
			m.evictedBasePrevHash[m.audits[i].WorkspaceID] = m.audits[i].ChainHash
		}
		copy(m.audits, m.audits[drop:])
		var zero domain.AuditEntry
		for i := len(m.audits) - drop; i < len(m.audits); i++ {
			m.audits[i] = zero
		}
		m.audits = m.audits[:len(m.audits)-drop]
	}
}

// AuditChainAnchor returns the prev_hash anchor preceding the oldest retained entry for ws.
// When no entries for ws have been evicted, it returns AuditGenesisPrevHash.
func (m *MemoryComplianceRepository) AuditChainAnchor(ws contracts.WorkspaceID) string {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.evictedBasePrevHash != nil {
		if anchor := m.evictedBasePrevHash[ws]; anchor != "" {
			return anchor
		}
	}
	return domain.AuditGenesisPrevHash
}

// AppendAuditChained links entry onto its workspace SHA-256 hash chain atomically and returns the chained entry.
func (m *MemoryComplianceRepository) AppendAuditChained(_ context.Context, entry domain.AuditEntry) (domain.AuditEntry, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.chainTips == nil {
		m.chainTips = make(map[contracts.WorkspaceID]string)
	}
	if m.evictedBasePrevHash == nil {
		m.evictedBasePrevHash = make(map[contracts.WorkspaceID]string)
	}
	stored := cloneAuditEntry(entry)
	prev := m.chainTips[stored.WorkspaceID]
	if prev == "" {
		prev = domain.AuditGenesisPrevHash
	}
	stored.PrevHash = prev
	stored.ChainHash = domain.ComputeChainedAuditHash(prev, stored)
	m.chainTips[stored.WorkspaceID] = stored.ChainHash

	limit := m.maxAudits
	if limit <= 0 {
		limit = DefaultMaxBufferedAudits
	}
	if len(m.audits) >= limit {
		drop := len(m.audits) - limit + 1
		for i := 0; i < drop; i++ {
			m.evictedBasePrevHash[m.audits[i].WorkspaceID] = m.audits[i].ChainHash
		}
		copy(m.audits, m.audits[drop:])
		var zero domain.AuditEntry
		for i := len(m.audits) - drop; i < len(m.audits); i++ {
			m.audits[i] = zero
		}
		m.audits = m.audits[:len(m.audits)-drop]
	}
	m.audits = append(m.audits, stored)
	return cloneAuditEntry(stored), nil
}

func (m *MemoryComplianceRepository) AppendAudit(ctx context.Context, entry domain.AuditEntry) error {
	_, err := m.AppendAuditChained(ctx, entry)
	return err
}

func (m *MemoryComplianceRepository) ListAuditChronological(_ context.Context, ws contracts.WorkspaceID) ([]domain.AuditEntry, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]domain.AuditEntry, 0)
	for _, entry := range m.audits {
		if entry.WorkspaceID == ws {
			out = append(out, cloneAuditEntry(entry))
		}
	}
	return out, nil
}

func (m *MemoryComplianceRepository) ListAudit(_ context.Context, ws contracts.WorkspaceID, limit int) ([]domain.AuditEntry, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]domain.AuditEntry, 0)
	for i := len(m.audits) - 1; i >= 0 && len(out) < limit; i-- {
		if m.audits[i].WorkspaceID == ws {
			out = append(out, cloneAuditEntry(m.audits[i]))
		}
	}
	return out, nil
}

func (m *MemoryComplianceRepository) SaveLegalHold(_ context.Context, hold domain.LegalHold) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	limit := m.maxHolds
	if limit <= 0 {
		limit = DefaultMaxBufferedLegalHolds
	}
	if len(m.holds) >= limit {
		drop := len(m.holds) - limit + 1
		copy(m.holds, m.holds[drop:])
		var zero domain.LegalHold
		for i := len(m.holds) - drop; i < len(m.holds); i++ {
			m.holds[i] = zero
		}
		m.holds = m.holds[:len(m.holds)-drop]
	}
	m.holds = append(m.holds, hold)
	return nil
}

func (m *MemoryComplianceRepository) ListLegalHolds(_ context.Context, ws contracts.WorkspaceID) ([]domain.LegalHold, error) {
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
