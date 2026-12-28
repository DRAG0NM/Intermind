// Package app implements PKI use cases over the pure-Go SPIFFE CA.
package app

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/DRAG0NM/Intermind/services/control-plane/modules/pki/internal/domain"
	"github.com/DRAG0NM/Intermind/services/control-plane/pkg/contracts"
)

const (
	// DefaultMaxRevocationEntries caps tracked issued/revoked SVID metadata in memory.
	DefaultMaxRevocationEntries = 16384
)

var (
	// ErrSVIDRevoked re-exports domain.ErrSVIDRevoked for callers of app.
	ErrSVIDRevoked = domain.ErrSVIDRevoked
	// ErrCrossWorkspaceRevocation re-exports domain.ErrCrossWorkspaceRevocation for callers of app.
	ErrCrossWorkspaceRevocation = domain.ErrCrossWorkspaceRevocation
)

// RevocationStore tracks issued SVID ownership and revoked serial numbers.
type RevocationStore interface {
	TrackIssued(ctx context.Context, ws contracts.WorkspaceID, serial string, expiresAt time.Time) error
	Revoke(ctx context.Context, ws contracts.WorkspaceID, serial string) error
	IsRevoked(ctx context.Context, serial string) (bool, error)
}

// IssuedSVID describes a freshly minted SPIFFE SVID bundle.
type IssuedSVID struct {
	SPIFFEID  string
	CertPEM   string
	ExpiresAt time.Time
	TLSCert   tls.Certificate
	Leaf      *x509.Certificate
}

// RevocationHook is invoked after an SVID serial is successfully revoked.
type RevocationHook func(ws contracts.WorkspaceID, serial string, agentID string)

type workspaceRevocationChecker interface {
	IsRevokedInWorkspace(ctx context.Context, ws contracts.WorkspaceID, serial string) (bool, error)
}

// Service manages SPIFFE trust bundle exposure, short-lived SVID issuance, and revocation.
type Service struct {
	ca          *domain.CertificateAuthority
	revocations RevocationStore

	metaMu      sync.RWMutex
	serialAgent map[string]string
	agentOrder  []string
	maxMeta     int
	onRevoked   RevocationHook
}

// NewService constructs a PKI Service backed by an Ed25519 SPIFFE root CA.
func NewService(trustDomain string) (*Service, error) {
	ca, err := domain.NewCertificateAuthority(trustDomain, 365*24*time.Hour)
	if err != nil {
		return nil, err
	}
	return &Service{
		ca:          ca,
		revocations: newMemoryRevocationStore(DefaultMaxRevocationEntries),
		serialAgent: make(map[string]string),
		maxMeta:     DefaultMaxRevocationEntries,
	}, nil
}

// WithRevocationStore overrides the backing SVID revocation store.
func (s *Service) WithRevocationStore(store RevocationStore) *Service {
	if store != nil {
		s.revocations = store
	}
	return s
}

// WithMaxRevocationEntries overrides the in-memory revocation store FIFO cap.
func (s *Service) WithMaxRevocationEntries(maxEntries int) *Service {
	if maxEntries <= 0 {
		return s
	}
	if ms, ok := s.revocations.(*memoryRevocationStore); ok {
		ms.setMaxEntries(maxEntries)
	}
	s.metaMu.Lock()
	s.maxMeta = maxEntries
	s.capSerialAgentLocked()
	s.metaMu.Unlock()
	return s
}

// SetOnRevoked registers a callback invoked whenever an SVID is revoked.
func (s *Service) SetOnRevoked(fn RevocationHook) *Service {
	s.metaMu.Lock()
	s.onRevoked = fn
	s.metaMu.Unlock()
	return s
}

func (s *Service) capSerialAgentLocked() {
	limit := s.maxMeta
	if limit <= 0 {
		limit = DefaultMaxRevocationEntries
	}
	for len(s.serialAgent) > limit && len(s.agentOrder) > 0 {
		oldest := s.agentOrder[0]
		s.agentOrder[0] = ""
		s.agentOrder = s.agentOrder[1:]
		delete(s.serialAgent, oldest)
	}
}

func (s *Service) recordSerialAgent(serial, agentID string) {
	if serial == "" || agentID == "" {
		return
	}
	s.metaMu.Lock()
	defer s.metaMu.Unlock()
	if s.serialAgent == nil {
		s.serialAgent = make(map[string]string)
	}
	if _, exists := s.serialAgent[serial]; !exists {
		limit := s.maxMeta
		if limit <= 0 {
			limit = DefaultMaxRevocationEntries
		}
		for len(s.serialAgent) >= limit && len(s.agentOrder) > 0 {
			oldest := s.agentOrder[0]
			s.agentOrder[0] = ""
			s.agentOrder = s.agentOrder[1:]
			delete(s.serialAgent, oldest)
		}
		s.agentOrder = append(s.agentOrder, serial)
	}
	s.serialAgent[serial] = agentID
}

func (s *Service) lookupSerialAgentAndHook(serial string) (string, RevocationHook) {
	s.metaMu.RLock()
	defer s.metaMu.RUnlock()
	return s.serialAgent[serial], s.onRevoked
}

func (s *Service) TrustDomain() string      { return s.ca.TrustDomain() }
func (s *Service) RootPool() *x509.CertPool { return s.ca.RootPool() }
func (s *Service) CACertPEM() []byte        { return s.ca.CACertPEM() }

// IssueSVID mints a short-lived Ed25519 SVID for the given workspace and agent.
func (s *Service) IssueSVID(ws contracts.WorkspaceID, agentID string, ttl time.Duration, dnsNames []string, ips []net.IP) (IssuedSVID, error) {
	tlsCert, leaf, err := s.ca.IssueSVID(ws, agentID, ttl, dnsNames, ips)
	if err != nil {
		return IssuedSVID{}, err
	}
	if s.revocations != nil && leaf != nil && leaf.SerialNumber != nil {
		serial := leaf.SerialNumber.String()
		if err := s.revocations.TrackIssued(context.Background(), ws, serial, leaf.NotAfter.UTC()); err != nil {
			return IssuedSVID{}, err
		}
		s.recordSerialAgent(serial, agentID)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leaf.Raw})
	spiffeID := domain.SPIFFEID{
		TrustDomain: s.ca.TrustDomain(),
		WorkspaceID: ws,
		AgentID:     agentID,
	}
	return IssuedSVID{
		SPIFFEID:  spiffeID.String(),
		CertPEM:   string(certPEM),
		ExpiresAt: leaf.NotAfter.UTC(),
		TLSCert:   tlsCert,
		Leaf:      leaf,
	}, nil
}

// RevokeSVID marks an SVID serial number revoked within workspaceID.
// Rejects empty or invalid workspaceID/serial values and forbids cross-workspace revocation.
func (s *Service) RevokeSVID(ctx context.Context, workspaceID, serial string) error {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return err
		}
	}
	if err := validateRevocationInputs(workspaceID, serial); err != nil {
		return err
	}
	if s.revocations == nil {
		return errors.New("revocation store is not configured")
	}
	if err := s.revocations.Revoke(ctx, contracts.WorkspaceID(workspaceID), serial); err != nil {
		return err
	}
	if agentID, hook := s.lookupSerialAgentAndHook(serial); hook != nil {
		hook(contracts.WorkspaceID(workspaceID), serial, agentID)
	}
	return nil
}

// VerifySVID validates a peer certificate against this CA's trust bundle and revocation store.
func (s *Service) VerifySVID(cert *x509.Certificate) (domain.SPIFFEID, error) {
	id, err := domain.VerifySPIFFESVID(cert, s.ca.RootPool(), s.ca.TrustDomain())
	if err != nil {
		return domain.SPIFFEID{}, err
	}
	if s.revocations != nil && cert.SerialNumber != nil {
		serial := cert.SerialNumber.String()
		var revoked bool
		if wsChecker, ok := s.revocations.(workspaceRevocationChecker); ok {
			revoked, err = wsChecker.IsRevokedInWorkspace(context.Background(), id.WorkspaceID, serial)
		} else {
			revoked, err = s.revocations.IsRevoked(context.Background(), serial)
		}
		if err != nil {
			return domain.SPIFFEID{}, fmt.Errorf("check svid revocation: %w", err)
		}
		if revoked {
			return domain.SPIFFEID{}, ErrSVIDRevoked
		}
	}
	return id, nil
}

func validateRevocationInputs(workspaceID, serial string) error {
	if workspaceID == "" || strings.TrimSpace(workspaceID) != workspaceID {
		return errors.New("workspace_id is required and must not contain surrounding whitespace")
	}
	if err := contracts.WorkspaceID(workspaceID).Validate(); err != nil {
		return fmt.Errorf("invalid workspace_id: %w", err)
	}
	if serial == "" || strings.TrimSpace(serial) != serial {
		return errors.New("svid serial is required and must not contain surrounding whitespace")
	}
	for i := 0; i < len(serial); i++ {
		c := serial[i]
		if c <= 0x20 || c == 0x7f {
			return errors.New("svid serial must not contain whitespace or control characters")
		}
	}
	return nil
}

type issuedRecord struct {
	ws        contracts.WorkspaceID
	expiresAt time.Time
}

type revokedRecord struct {
	ws        contracts.WorkspaceID
	expiresAt time.Time
}

type memoryRevocationStore struct {
	mu           sync.RWMutex
	maxEntries   int
	issued       map[string]issuedRecord
	issuedOrder  []string
	revoked      map[string]revokedRecord
	revokedOrder []string
}

func newMemoryRevocationStore(maxEntries int) *memoryRevocationStore {
	if maxEntries <= 0 {
		maxEntries = DefaultMaxRevocationEntries
	}
	return &memoryRevocationStore{
		maxEntries: maxEntries,
		issued:     make(map[string]issuedRecord),
		revoked:    make(map[string]revokedRecord),
	}
}

func (m *memoryRevocationStore) setMaxEntries(maxEntries int) {
	if maxEntries <= 0 {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.maxEntries = maxEntries
	now := time.Now().UTC()
	m.pruneExpiredLocked(now)
	m.evictIssuedToCapLocked(m.maxEntries)
	m.evictRevokedToCapLocked(m.maxEntries)
}

func (m *memoryRevocationStore) pruneExpiredLocked(now time.Time) {
	keptIssued := m.issuedOrder[:0]
	for _, serial := range m.issuedOrder {
		rec, ok := m.issued[serial]
		if !ok {
			continue
		}
		if !rec.expiresAt.IsZero() && now.After(rec.expiresAt) {
			delete(m.issued, serial)
			continue
		}
		keptIssued = append(keptIssued, serial)
	}
	m.issuedOrder = keptIssued

	keptRevoked := m.revokedOrder[:0]
	for _, serial := range m.revokedOrder {
		rec, ok := m.revoked[serial]
		if !ok {
			continue
		}
		if !rec.expiresAt.IsZero() && now.After(rec.expiresAt) {
			delete(m.revoked, serial)
			continue
		}
		keptRevoked = append(keptRevoked, serial)
	}
	m.revokedOrder = keptRevoked
}

func (m *memoryRevocationStore) evictIssuedToCapLocked(capLimit int) {
	for len(m.issued) > capLimit && len(m.issuedOrder) > 0 {
		oldest := m.issuedOrder[0]
		m.issuedOrder[0] = ""
		m.issuedOrder = m.issuedOrder[1:]
		delete(m.issued, oldest)
	}
}

func (m *memoryRevocationStore) evictRevokedToCapLocked(capLimit int) {
	for len(m.revoked) > capLimit && len(m.revokedOrder) > 0 {
		oldest := m.revokedOrder[0]
		m.revokedOrder[0] = ""
		m.revokedOrder = m.revokedOrder[1:]
		delete(m.revoked, oldest)
	}
}

func (m *memoryRevocationStore) TrackIssued(_ context.Context, ws contracts.WorkspaceID, serial string, expiresAt time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, exists := m.issued[serial]; !exists {
		if len(m.issued) >= m.maxEntries {
			m.pruneExpiredLocked(time.Now().UTC())
			if len(m.issued) >= m.maxEntries {
				m.evictIssuedToCapLocked(m.maxEntries - 1)
			}
		}
		m.issuedOrder = append(m.issuedOrder, serial)
	}
	m.issued[serial] = issuedRecord{ws: ws, expiresAt: expiresAt}
	return nil
}

func (m *memoryRevocationStore) Revoke(_ context.Context, ws contracts.WorkspaceID, serial string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	var expiresAt time.Time
	if rec, ok := m.issued[serial]; ok {
		if rec.ws != ws {
			return fmt.Errorf("%w: serial does not belong to workspace %q", ErrCrossWorkspaceRevocation, ws)
		}
		expiresAt = rec.expiresAt
	}
	if rev, ok := m.revoked[serial]; ok {
		if rev.ws != ws {
			return fmt.Errorf("%w: serial is already scoped to another workspace", ErrCrossWorkspaceRevocation)
		}
		return nil
	}
	if len(m.revoked) >= m.maxEntries {
		m.pruneExpiredLocked(time.Now().UTC())
		if len(m.revoked) >= m.maxEntries {
			m.evictRevokedToCapLocked(m.maxEntries - 1)
		}
	}
	m.revokedOrder = append(m.revokedOrder, serial)
	m.revoked[serial] = revokedRecord{ws: ws, expiresAt: expiresAt}
	return nil
}

func (m *memoryRevocationStore) IsRevoked(_ context.Context, serial string) (bool, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	rec, ok := m.revoked[serial]
	if !ok {
		return false, nil
	}
	if !rec.expiresAt.IsZero() && time.Now().UTC().After(rec.expiresAt) {
		return false, nil
	}
	return true, nil
}
