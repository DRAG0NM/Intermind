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

// Service manages SPIFFE trust bundle exposure, short-lived SVID issuance, and revocation.
type Service struct {
	ca          *domain.CertificateAuthority
	revocations RevocationStore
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
	}, nil
}

// WithRevocationStore overrides the backing SVID revocation store.
func (s *Service) WithRevocationStore(store RevocationStore) *Service {
	if store != nil {
		s.revocations = store
	}
	return s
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
		if err := s.revocations.TrackIssued(context.Background(), ws, leaf.SerialNumber.String(), leaf.NotAfter.UTC()); err != nil {
			return IssuedSVID{}, err
		}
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
	return s.revocations.Revoke(ctx, contracts.WorkspaceID(workspaceID), serial)
}

// VerifySVID validates a peer certificate against this CA's trust bundle and revocation store.
func (s *Service) VerifySVID(cert *x509.Certificate) (domain.SPIFFEID, error) {
	id, err := domain.VerifySPIFFESVID(cert, s.ca.RootPool(), s.ca.TrustDomain())
	if err != nil {
		return domain.SPIFFEID{}, err
	}
	if s.revocations != nil && cert.SerialNumber != nil {
		revoked, err := s.revocations.IsRevoked(context.Background(), cert.SerialNumber.String())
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
	mu         sync.RWMutex
	maxEntries int
	issued     map[string]issuedRecord
	revoked    map[string]revokedRecord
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

func (m *memoryRevocationStore) pruneExpiredLocked(now time.Time) {
	for serial, rec := range m.issued {
		if !rec.expiresAt.IsZero() && now.After(rec.expiresAt) {
			delete(m.issued, serial)
		}
	}
	for serial, rec := range m.revoked {
		if !rec.expiresAt.IsZero() && now.After(rec.expiresAt) {
			delete(m.revoked, serial)
		}
	}
}

func (m *memoryRevocationStore) TrackIssued(_ context.Context, ws contracts.WorkspaceID, serial string, expiresAt time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.issued) >= m.maxEntries {
		m.pruneExpiredLocked(time.Now().UTC())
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
	}
	m.revoked[serial] = revokedRecord{ws: ws, expiresAt: expiresAt}
	return nil
}

func (m *memoryRevocationStore) IsRevoked(_ context.Context, serial string) (bool, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	_, ok := m.revoked[serial]
	return ok, nil
}
