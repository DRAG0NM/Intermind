// Package app implements PKI use cases over the pure-Go SPIFFE CA.
package app

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"net"
	"time"

	"github.com/intermind-ai/intermind/v2/services/control-plane/modules/pki/internal/domain"
	"github.com/intermind-ai/intermind/v2/services/control-plane/pkg/contracts"
)

// IssuedSVID describes a freshly minted SPIFFE SVID bundle.
type IssuedSVID struct {
	SPIFFEID  string
	CertPEM   string
	ExpiresAt time.Time
	TLSCert   tls.Certificate
	Leaf      *x509.Certificate
}

// Service manages SPIFFE trust bundle exposure and short-lived SVID issuance.
type Service struct {
	ca *domain.CertificateAuthority
}

// NewService constructs a PKI Service backed by an Ed25519 SPIFFE root CA.
func NewService(trustDomain string) (*Service, error) {
	ca, err := domain.NewCertificateAuthority(trustDomain, 365*24*time.Hour)
	if err != nil {
		return nil, err
	}
	return &Service{ca: ca}, nil
}

func (s *Service) TrustDomain() string        { return s.ca.TrustDomain() }
func (s *Service) RootPool() *x509.CertPool   { return s.ca.RootPool() }
func (s *Service) CACertPEM() []byte          { return s.ca.CACertPEM() }

// IssueSVID mints a short-lived Ed25519 SVID for the given workspace and agent.
func (s *Service) IssueSVID(ws contracts.WorkspaceID, agentID string, ttl time.Duration, dnsNames []string, ips []net.IP) (IssuedSVID, error) {
	tlsCert, leaf, err := s.ca.IssueSVID(ws, agentID, ttl, dnsNames, ips)
	if err != nil {
		return IssuedSVID{}, err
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

// VerifySVID validates a peer certificate against this CA's trust bundle.
func (s *Service) VerifySVID(cert *x509.Certificate) (domain.SPIFFEID, error) {
	return domain.VerifySPIFFESVID(cert, s.ca.RootPool(), s.ca.TrustDomain())
}
