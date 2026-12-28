// Package domain implements a pure-Go SPIFFE X.509 CA using Ed25519 keys.
// Zero external framework dependencies; zero InsecureSkipVerify.
package domain

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/url"
	"strings"
	"time"

	"github.com/DRAG0NM/Intermind/services/control-plane/pkg/contracts"
)

// Sentinel errors for SPIFFE SVID verification and revocation.
var (
	// ErrSVIDRevoked is returned when verifying an SVID whose serial number has been revoked.
	ErrSVIDRevoked = errors.New("svid certificate is revoked")
	// ErrCrossWorkspaceRevocation is returned when a workspace attempts to revoke another workspace's SVID.
	ErrCrossWorkspaceRevocation = errors.New("cross-workspace svid revocation forbidden")
)

const (
	// DefaultTrustDomain is the canonical Intermind SPIFFE trust domain.
	DefaultTrustDomain = "intermind.local"
	// DefaultSVIDTTL is the default lifetime for minted agent/service SVIDs.
	DefaultSVIDTTL = 1 * time.Hour
	// MaxSVIDTTL enforces short-lived mTLS identities.
	MaxSVIDTTL = 24 * time.Hour
	// MaxSVIDSANCount caps DNS and IP SAN entries per SVID.
	MaxSVIDSANCount = 16
	// MaxDNSNameLen is the RFC 1035 maximum length for a DNS name.
	MaxDNSNameLen = 253
	// MaxDNSLabelLen is the RFC 1035 maximum length for a single DNS label.
	MaxDNSLabelLen = 63
	// MaxAgentIDLen caps SPIFFE agent identifier length.
	MaxAgentIDLen = 128
)

// SPIFFEID represents spiffe://<trust-domain>/ns/<workspace_id>/sa/<agent_id>.
type SPIFFEID struct {
	TrustDomain string
	WorkspaceID contracts.WorkspaceID
	AgentID     string
}

// URI returns the canonical SPIFFE URI SAN.
func (s SPIFFEID) URI() *url.URL {
	return &url.URL{
		Scheme: "spiffe",
		Host:   s.TrustDomain,
		Path:   fmt.Sprintf("/ns/%s/sa/%s", s.WorkspaceID, s.AgentID),
	}
}

// String returns the string form of the SPIFFE URI.
func (s SPIFFEID) String() string {
	return s.URI().String()
}

// ParseSPIFFEURI validates and parses spiffe://<trust-domain>/ns/<ws>/sa/<agent>.
func ParseSPIFFEURI(u *url.URL) (SPIFFEID, error) {
	if u == nil {
		return SPIFFEID{}, errors.New("spiffe uri is nil")
	}
	if u.Scheme != "spiffe" {
		return SPIFFEID{}, fmt.Errorf("invalid spiffe scheme %q", u.Scheme)
	}
	if u.Host == "" {
		return SPIFFEID{}, errors.New("spiffe trust domain is required")
	}
	parts := strings.Split(strings.TrimPrefix(u.Path, "/"), "/")
	if len(parts) != 4 || parts[0] != "ns" || parts[2] != "sa" || parts[1] == "" || parts[3] == "" {
		return SPIFFEID{}, fmt.Errorf("invalid spiffe path %q; expected /ns/<ws>/sa/<agent>", u.Path)
	}
	ws := contracts.WorkspaceID(parts[1])
	if err := ws.Validate(); err != nil {
		return SPIFFEID{}, fmt.Errorf("invalid spiffe workspace segment: %w", err)
	}
	return SPIFFEID{
		TrustDomain: u.Host,
		WorkspaceID: ws,
		AgentID:     parts[3],
	}, nil
}

// ParseSPIFFEID parses a raw SPIFFE URI string.
func ParseSPIFFEID(raw string) (SPIFFEID, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return SPIFFEID{}, fmt.Errorf("parse spiffe uri: %w", err)
	}
	return ParseSPIFFEURI(u)
}

// CertificateAuthority is an in-memory Ed25519 SPIFFE root CA.
type CertificateAuthority struct {
	trustDomain string
	caCert      *x509.Certificate
	caCertDER   []byte
	caKey       ed25519.PrivateKey
	rootPool    *x509.CertPool
}

// NewCertificateAuthority generates a self-signed Ed25519 root CA for trustDomain.
func NewCertificateAuthority(trustDomain string, validity time.Duration) (*CertificateAuthority, error) {
	if trustDomain == "" {
		trustDomain = DefaultTrustDomain
	}
	if validity <= 0 {
		validity = 365 * 24 * time.Hour
	}

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate ca ed25519 key: %w", err)
	}
	serial, err := randomSerial()
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   "Intermind SPIFFE Root CA (" + trustDomain + ")",
			Organization: []string{"Intermind"},
		},
		NotBefore:             now.Add(-1 * time.Minute),
		NotAfter:              now.Add(validity),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLenZero:        true,
		URIs:                  []*url.URL{{Scheme: "spiffe", Host: trustDomain}},
	}

	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, priv)
	if err != nil {
		return nil, fmt.Errorf("create ca certificate: %w", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, fmt.Errorf("parse ca certificate: %w", err)
	}

	pool := x509.NewCertPool()
	pool.AddCert(cert)
	return &CertificateAuthority{
		trustDomain: trustDomain,
		caCert:      cert,
		caCertDER:   der,
		caKey:       priv,
		rootPool:    pool,
	}, nil
}

// TrustDomain returns the CA trust domain.
func (ca *CertificateAuthority) TrustDomain() string { return ca.trustDomain }

// RootPool returns a clone of the trust bundle pool containing this CA.
func (ca *CertificateAuthority) RootPool() *x509.CertPool { return ca.rootPool.Clone() }

// CACert returns the parsed CA X.509 certificate.
func (ca *CertificateAuthority) CACert() *x509.Certificate { return ca.caCert }

// CACertPEM returns the PEM-encoded root CA certificate.
func (ca *CertificateAuthority) CACertPEM() []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.caCertDER})
}

// IssueSVID mints a short-lived Ed25519 X.509 SVID with URI SAN
// spiffe://<trustDomain>/ns/<ws>/sa/<agentID>.
func (ca *CertificateAuthority) IssueSVID(
	ws contracts.WorkspaceID,
	agentID string,
	ttl time.Duration,
	dnsNames []string,
	ips []net.IP,
) (tls.Certificate, *x509.Certificate, error) {
	if err := ws.Validate(); err != nil {
		return tls.Certificate{}, nil, fmt.Errorf("invalid svid workspace_id: %w", err)
	}
	if err := validateAgentID(agentID); err != nil {
		return tls.Certificate{}, nil, err
	}
	if ttl <= 0 {
		return tls.Certificate{}, nil, fmt.Errorf("svid ttl must be positive, got %s", ttl)
	}
	if ttl > MaxSVIDTTL {
		return tls.Certificate{}, nil, fmt.Errorf("svid ttl %s exceeds max %s", ttl, MaxSVIDTTL)
	}
	now := time.Now().UTC()
	return ca.issueLeafWithWindow(ws, agentID, now.Add(-30*time.Second), now.Add(ttl), dnsNames, ips)
}

// IssueSVIDWithWindow mints an SVID with explicit NotBefore/NotAfter (useful for testing expiry).
func (ca *CertificateAuthority) IssueSVIDWithWindow(
	ws contracts.WorkspaceID,
	agentID string,
	notBefore, notAfter time.Time,
	dnsNames []string,
	ips []net.IP,
) (tls.Certificate, *x509.Certificate, error) {
	if err := ws.Validate(); err != nil {
		return tls.Certificate{}, nil, fmt.Errorf("invalid svid workspace_id: %w", err)
	}
	if err := validateAgentID(agentID); err != nil {
		return tls.Certificate{}, nil, err
	}
	return ca.issueLeafWithWindow(ws, agentID, notBefore, notAfter, dnsNames, ips)
}

func (ca *CertificateAuthority) issueLeafWithWindow(
	ws contracts.WorkspaceID,
	agentID string,
	notBefore, notAfter time.Time,
	dnsNames []string,
	ips []net.IP,
) (tls.Certificate, *x509.Certificate, error) {
	if !notAfter.After(notBefore) {
		return tls.Certificate{}, nil, errors.New("svid notAfter must be after notBefore")
	}
	cleanDNS, cleanIPs, err := validateSVIDSANs(dnsNames, ips)
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return tls.Certificate{}, nil, fmt.Errorf("generate leaf ed25519 key: %w", err)
	}
	serial, err := randomSerial()
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	spiffeID := SPIFFEID{
		TrustDomain: ca.trustDomain,
		WorkspaceID: ws,
		AgentID:     agentID,
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName: agentID,
		},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		URIs:                  []*url.URL{spiffeID.URI()},
		DNSNames:              cleanDNS,
		IPAddresses:           cleanIPs,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.caCert, pub, ca.caKey)
	if err != nil {
		return tls.Certificate{}, nil, fmt.Errorf("sign svid: %w", err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return tls.Certificate{}, nil, fmt.Errorf("parse signed svid: %w", err)
	}
	tlsCert := tls.Certificate{
		Certificate: [][]byte{der, ca.caCertDER},
		PrivateKey:  priv,
		Leaf:        leaf,
	}
	return tlsCert, leaf, nil
}

// VerifySPIFFESVID verifies an X.509 SVID against rootPool and validates that it
// contains exactly one SPIFFE URI SAN belonging to expectedTrustDomain.
func VerifySPIFFESVID(cert *x509.Certificate, rootPool *x509.CertPool, expectedTrustDomain string) (SPIFFEID, error) {
	if cert == nil {
		return SPIFFEID{}, errors.New("svid certificate is nil")
	}
	if rootPool == nil {
		return SPIFFEID{}, errors.New("root cert pool is required")
	}
	if expectedTrustDomain == "" {
		return SPIFFEID{}, errors.New("expected trust domain is required")
	}
	opts := x509.VerifyOptions{
		Roots:       rootPool,
		CurrentTime: time.Now().UTC(),
		KeyUsages:   []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth},
	}
	if _, err := cert.Verify(opts); err != nil {
		return SPIFFEID{}, fmt.Errorf("verify svid chain: %w", err)
	}
	var matched *SPIFFEID
	for _, u := range cert.URIs {
		if u.Scheme != "spiffe" {
			continue
		}
		if matched != nil {
			return SPIFFEID{}, errors.New("svid must contain exactly one spiffe URI SAN")
		}
		id, err := ParseSPIFFEURI(u)
		if err != nil {
			return SPIFFEID{}, err
		}
		if id.TrustDomain != expectedTrustDomain {
			return SPIFFEID{}, fmt.Errorf("spiffe trust domain mismatch: got %q, want %q", id.TrustDomain, expectedTrustDomain)
		}
		cp := id
		matched = &cp
	}
	if matched == nil {
		return SPIFFEID{}, errors.New("svid missing spiffe URI SAN")
	}
	return *matched, nil
}

func validateAgentID(agentID string) error {
	if agentID == "" {
		return errors.New("agent_id is required")
	}
	if len(agentID) > MaxAgentIDLen {
		return fmt.Errorf("agent_id exceeds max length %d", MaxAgentIDLen)
	}
	for i := 0; i < len(agentID); i++ {
		c := agentID[i]
		if c <= 0x20 || c == 0x7f || c == '/' || c == '\\' || c == '?' || c == '#' || c == '%' {
			return fmt.Errorf("agent_id %q contains invalid character", agentID)
		}
	}
	return nil
}

func validateSVIDSANs(dnsNames []string, ips []net.IP) ([]string, []net.IP, error) {
	if len(dnsNames) > MaxSVIDSANCount {
		return nil, nil, fmt.Errorf("dns SAN count %d exceeds max %d", len(dnsNames), MaxSVIDSANCount)
	}
	if len(ips) > MaxSVIDSANCount {
		return nil, nil, fmt.Errorf("ip SAN count %d exceeds max %d", len(ips), MaxSVIDSANCount)
	}
	var cleanDNS []string
	if len(dnsNames) > 0 {
		cleanDNS = make([]string, len(dnsNames))
		for i, name := range dnsNames {
			if err := validateDNSName(name); err != nil {
				return nil, nil, err
			}
			cleanDNS[i] = name
		}
	}
	var cleanIPs []net.IP
	if len(ips) > 0 {
		cleanIPs = make([]net.IP, len(ips))
		for i, ip := range ips {
			if ip == nil || (ip.To4() == nil && ip.To16() == nil) {
				return nil, nil, fmt.Errorf("invalid ip SAN at index %d", i)
			}
			cp := make(net.IP, len(ip))
			copy(cp, ip)
			cleanIPs[i] = cp
		}
	}
	return cleanDNS, cleanIPs, nil
}

func validateDNSName(name string) error {
	if name == "" {
		return errors.New("dns SAN must not be empty")
	}
	if strings.ContainsRune(name, '*') {
		return fmt.Errorf("wildcard dns SAN %q is forbidden", name)
	}
	if len(name) > MaxDNSNameLen {
		return fmt.Errorf("dns SAN length %d exceeds max %d", len(name), MaxDNSNameLen)
	}
	if name[0] == '.' || name[len(name)-1] == '.' {
		return fmt.Errorf("dns SAN %q must not have leading or trailing dot", name)
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		isAlpha := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
		isDigit := c >= '0' && c <= '9'
		if !isAlpha && !isDigit && c != '-' && c != '.' {
			return fmt.Errorf("dns SAN %q contains invalid character", name)
		}
	}
	labels := strings.Split(name, ".")
	for _, label := range labels {
		if len(label) == 0 || len(label) > MaxDNSLabelLen {
			return fmt.Errorf("dns SAN %q contains invalid label length", name)
		}
		first, last := label[0], label[len(label)-1]
		if !isAlnum(first) || !isAlnum(last) {
			return fmt.Errorf("dns SAN %q contains invalid label boundary", name)
		}
	}
	return nil
}

func isAlnum(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
}

func randomSerial() (*big.Int, error) {
	limit := new(big.Int).Lsh(big.NewInt(1), 128)
	serial, err := rand.Int(rand.Reader, limit)
	if err != nil {
		return nil, fmt.Errorf("generate cert serial: %w", err)
	}
	return serial, nil
}
