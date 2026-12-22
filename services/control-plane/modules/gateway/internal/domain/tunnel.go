// Package domain holds pure SiteTunnel aggregate rules and SPIFFE mTLS checks.
package domain

import (
	"crypto/x509"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/intermind-ai/intermind/v2/services/control-plane/pkg/contracts"
)

// ErrTunnelNotFound is returned when a requested site tunnel does not exist in the workspace.
var ErrTunnelNotFound = errors.New("site tunnel not found")

// TunnelProtocol identifies the active reverse-tunnel transport.
type TunnelProtocol string

const (
	ProtocolQUIC  TunnelProtocol = "quic"
	ProtocolYamux TunnelProtocol = "yamux"
)

func (p TunnelProtocol) Valid() bool {
	return p == ProtocolQUIC || p == ProtocolYamux
}

// TunnelState tracks the lifecycle of a reverse tunnel.
type TunnelState string

const (
	StateConnected    TunnelState = "connected"
	StateDraining     TunnelState = "draining"
	StateDisconnected TunnelState = "disconnected"
	StateRevoked      TunnelState = "revoked"
)

func (s TunnelState) Valid() bool {
	switch s {
	case StateConnected, StateDraining, StateDisconnected, StateRevoked:
		return true
	default:
		return false
	}
}

// PeerIdentity holds the verified SPIFFE identity extracted from an mTLS SVID.
type PeerIdentity struct {
	TrustDomain string
	WorkspaceID contracts.WorkspaceID
	AgentID     string
	URI         string
}

// ParseSPIFFEURI validates spiffe://<trustDomain>/ns/<ws>/sa/<agent>.
func ParseSPIFFEURI(raw string, expectedTrustDomain string) (PeerIdentity, error) {
	if strings.TrimSpace(raw) == "" {
		return PeerIdentity{}, errors.New("spiffe_uri is required; static tokens are forbidden")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return PeerIdentity{}, fmt.Errorf("invalid spiffe_uri %q: %w", raw, err)
	}
	if u.Scheme != "spiffe" {
		return PeerIdentity{}, fmt.Errorf("tunnel requires spiffe:// identity scheme, got %q (static tokens forbidden)", u.Scheme)
	}
	if expectedTrustDomain != "" && u.Host != expectedTrustDomain {
		return PeerIdentity{}, fmt.Errorf("spiffe trust domain mismatch: got %q, want %q", u.Host, expectedTrustDomain)
	}
	parts := strings.Split(strings.TrimPrefix(u.Path, "/"), "/")
	if len(parts) != 4 || parts[0] != "ns" || parts[2] != "sa" || parts[1] == "" || parts[3] == "" {
		return PeerIdentity{}, fmt.Errorf("invalid spiffe path %q; expected /ns/<ws>/sa/<agent>", u.Path)
	}
	ws := contracts.WorkspaceID(parts[1])
	if err := ws.Validate(); err != nil {
		return PeerIdentity{}, fmt.Errorf("invalid spiffe workspace segment: %w", err)
	}
	return PeerIdentity{
		TrustDomain: u.Host,
		WorkspaceID: ws,
		AgentID:     parts[3],
		URI:         u.String(),
	}, nil
}

// ExtractPeerSPIFFEIdentity verifies a peer certificate against rootPool and
// extracts its unique SPIFFE URI SAN.
func ExtractPeerSPIFFEIdentity(cert *x509.Certificate, rootPool *x509.CertPool, expectedTrustDomain string) (PeerIdentity, error) {
	if cert == nil {
		return PeerIdentity{}, errors.New("peer certificate is nil")
	}
	if rootPool == nil {
		return PeerIdentity{}, errors.New("root cert pool is required")
	}
	opts := x509.VerifyOptions{
		Roots:       rootPool,
		CurrentTime: time.Now().UTC(),
		KeyUsages:   []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	if _, err := cert.Verify(opts); err != nil {
		return PeerIdentity{}, fmt.Errorf("verify peer svid: %w", err)
	}
	var found *PeerIdentity
	for _, u := range cert.URIs {
		if u.Scheme != "spiffe" {
			continue
		}
		if found != nil {
			return PeerIdentity{}, errors.New("peer certificate contains multiple spiffe URI SANs")
		}
		id, err := ParseSPIFFEURI(u.String(), expectedTrustDomain)
		if err != nil {
			return PeerIdentity{}, err
		}
		cp := id
		found = &cp
	}
	if found == nil {
		return PeerIdentity{}, errors.New("peer certificate missing spiffe URI SAN")
	}
	return *found, nil
}

// SiteTunnel is the aggregate root representing a live or historical edge agent tunnel.
// Invariant: must bind a valid SPIFFE SVID URI; static tokens are strictly forbidden.
type SiteTunnel struct {
	ID              string
	WorkspaceID     contracts.WorkspaceID
	AgentID         string
	SPIFFEURI       string
	Protocol        TunnelProtocol
	RemoteAddr      string
	State           TunnelState
	CertExpiresAt   time.Time
	ConnectedAt     time.Time
	LastHeartbeatAt time.Time
}

// NewSiteTunnel constructs a SiteTunnel enforcing SPIFFE mTLS invariants.
func NewSiteTunnel(
	id string,
	ws contracts.WorkspaceID,
	agentID string,
	spiffeURI string,
	protocol TunnelProtocol,
	remoteAddr string,
	state TunnelState,
	certExpiresAt time.Time,
	connectedAt time.Time,
	lastHeartbeatAt time.Time,
) (SiteTunnel, error) {
	if id == "" {
		return SiteTunnel{}, errors.New("tunnel id is required")
	}
	if err := ws.Validate(); err != nil {
		return SiteTunnel{}, fmt.Errorf("invalid tunnel workspace_id: %w", err)
	}
	peer, err := ParseSPIFFEURI(spiffeURI, "")
	if err != nil {
		return SiteTunnel{}, err
	}
	if peer.WorkspaceID != ws {
		return SiteTunnel{}, fmt.Errorf("tunnel workspace_id %q does not match spiffe workspace %q", ws, peer.WorkspaceID)
	}
	if agentID == "" {
		agentID = peer.AgentID
	} else if agentID != peer.AgentID {
		return SiteTunnel{}, fmt.Errorf("tunnel agent_id %q does not match spiffe agent %q", agentID, peer.AgentID)
	}
	if !protocol.Valid() {
		return SiteTunnel{}, fmt.Errorf("invalid tunnel protocol %q", protocol)
	}
	if state == "" {
		state = StateConnected
	}
	if !state.Valid() {
		return SiteTunnel{}, fmt.Errorf("invalid tunnel state %q", state)
	}
	if certExpiresAt.IsZero() {
		return SiteTunnel{}, errors.New("cert_expires_at is required")
	}
	now := time.Now().UTC()
	if state == StateConnected && !certExpiresAt.After(now) {
		return SiteTunnel{}, errors.New("cannot connect tunnel with expired SPIFFE SVID")
	}
	if connectedAt.IsZero() {
		connectedAt = now
	}
	if lastHeartbeatAt.IsZero() {
		lastHeartbeatAt = connectedAt
	}
	return SiteTunnel{
		ID:              id,
		WorkspaceID:     ws,
		AgentID:         agentID,
		SPIFFEURI:       peer.URI,
		Protocol:        protocol,
		RemoteAddr:      remoteAddr,
		State:           state,
		CertExpiresAt:   certExpiresAt.UTC(),
		ConnectedAt:     connectedAt.UTC(),
		LastHeartbeatAt: lastHeartbeatAt.UTC(),
	}, nil
}

// IsExpired reports whether the tunnel's bound SPIFFE SVID has expired.
func (t SiteTunnel) IsExpired(now time.Time) bool {
	return !t.CertExpiresAt.After(now)
}

// Revoke forces the tunnel into the revoked state.
func (t *SiteTunnel) Revoke() {
	t.State = StateRevoked
}

// EnforceExpiry disconnects a connected tunnel whose SVID expired.
func (t *SiteTunnel) EnforceExpiry(now time.Time) bool {
	if t.State == StateConnected && t.IsExpired(now) {
		t.State = StateDisconnected
		return true
	}
	return false
}
