package domain_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net/url"
	"testing"
	"time"

	"github.com/DRAG0NM/Intermind/services/control-plane/modules/gateway/internal/domain"
	"github.com/DRAG0NM/Intermind/services/control-plane/pkg/contracts"
)

func mustCreateCAAndSVID(t *testing.T, spiffeURIs []string) (*x509.CertPool, *x509.Certificate) {
	t.Helper()
	now := time.Now().UTC()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "test-spiffe-ca"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(caCert)

	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var uris []*url.URL
	for _, raw := range spiffeURIs {
		u, err := url.Parse(raw)
		if err != nil {
			t.Fatal(err)
		}
		uris = append(uris, u)
	}
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "edge-agent"},
		NotBefore:    now.Add(-time.Minute),
		NotAfter:     now.Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		URIs:         uris,
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, caCert, &leafKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	leafCert, err := x509.ParseCertificate(leafDER)
	if err != nil {
		t.Fatal(err)
	}
	return pool, leafCert
}

func TestTunnelEnumsAndParseSPIFFEURI(t *testing.T) {
	if !domain.ProtocolQUIC.Valid() || !domain.ProtocolYamux.Valid() || domain.TunnelProtocol("ssh").Valid() {
		t.Fatal("unexpected TunnelProtocol.Valid results")
	}
	for _, st := range []domain.TunnelState{domain.StateConnected, domain.StateDraining, domain.StateDisconnected, domain.StateRevoked} {
		if !st.Valid() {
			t.Fatalf("expected state %q valid", st)
		}
	}
	if domain.TunnelState("unknown").Valid() {
		t.Fatal("expected unknown TunnelState invalid")
	}

	peer, err := domain.ParseSPIFFEURI("spiffe://intermind.local/ns/ws_edge_01/sa/agent-7", "intermind.local")
	if err != nil {
		t.Fatalf("unexpected ParseSPIFFEURI error: %v", err)
	}
	if peer.TrustDomain != "intermind.local" || peer.WorkspaceID != "ws_edge_01" || peer.AgentID != "agent-7" {
		t.Fatalf("unexpected PeerIdentity: %+v", peer)
	}

	invalid := []struct {
		uri    string
		domain string
	}{
		{"", "intermind.local"},
		{"   ", "intermind.local"},
		{"https://intermind.local/ns/ws_1/sa/a1", "intermind.local"},
		{"spiffe://other.local/ns/ws_1/sa/a1", "intermind.local"},
		{"spiffe://intermind.local/ns/ws_1", "intermind.local"},
		{"spiffe://intermind.local/ns//sa/a1", "intermind.local"},
		{"spiffe://intermind.local/ns/bad$ws/sa/a1", "intermind.local"},
	}
	for _, tc := range invalid {
		if _, err := domain.ParseSPIFFEURI(tc.uri, tc.domain); err == nil {
			t.Fatalf("expected error for ParseSPIFFEURI(%q, %q)", tc.uri, tc.domain)
		}
	}
}

func TestExtractPeerSPIFFEIdentity(t *testing.T) {
	if _, err := domain.ExtractPeerSPIFFEIdentity(nil, x509.NewCertPool(), "intermind.local"); err == nil {
		t.Fatal("expected error for nil cert")
	}
	pool, validCert := mustCreateCAAndSVID(t, []string{"spiffe://intermind.local/ns/ws_1/sa/edge-1"})
	if _, err := domain.ExtractPeerSPIFFEIdentity(validCert, nil, "intermind.local"); err == nil {
		t.Fatal("expected error for nil root pool")
	}
	if _, err := domain.ExtractPeerSPIFFEIdentity(validCert, x509.NewCertPool(), "intermind.local"); err == nil {
		t.Fatal("expected error for untrusted cert")
	}
	peer, err := domain.ExtractPeerSPIFFEIdentity(validCert, pool, "intermind.local")
	if err != nil {
		t.Fatalf("expected valid peer extraction, got %v", err)
	}
	if peer.AgentID != "edge-1" || peer.WorkspaceID != "ws_1" {
		t.Fatalf("unexpected extracted peer: %+v", peer)
	}

	poolNoSAN, noSAN := mustCreateCAAndSVID(t, nil)
	if _, err := domain.ExtractPeerSPIFFEIdentity(noSAN, poolNoSAN, "intermind.local"); err == nil {
		t.Fatal("expected error for missing SPIFFE SAN")
	}

	poolMulti, multiSAN := mustCreateCAAndSVID(t, []string{
		"spiffe://intermind.local/ns/ws_1/sa/edge-1",
		"spiffe://intermind.local/ns/ws_1/sa/edge-2",
	})
	if _, err := domain.ExtractPeerSPIFFEIdentity(multiSAN, poolMulti, "intermind.local"); err == nil {
		t.Fatal("expected error for multiple SPIFFE SANs")
	}
}

func TestSiteTunnelLifecycleAndInvariants(t *testing.T) {
	ws := contracts.WorkspaceID("ws_edge_01")
	now := time.Now().UTC()
	future := now.Add(time.Hour)
	past := now.Add(-time.Minute)
	svid := "spiffe://intermind.local/ns/ws_edge_01/sa/agent-1"

	tun, err := domain.NewSiteTunnel("tun-1", ws, "", svid, domain.ProtocolQUIC, "10.0.0.2:4433", "", future, time.Time{}, time.Time{})
	if err != nil {
		t.Fatalf("NewSiteTunnel failed: %v", err)
	}
	if tun.AgentID != "agent-1" || tun.State != domain.StateConnected {
		t.Fatalf("unexpected defaults on SiteTunnel: %+v", tun)
	}
	if tun.EnforceExpiry(now) || tun.State != domain.StateConnected {
		t.Fatal("valid tunnel should not expire")
	}
	if !tun.EnforceExpiry(future) || tun.State != domain.StateDisconnected {
		t.Fatalf("expected EnforceExpiry to disconnect tunnel at expiry, got %+v", tun)
	}

	tun.Revoke()
	if tun.State != domain.StateRevoked {
		t.Fatalf("expected revoked state, got %q", tun.State)
	}
	if tun.EnforceExpiry(future.Add(time.Hour)) {
		t.Fatal("revoked tunnel should not transition via EnforceExpiry")
	}

	// Expired cert is rejected when connected, allowed when disconnected.
	if _, err := domain.NewSiteTunnel("tun-exp", ws, "agent-1", svid, domain.ProtocolYamux, "10.0.0.2:4433", domain.StateConnected, past, now, now); err == nil {
		t.Fatal("expected error for connected tunnel with expired SVID")
	}
	if _, err := domain.NewSiteTunnel("tun-hist", ws, "agent-1", svid, domain.ProtocolYamux, "10.0.0.2:4433", domain.StateDisconnected, past, now, now); err != nil {
		t.Fatalf("expected historical disconnected tunnel to allow expired SVID, got %v", err)
	}

	// Workspace and agent mismatches and invalid protocol/state.
	if _, err := domain.NewSiteTunnel("", ws, "agent-1", svid, domain.ProtocolQUIC, "", domain.StateConnected, future, now, now); err == nil {
		t.Fatal("expected error for empty tunnel id")
	}
	if _, err := domain.NewSiteTunnel("tun-2", "other_ws", "agent-1", svid, domain.ProtocolQUIC, "", domain.StateConnected, future, now, now); err == nil {
		t.Fatal("expected error for workspace mismatch")
	}
	if _, err := domain.NewSiteTunnel("tun-3", ws, "agent-other", svid, domain.ProtocolQUIC, "", domain.StateConnected, future, now, now); err == nil {
		t.Fatal("expected error for agent_id mismatch")
	}
	if _, err := domain.NewSiteTunnel("tun-4", ws, "agent-1", svid, "grpc", "", domain.StateConnected, future, now, now); err == nil {
		t.Fatal("expected error for invalid protocol")
	}
	if _, err := domain.NewSiteTunnel("tun-5", ws, "agent-1", svid, domain.ProtocolQUIC, "", "invalid", future, now, now); err == nil {
		t.Fatal("expected error for invalid state")
	}
	if _, err := domain.NewSiteTunnel("tun-6", ws, "agent-1", svid, domain.ProtocolQUIC, "", domain.StateConnected, time.Time{}, now, now); err == nil {
		t.Fatal("expected error for zero cert_expires_at")
	}
}
