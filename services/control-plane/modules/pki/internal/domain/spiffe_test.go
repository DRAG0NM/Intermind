package domain_test

import (
	"fmt"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/DRAG0NM/Intermind/services/control-plane/modules/pki/internal/domain"
	"github.com/DRAG0NM/Intermind/services/control-plane/pkg/contracts"
)

func TestSPIFFECAMintAndVerify(t *testing.T) {
	ca, err := domain.NewCertificateAuthority(domain.DefaultTrustDomain, 24*time.Hour)
	if err != nil {
		t.Fatalf("NewCertificateAuthority failed: %v", err)
	}

	ws := contracts.WorkspaceID("ws_prod_01")
	_, leaf, err := ca.IssueSVID(
		ws,
		"agent-edge-01",
		30*time.Minute,
		[]string{"gateway", "agent-01.internal.example"},
		[]net.IP{net.ParseIP("10.0.0.10"), net.ParseIP("2001:db8::1")},
	)
	if err != nil {
		t.Fatalf("IssueSVID failed: %v", err)
	}

	id, err := domain.VerifySPIFFESVID(leaf, ca.RootPool(), domain.DefaultTrustDomain)
	if err != nil {
		t.Fatalf("VerifySPIFFESVID failed for valid cert: %v", err)
	}
	if id.String() != "spiffe://intermind.local/ns/ws_prod_01/sa/agent-edge-01" {
		t.Fatalf("unexpected SPIFFE ID: %q", id.String())
	}
	if len(leaf.DNSNames) != 2 || leaf.DNSNames[1] != "agent-01.internal.example" {
		t.Fatalf("unexpected DNS SANs: %v", leaf.DNSNames)
	}
	if len(leaf.IPAddresses) != 2 {
		t.Fatalf("unexpected IP SAN count: %d", len(leaf.IPAddresses))
	}

	// Wrong trust domain must fail.
	if _, err := domain.VerifySPIFFESVID(leaf, ca.RootPool(), "evil.local"); err == nil {
		t.Fatalf("expected verification failure for wrong trust domain")
	}

	// Expired cert must fail.
	_, expiredLeaf, err := ca.IssueSVIDWithWindow(
		ws,
		"agent-expired",
		time.Now().UTC().Add(-2*time.Hour),
		time.Now().UTC().Add(-1*time.Hour),
		nil,
		nil,
	)
	if err != nil {
		t.Fatalf("IssueSVIDWithWindow failed: %v", err)
	}
	if _, err := domain.VerifySPIFFESVID(expiredLeaf, ca.RootPool(), domain.DefaultTrustDomain); err == nil {
		t.Fatalf("expected verification failure for expired SVID")
	}

	// Untrusted CA must fail.
	otherCA, err := domain.NewCertificateAuthority(domain.DefaultTrustDomain, 24*time.Hour)
	if err != nil {
		t.Fatalf("NewCertificateAuthority other failed: %v", err)
	}
	if _, err := domain.VerifySPIFFESVID(leaf, otherCA.RootPool(), domain.DefaultTrustDomain); err == nil {
		t.Fatalf("expected verification failure for untrusted root CA")
	}
}

func TestIssueSVIDTTLAndAgentValidation(t *testing.T) {
	ca, err := domain.NewCertificateAuthority(domain.DefaultTrustDomain, 48*time.Hour)
	if err != nil {
		t.Fatalf("NewCertificateAuthority failed: %v", err)
	}
	ws := contracts.WorkspaceID("ws_sec_01")

	badTTLs := []time.Duration{
		0,
		-1 * time.Second,
		-1 * time.Hour,
		domain.MaxSVIDTTL + time.Second,
		100 * 365 * 24 * time.Hour,
	}
	for _, ttl := range badTTLs {
		if _, _, err := ca.IssueSVID(ws, "agent-1", ttl, nil, nil); err == nil {
			t.Errorf("expected IssueSVID to reject ttl=%s", ttl)
		}
	}

	// Boundary max TTL (24h) succeeds.
	if _, _, err := ca.IssueSVID(ws, "agent-1", domain.MaxSVIDTTL, nil, nil); err != nil {
		t.Fatalf("expected IssueSVID to accept MaxSVIDTTL=%s, got %v", domain.MaxSVIDTTL, err)
	}

	// Invalid agent IDs rejected.
	badAgents := []string{
		"",
		" ",
		"agent/evil",
		"agent\\evil",
		"agent\r\nevil",
		"agent\x00evil",
		"agent?foo=bar",
		"agent#frag",
		strings.Repeat("a", domain.MaxAgentIDLen+1),
	}
	for _, agent := range badAgents {
		if _, _, err := ca.IssueSVID(ws, agent, time.Hour, nil, nil); err == nil {
			t.Errorf("expected IssueSVID to reject agent_id=%q", agent)
		}
	}

	// Non-positive window in IssueSVIDWithWindow rejected.
	now := time.Now().UTC()
	if _, _, err := ca.IssueSVIDWithWindow(ws, "agent-1", now, now, nil, nil); err == nil {
		t.Error("expected IssueSVIDWithWindow to reject zero-length window")
	}
	if _, _, err := ca.IssueSVIDWithWindow(ws, "agent-1", now, now.Add(-time.Minute), nil, nil); err == nil {
		t.Error("expected IssueSVIDWithWindow to reject inverted window")
	}
}

func TestIssueSVIDSANValidation(t *testing.T) {
	ca, err := domain.NewCertificateAuthority(domain.DefaultTrustDomain, 48*time.Hour)
	if err != nil {
		t.Fatalf("NewCertificateAuthority failed: %v", err)
	}
	ws := contracts.WorkspaceID("ws_san_01")

	badDNSNames := []struct {
		name string
		val  string
	}{
		{"empty", ""},
		{"wildcard_star", "*"},
		{"wildcard_subdomain", "*.example.com"},
		{"wildcard_middle", "a.*.example.com"},
		{"crlf", "good.example.com\r\nX-Evil: 1"},
		{"lf", "good.example.com\n"},
		{"null_byte", "good.example.com\x00"},
		{"whitespace", "bad host.example.com"},
		{"leading_dot", ".example.com"},
		{"trailing_dot", "example.com."},
		{"empty_label", "a..example.com"},
		{"leading_hyphen_label", "-bad.example.com"},
		{"trailing_hyphen_label", "bad-.example.com"},
		{"label_too_long", strings.Repeat("a", 64) + ".example.com"},
		{"name_too_long", strings.Repeat("a.", 127) + "com"},
		{"underscore", "bad_name.example.com"},
		{"scheme_prefix", "https://example.com"},
	}
	for _, tc := range badDNSNames {
		t.Run("dns_"+tc.name, func(t *testing.T) {
			if _, _, err := ca.IssueSVID(ws, "agent-1", time.Hour, []string{tc.val}, nil); err == nil {
				t.Fatalf("expected IssueSVID to reject dns SAN %q", tc.val)
			}
		})
	}

	// Excessive DNS SAN count (> 16) rejected.
	tooManyDNS := make([]string, domain.MaxSVIDSANCount+1)
	for i := range tooManyDNS {
		tooManyDNS[i] = fmt.Sprintf("node-%d.example.com", i)
	}
	if _, _, err := ca.IssueSVID(ws, "agent-1", time.Hour, tooManyDNS, nil); err == nil {
		t.Fatal("expected IssueSVID to reject >16 DNS SANs")
	}

	// Excessive IP SAN count (> 16) rejected.
	tooManyIPs := make([]net.IP, domain.MaxSVIDSANCount+1)
	for i := range tooManyIPs {
		tooManyIPs[i] = net.IPv4(10, 0, 0, byte(i+1))
	}
	if _, _, err := ca.IssueSVID(ws, "agent-1", time.Hour, nil, tooManyIPs); err == nil {
		t.Fatal("expected IssueSVID to reject >16 IP SANs")
	}

	// Nil / invalid IP SAN rejected.
	if _, _, err := ca.IssueSVID(ws, "agent-1", time.Hour, nil, []net.IP{nil}); err == nil {
		t.Fatal("expected IssueSVID to reject nil IP SAN")
	}
	if _, _, err := ca.IssueSVID(ws, "agent-1", time.Hour, nil, []net.IP{net.IP{1, 2, 3}}); err == nil {
		t.Fatal("expected IssueSVID to reject malformed IP SAN")
	}

	// Exact boundary (16 DNS + 16 IP) succeeds.
	if _, _, err := ca.IssueSVID(ws, "agent-1", time.Hour, tooManyDNS[:domain.MaxSVIDSANCount], tooManyIPs[:domain.MaxSVIDSANCount]); err != nil {
		t.Fatalf("expected IssueSVID to accept exactly %d DNS and IP SANs, got %v", domain.MaxSVIDSANCount, err)
	}
}
