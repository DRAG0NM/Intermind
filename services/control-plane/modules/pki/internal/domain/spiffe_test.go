package domain_test

import (
	"testing"
	"time"

	"github.com/intermind-ai/intermind/v2/services/control-plane/modules/pki/internal/domain"
	"github.com/intermind-ai/intermind/v2/services/control-plane/pkg/contracts"
)

func TestSPIFFECAMintAndVerify(t *testing.T) {
	ca, err := domain.NewCertificateAuthority(domain.DefaultTrustDomain, 24*time.Hour)
	if err != nil {
		t.Fatalf("NewCertificateAuthority failed: %v", err)
	}

	ws := contracts.WorkspaceID("ws_prod_01")
	_, leaf, err := ca.IssueSVID(ws, "agent-edge-01", 30*time.Minute, nil, nil)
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
