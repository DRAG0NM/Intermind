package app_test

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/DRAG0NM/Intermind/services/control-plane/modules/pki/internal/app"
	"github.com/DRAG0NM/Intermind/services/control-plane/modules/pki/internal/domain"
	"github.com/DRAG0NM/Intermind/services/control-plane/pkg/contracts"
)

func TestPKIServiceInitAndTrustBundle(t *testing.T) {
	svc, err := app.NewService("")
	if err != nil {
		t.Fatalf("NewService default domain failed: %v", err)
	}
	if svc.TrustDomain() != domain.DefaultTrustDomain {
		t.Fatalf("expected default trust domain %q, got %q", domain.DefaultTrustDomain, svc.TrustDomain())
	}
	if svc.RootPool() == nil {
		t.Fatal("expected non-nil root pool")
	}
	caPEM := svc.CACertPEM()
	block, _ := pem.Decode(caPEM)
	if block == nil || block.Type != "CERTIFICATE" {
		t.Fatalf("expected valid CA PEM certificate, got %q", string(caPEM))
	}
	caCert, err := x509.ParseCertificate(block.Bytes)
	if err != nil || !caCert.IsCA {
		t.Fatalf("expected parsed CA cert with IsCA=true, got err=%v", err)
	}
}

func TestPKIServiceIssueVerifyAndWorkspaceIsolation(t *testing.T) {
	svc, err := app.NewService("cluster.intermind.test")
	if err != nil {
		t.Fatalf("NewService failed: %v", err)
	}
	wsA := contracts.WorkspaceID("ws_pki_alpha")
	wsB := contracts.WorkspaceID("ws_pki_beta")

	issuedA, err := svc.IssueSVID(wsA, "agent-01", 30*time.Minute, []string{"agent-01.internal.example"}, []net.IP{net.ParseIP("10.0.0.1")})
	if err != nil {
		t.Fatalf("IssueSVID wsA failed: %v", err)
	}
	if issuedA.SPIFFEID != "spiffe://cluster.intermind.test/ns/ws_pki_alpha/sa/agent-01" {
		t.Fatalf("unexpected SPIFFEID: %q", issuedA.SPIFFEID)
	}
	if issuedA.ExpiresAt.Before(time.Now().UTC().Add(25 * time.Minute)) {
		t.Fatalf("unexpected ExpiresAt: %v", issuedA.ExpiresAt)
	}
	block, _ := pem.Decode([]byte(issuedA.CertPEM))
	if block == nil {
		t.Fatal("expected valid PEM in issued CertPEM")
	}
	parsed, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatalf("parse issued cert: %v", err)
	}
	if len(parsed.DNSNames) != 1 || parsed.DNSNames[0] != "agent-01.internal.example" {
		t.Fatalf("unexpected DNS SANs: %v", parsed.DNSNames)
	}
	if len(parsed.IPAddresses) != 1 || !parsed.IPAddresses[0].Equal(net.ParseIP("10.0.0.1")) {
		t.Fatalf("unexpected IP SANs: %v", parsed.IPAddresses)
	}

	verifiedA, err := svc.VerifySVID(issuedA.Leaf)
	if err != nil {
		t.Fatalf("VerifySVID wsA failed: %v", err)
	}
	if verifiedA.WorkspaceID != wsA || verifiedA.AgentID != "agent-01" || verifiedA.TrustDomain != "cluster.intermind.test" {
		t.Fatalf("unexpected verified SPIFFEID: %+v", verifiedA)
	}

	// Workspace isolation: wsB identity stays strictly scoped to wsB.
	issuedB, err := svc.IssueSVID(wsB, "agent-01", 30*time.Minute, nil, nil)
	if err != nil {
		t.Fatalf("IssueSVID wsB failed: %v", err)
	}
	verifiedB, err := svc.VerifySVID(issuedB.Leaf)
	if err != nil || verifiedB.WorkspaceID != wsB || verifiedB.WorkspaceID == wsA {
		t.Fatalf("expected verified wsB identity, got %+v err=%v", verifiedB, err)
	}
}

func TestPKIServiceCARotationAndValidation(t *testing.T) {
	ca1, err := app.NewService("rotate.intermind.local")
	if err != nil {
		t.Fatal(err)
	}
	ca2, err := app.NewService("rotate.intermind.local")
	if err != nil {
		t.Fatal(err)
	}
	ws := contracts.WorkspaceID("ws_pki_rot")
	oldSVID, err := ca1.IssueSVID(ws, "gateway-1", time.Hour, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	// Cert issued by old CA must NOT verify under rotated CA with a fresh root key.
	if _, err := ca2.VerifySVID(oldSVID.Leaf); err == nil {
		t.Fatal("expected VerifySVID on rotated CA to reject certificate signed by previous CA")
	}
	if _, err := ca1.VerifySVID(nil); err == nil {
		t.Fatal("expected nil cert verification to fail")
	}

	// Validation errors.
	if _, err := ca1.IssueSVID("", "agent-1", time.Hour, nil, nil); err == nil {
		t.Fatal("expected empty workspace rejection")
	}
	if _, err := ca1.IssueSVID(ws, "agent/../../evil", time.Hour, nil, nil); err == nil {
		t.Fatal("expected invalid agent_id rejection")
	}
	if _, err := ca1.IssueSVID(ws, "agent-1", 0, nil, nil); err == nil {
		t.Fatal("expected zero TTL rejection")
	}
	if _, err := ca1.IssueSVID(ws, "agent-1", domain.MaxSVIDTTL+time.Second, nil, nil); err == nil {
		t.Fatal("expected over-max TTL rejection")
	}
	if _, err := ca1.IssueSVID(ws, "agent-1", time.Hour, []string{"*.example.com"}, nil); err == nil {
		t.Fatal("expected wildcard DNS SAN rejection")
	}
}

func TestPKIServiceConcurrentIssueAndVerify(t *testing.T) {
	svc, err := app.NewService(domain.DefaultTrustDomain)
	if err != nil {
		t.Fatal(err)
	}
	const workers = 16
	var wg sync.WaitGroup
	errs := make(chan error, workers)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			ws := contracts.WorkspaceID("ws_pki_race")
			issued, err := svc.IssueSVID(ws, "agent-race", 15*time.Minute, nil, nil)
			if err != nil {
				errs <- err
				return
			}
			if _, err := svc.VerifySVID(issued.Leaf); err != nil {
				errs <- err
			}
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("concurrent PKI op failed: %v", err)
	}
}

func TestPKIServiceRevokeSVIDAndValidation(t *testing.T) {
	ctx := context.Background()
	svc, err := app.NewService(domain.DefaultTrustDomain)
	if err != nil {
		t.Fatal(err)
	}
	wsA := contracts.WorkspaceID("ws_pki_rev_a")
	wsB := contracts.WorkspaceID("ws_pki_rev_b")

	issued, err := svc.IssueSVID(wsA, "agent-rev", time.Hour, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	serial := issued.Leaf.SerialNumber.String()

	// Reject empty / malformed inputs.
	if err := svc.RevokeSVID(ctx, "", serial); err == nil {
		t.Fatal("expected empty workspace_id rejection")
	}
	if err := svc.RevokeSVID(ctx, wsA.String(), ""); err == nil {
		t.Fatal("expected empty serial rejection")
	}
	if err := svc.RevokeSVID(ctx, wsA.String(), " "+serial); err == nil {
		t.Fatal("expected whitespace-padded serial rejection")
	}

	// Reject cross-workspace revocation without affecting wsA's active cert.
	if err := svc.RevokeSVID(ctx, wsB.String(), serial); !errors.Is(err, app.ErrCrossWorkspaceRevocation) {
		t.Fatalf("expected ErrCrossWorkspaceRevocation, got %v", err)
	}
	if _, err := svc.VerifySVID(issued.Leaf); err != nil {
		t.Fatalf("expected active cert to remain valid after denied cross-workspace revoke, got %v", err)
	}

	// Owner workspace revocation succeeds and VerifySVID immediately returns ErrSVIDRevoked.
	if err := svc.RevokeSVID(ctx, wsA.String(), serial); err != nil {
		t.Fatalf("RevokeSVID failed: %v", err)
	}
	if err := svc.RevokeSVID(ctx, wsA.String(), serial); err != nil {
		t.Fatalf("idempotent RevokeSVID failed: %v", err)
	}
	if _, err := svc.VerifySVID(issued.Leaf); !errors.Is(err, app.ErrSVIDRevoked) {
		t.Fatalf("expected ErrSVIDRevoked, got %v", err)
	}

	// Canceled context is respected.
	cCtx, cancel := context.WithCancel(ctx)
	cancel()
	if err := svc.RevokeSVID(cCtx, wsA.String(), "999999"); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled, got %v", err)
	}
}

func TestPKIServiceMemoryRevocationHardCapAndOnRevokedHook(t *testing.T) {
	ctx := context.Background()
	svc, err := app.NewService(domain.DefaultTrustDomain)
	if err != nil {
		t.Fatal(err)
	}
	svc.WithMaxRevocationEntries(3)

	var hookedWS contracts.WorkspaceID
	var hookedSerial, hookedAgent string
	svc.SetOnRevoked(func(ws contracts.WorkspaceID, serial, agentID string) {
		hookedWS = ws
		hookedSerial = serial
		hookedAgent = agentID
	})

	ws := contracts.WorkspaceID("ws_pki_cap")
	issued := make([]app.IssuedSVID, 5)
	for i := 0; i < 5; i++ {
		svid, err := svc.IssueSVID(ws, "agent-cap", time.Hour, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		issued[i] = svid
		if err := svc.RevokeSVID(ctx, ws.String(), svid.Leaf.SerialNumber.String()); err != nil {
			t.Fatal(err)
		}
	}

	// Hook must receive the latest revoked SVID's agent metadata.
	lastSerial := issued[4].Leaf.SerialNumber.String()
	if hookedWS != ws || hookedSerial != lastSerial || hookedAgent != "agent-cap" {
		t.Fatalf("unexpected onRevoked hook args: ws=%s serial=%s agent=%s", hookedWS, hookedSerial, hookedAgent)
	}

	// With FIFO cap=3, the newest 3 revocations remain enforced while the oldest 2 were evicted.
	for i := 2; i < 5; i++ {
		if _, err := svc.VerifySVID(issued[i].Leaf); !errors.Is(err, app.ErrSVIDRevoked) {
			t.Fatalf("expected newest revoked serial[%d] to return ErrSVIDRevoked, got %v", i, err)
		}
	}
	if _, err := svc.VerifySVID(issued[0].Leaf); err != nil {
		t.Fatalf("expected oldest evicted serial[0] to no longer be in bounded revocation map, got %v", err)
	}
}
