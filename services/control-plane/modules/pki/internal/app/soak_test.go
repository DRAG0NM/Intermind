package app_test

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/DRAG0NM/Intermind/services/control-plane/modules/pki/internal/app"
	"github.com/DRAG0NM/Intermind/services/control-plane/modules/pki/internal/domain"
	"github.com/DRAG0NM/Intermind/services/control-plane/pkg/contracts"
)

func verifyScoped(
	svc *app.Service,
	cert *x509.Certificate,
	expectedWS contracts.WorkspaceID,
) (domain.SPIFFEID, error) {
	id, err := svc.VerifySVID(cert)
	if err != nil {
		return domain.SPIFFEID{}, err
	}
	if id.WorkspaceID != expectedWS {
		return domain.SPIFFEID{}, fmt.Errorf("cross-workspace svid denied: got %s, want %s", id.WorkspaceID, expectedWS)
	}
	return id, nil
}

func TestPKIConcurrentSoak(t *testing.T) {
	ctx := context.Background()
	trustDomain := "soak.intermind.local"
	svc, err := app.NewService(trustDomain)
	if err != nil {
		t.Fatalf("NewService failed: %v", err)
	}
	// Second CA models root rotation: certs from old CA must be rejected immediately.
	rotatedCA, err := app.NewService(trustDomain)
	if err != nil {
		t.Fatalf("NewService rotatedCA failed: %v", err)
	}

	workspaces := []contracts.WorkspaceID{
		"ws_pki_soak_alpha",
		"ws_pki_soak_beta",
		"ws_pki_soak_gamma",
		"ws_pki_soak_delta",
	}

	const (
		totalWorkers    = 16
		rotationsPerWkr = 5
	)

	var (
		mu             sync.Mutex
		totalIssued    int
		totalVerified  int
		totalRevoked   int
		crossWSDenied  int
		crossWSRevDeny int
		ttlCapRejected int
		badInputDenied int
		wg             sync.WaitGroup
	)
	errCh := make(chan error, totalWorkers)

	for w := 0; w < totalWorkers; w++ {
		wg.Add(1)
		go func(workerID int) {
			defer wg.Done()
			ws := workspaces[workerID%len(workspaces)]
			otherWS := workspaces[(workerID+1)%len(workspaces)]
			agentID := fmt.Sprintf("agent-%02d", workerID)
			dnsName := fmt.Sprintf("agent-%02d.internal.example", workerID)
			ip := net.ParseIP(fmt.Sprintf("10.42.%d.%d", workerID/4+1, workerID%4+10))

			// Reject empty/invalid revocation parameters under concurrency.
			for _, bad := range []struct{ ws, serial string }{
				{"", "12345"},
				{ws.String(), ""},
				{" " + ws.String(), "12345"},
				{ws.String(), "123 45"},
			} {
				if err := svc.RevokeSVID(ctx, bad.ws, bad.serial); err == nil {
					errCh <- fmt.Errorf("worker %d expected revocation input rejection for ws=%q serial=%q", workerID, bad.ws, bad.serial)
					return
				}
				mu.Lock()
				badInputDenied++
				mu.Unlock()
			}

			// Enforce <=24h TTL cap under concurrency.
			for _, badTTL := range []time.Duration{0, -time.Minute, domain.MaxSVIDTTL + time.Second} {
				if _, err := svc.IssueSVID(ws, agentID, badTTL, []string{dnsName}, []net.IP{ip}); err == nil {
					errCh <- fmt.Errorf("worker %d expected TTL cap rejection for %s", workerID, badTTL)
					return
				}
				mu.Lock()
				ttlCapRejected++
				mu.Unlock()
			}

			var prevLeaf *x509.Certificate
			for r := 0; r < rotationsPerWkr; r++ {
				ttl := domain.MaxSVIDTTL
				if r%2 == 0 {
					ttl = 30 * time.Minute
				}
				issued, err := svc.IssueSVID(ws, agentID, ttl, []string{dnsName}, []net.IP{ip})
				if err != nil {
					errCh <- fmt.Errorf("worker %d rotation %d IssueSVID: %w", workerID, r, err)
					return
				}
				mu.Lock()
				totalIssued++
				mu.Unlock()

				wantSPIFFE := fmt.Sprintf("spiffe://%s/ns/%s/sa/%s", trustDomain, ws, agentID)
				if issued.SPIFFEID != wantSPIFFE {
					errCh <- fmt.Errorf("worker %d SPIFFE mismatch: got %q, want %q", workerID, issued.SPIFFEID, wantSPIFFE)
					return
				}
				if issued.Leaf.NotAfter.Sub(issued.Leaf.NotBefore) > domain.MaxSVIDTTL+time.Minute {
					errCh <- fmt.Errorf("worker %d issued SVID exceeded max TTL window: %v", workerID, issued.Leaf.NotAfter.Sub(issued.Leaf.NotBefore))
					return
				}

				verified, err := verifyScoped(svc, issued.Leaf, ws)
				if err != nil || verified.WorkspaceID != ws || verified.AgentID != agentID {
					errCh <- fmt.Errorf("worker %d rotation %d verifyScoped failed: %v", workerID, r, err)
					return
				}
				mu.Lock()
				totalVerified++
				mu.Unlock()

				// Cross-workspace verify access must be 100% denied.
				if _, err := verifyScoped(svc, issued.Leaf, otherWS); err == nil {
					errCh <- fmt.Errorf("worker %d rotation %d cross-workspace access allowed for %s -> %s", workerID, r, ws, otherWS)
					return
				}
				mu.Lock()
				crossWSDenied++
				mu.Unlock()

				// Cross-workspace revocation must be rejected and leave the SVID valid.
				if err := svc.RevokeSVID(ctx, otherWS.String(), issued.Leaf.SerialNumber.String()); !errors.Is(err, app.ErrCrossWorkspaceRevocation) {
					errCh <- fmt.Errorf("worker %d rotation %d expected ErrCrossWorkspaceRevocation, got %v", workerID, r, err)
					return
				}
				if _, err := svc.VerifySVID(issued.Leaf); err != nil {
					errCh <- fmt.Errorf("worker %d rotation %d rejected cross-workspace revoke still broke valid SVID: %v", workerID, r, err)
					return
				}
				mu.Lock()
				crossWSRevDeny++
				mu.Unlock()

				// CA rotation: cert from old CA must be rejected by rotated CA immediately.
				if _, err := rotatedCA.VerifySVID(issued.Leaf); err == nil {
					errCh <- fmt.Errorf("worker %d rotation %d rotated CA accepted old SVID", workerID, r)
					return
				}

				// Revoke previous SVID via production svc.RevokeSVID and assert real ErrSVIDRevoked.
				if prevLeaf != nil {
					if issued.Leaf.SerialNumber.Cmp(prevLeaf.SerialNumber) == 0 {
						errCh <- fmt.Errorf("worker %d rotation %d reused serial number", workerID, r)
						return
					}
					if err := svc.RevokeSVID(ctx, ws.String(), prevLeaf.SerialNumber.String()); err != nil {
						errCh <- fmt.Errorf("worker %d rotation %d RevokeSVID failed: %w", workerID, r, err)
						return
					}
					// Idempotent repeat revocation for same workspace must succeed.
					if err := svc.RevokeSVID(ctx, ws.String(), prevLeaf.SerialNumber.String()); err != nil {
						errCh <- fmt.Errorf("worker %d rotation %d idempotent RevokeSVID failed: %w", workerID, r, err)
						return
					}
					_, verifyErr := svc.VerifySVID(prevLeaf)
					if !errors.Is(verifyErr, app.ErrSVIDRevoked) || !errors.Is(verifyErr, domain.ErrSVIDRevoked) {
						errCh <- fmt.Errorf("worker %d rotation %d expected ErrSVIDRevoked, got %v", workerID, r, verifyErr)
						return
					}
					mu.Lock()
					totalRevoked++
					mu.Unlock()
				}
				prevLeaf = issued.Leaf
			}

			// Final revocation of last active leaf.
			if err := svc.RevokeSVID(ctx, ws.String(), prevLeaf.SerialNumber.String()); err != nil {
				errCh <- fmt.Errorf("worker %d final RevokeSVID failed: %w", workerID, err)
				return
			}
			_, verifyErr := svc.VerifySVID(prevLeaf)
			if !errors.Is(verifyErr, app.ErrSVIDRevoked) {
				errCh <- fmt.Errorf("worker %d final revoked SVID expected ErrSVIDRevoked, got %v", workerID, verifyErr)
				return
			}
			mu.Lock()
			totalRevoked++
			mu.Unlock()
		}(w)
	}

	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatal(err)
	}

	wantIssued := totalWorkers * rotationsPerWkr
	if totalIssued != wantIssued || totalVerified != wantIssued || totalRevoked != wantIssued {
		t.Fatalf("unexpected PKI soak counts: issued=%d verified=%d revoked=%d want=%d",
			totalIssued, totalVerified, totalRevoked, wantIssued)
	}
	if crossWSDenied != wantIssued || crossWSRevDeny != wantIssued {
		t.Fatalf("cross-workspace denials mismatch: verify=%d revoke=%d want=%d", crossWSDenied, crossWSRevDeny, wantIssued)
	}
	if ttlCapRejected != totalWorkers*3 {
		t.Fatalf("TTL cap rejections mismatch: got %d, want %d", ttlCapRejected, totalWorkers*3)
	}
	if badInputDenied != totalWorkers*4 {
		t.Fatalf("bad revocation input rejections mismatch: got %d, want %d", badInputDenied, totalWorkers*4)
	}
}
