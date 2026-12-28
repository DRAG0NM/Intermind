package app_test

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/DRAG0NM/Intermind/services/control-plane/modules/gateway/internal/app"
	"github.com/DRAG0NM/Intermind/services/control-plane/modules/gateway/internal/domain"
	"github.com/DRAG0NM/Intermind/services/control-plane/pkg/contracts"
)

type soakCloser struct {
	closed atomic.Int32
}

func (c *soakCloser) Close() error {
	c.closed.Add(1)
	return nil
}

func TestGatewayConcurrentSoak(t *testing.T) {
	ctx := context.Background()
	const (
		totalWorkers = 16
		perAgentCap  = 2
		globalCap    = 32
	)
	svc := app.NewService(nil).WithActiveConnLimits(perAgentCap, globalCap)

	workspaces := []contracts.WorkspaceID{
		"ws_gw_soak_alpha",
		"ws_gw_soak_beta",
		"ws_gw_soak_gamma",
		"ws_gw_soak_delta",
	}
	wsEmpty := contracts.WorkspaceID("ws_gw_soak_empty")

	var (
		mu             sync.Mutex
		tunnelsCreated int
		tunnelsRevoked int
		capRejected    int
		badRejected    int
		crossWSDenied  int
		wg             sync.WaitGroup
	)
	errCh := make(chan error, totalWorkers)

	for w := 0; w < totalWorkers; w++ {
		wg.Add(1)
		go func(workerID int) {
			defer wg.Done()
			ws := workspaces[workerID%len(workspaces)]
			otherWS := workspaces[(workerID+1)%len(workspaces)]
			agentID := fmt.Sprintf("agent-gw-%02d", workerID)
			spiffeURI := fmt.Sprintf("spiffe://soak.intermind.local/ns/%s/sa/%s", ws, agentID)
			future := time.Now().UTC().Add(30 * time.Minute)

			// Reject static token, cross-workspace SPIFFE URI, and expired cert.
			for _, bad := range []app.RegisterTunnelInput{
				{WorkspaceID: ws, AgentID: agentID, SPIFFEURI: "bearer://static-token", Protocol: domain.ProtocolQUIC, RemoteAddr: "10.0.0.1:443", CertExpiresAt: future},
				{WorkspaceID: ws, AgentID: agentID, SPIFFEURI: fmt.Sprintf("spiffe://soak.intermind.local/ns/%s/sa/%s", otherWS, agentID), Protocol: domain.ProtocolQUIC, RemoteAddr: "10.0.0.1:443", CertExpiresAt: future},
				{WorkspaceID: ws, AgentID: agentID, SPIFFEURI: spiffeURI, Protocol: domain.ProtocolYamux, RemoteAddr: "10.0.0.1:443", CertExpiresAt: time.Now().UTC().Add(-time.Minute)},
			} {
				if _, err := svc.RegisterTunnel(ctx, bad); err == nil {
					errCh <- fmt.Errorf("worker %d expected RegisterTunnel rejection for %+v", workerID, bad)
					return
				}
				mu.Lock()
				badRejected++
				mu.Unlock()
			}

			// Register active tunnel.
			tunnel, err := svc.RegisterTunnel(ctx, app.RegisterTunnelInput{
				WorkspaceID:   ws,
				AgentID:       agentID,
				SPIFFEURI:     spiffeURI,
				Protocol:      domain.ProtocolQUIC,
				RemoteAddr:    fmt.Sprintf("10.50.%d.%d:4443", workerID/4+1, workerID%4+10),
				CertExpiresAt: future,
			})
			if err != nil {
				errCh <- fmt.Errorf("worker %d RegisterTunnel failed: %w", workerID, err)
				return
			}
			mu.Lock()
			tunnelsCreated++
			mu.Unlock()

			// Track active connections up to perAgentCap; excess must return false AND be closed immediately.
			c1, c2, c3 := &soakCloser{}, &soakCloser{}, &soakCloser{}
			if !svc.TryRegisterActiveConn(ws, agentID, c1) || !svc.TryRegisterActiveConn(ws, agentID, c2) {
				errCh <- fmt.Errorf("worker %d failed to register connections within per-agent cap %d", workerID, perAgentCap)
				return
			}
			if svc.TryRegisterActiveConn(ws, agentID, c3) {
				errCh <- fmt.Errorf("worker %d exceeded per-agent cap %d", workerID, perAgentCap)
				return
			}
			if c3.closed.Load() != 1 {
				errCh <- fmt.Errorf("worker %d expected rejected connection c3 to be closed immediately, got %d", workerID, c3.closed.Load())
				return
			}
			if got := svc.ActiveConnCount(ws, agentID); got != perAgentCap {
				errCh <- fmt.Errorf("worker %d ActiveConnCount mismatch: got %d, want %d", workerID, got, perAgentCap)
				return
			}
			mu.Lock()
			capRejected++
			mu.Unlock()

			// Unregister c1 and re-register a replacement cleanly.
			svc.UnregisterActiveConn(ws, agentID, c1)
			c4 := &soakCloser{}
			if !svc.TryRegisterActiveConn(ws, agentID, c4) {
				errCh <- fmt.Errorf("worker %d failed to register c4 after unregistering c1", workerID)
				return
			}

			// Cross-workspace RevokeTunnel must fail and leave active connections open.
			if _, err := svc.RevokeTunnel(ctx, otherWS, tunnel.ID); !errors.Is(err, app.ErrTunnelNotFound) {
				errCh <- fmt.Errorf("worker %d cross-workspace RevokeTunnel expected ErrTunnelNotFound, got %v", workerID, err)
				return
			}
			if c2.closed.Load() != 0 || c4.closed.Load() != 0 {
				errCh <- fmt.Errorf("worker %d rejected cross-workspace revoke closed active conns", workerID)
				return
			}
			mu.Lock()
			crossWSDenied++
			mu.Unlock()

			// RevokeAgent marks tunnel revoked and closes every active connection immediately.
			closed, err := svc.RevokeAgent(ctx, ws, agentID)
			if err != nil {
				errCh <- fmt.Errorf("worker %d RevokeAgent failed: %w", workerID, err)
				return
			}
			if closed != perAgentCap {
				errCh <- fmt.Errorf("worker %d RevokeAgent closed mismatch: got %d, want %d", workerID, closed, perAgentCap)
				return
			}
			if c2.closed.Load() != 1 || c4.closed.Load() != 1 || c1.closed.Load() != 0 {
				errCh <- fmt.Errorf("worker %d unexpected closer counts: c1=%d c2=%d c4=%d", workerID, c1.closed.Load(), c2.closed.Load(), c4.closed.Load())
				return
			}
			if got := svc.ActiveConnCount(ws, agentID); got != 0 {
				errCh <- fmt.Errorf("worker %d expected 0 active conns after revoke, got %d", workerID, got)
				return
			}
			mu.Lock()
			tunnelsRevoked++
			mu.Unlock()
		}(w)
	}

	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatal(err)
	}

	if got := svc.TotalActiveConnCount(); got != 0 {
		t.Fatalf("expected 0 remaining global active conns, got %d", got)
	}
	if tunnelsCreated != totalWorkers || tunnelsRevoked != totalWorkers || capRejected != totalWorkers || crossWSDenied != totalWorkers || badRejected != totalWorkers*3 {
		t.Fatalf("unexpected gateway soak metrics: created=%d revoked=%d capRejected=%d crossWSDenied=%d badRejected=%d",
			tunnelsCreated, tunnelsRevoked, capRejected, crossWSDenied, badRejected)
	}

	expectedPerWS := totalWorkers / len(workspaces)
	for _, ws := range workspaces {
		list, err := svc.ListTunnels(ctx, ws)
		if err != nil {
			t.Fatalf("ListTunnels %s failed: %v", ws, err)
		}
		if len(list) != expectedPerWS {
			t.Fatalf("workspace %s tunnel count mismatch: got %d, want %d", ws, len(list), expectedPerWS)
		}
		for _, tun := range list {
			if tun.WorkspaceID != ws || tun.State != domain.StateRevoked {
				t.Fatalf("unexpected tunnel state/workspace in %s: %+v", ws, tun)
			}
		}
	}
	empty, err := svc.ListTunnels(ctx, wsEmpty)
	if err != nil || len(empty) != 0 {
		t.Fatalf("empty sentinel workspace leaked %d tunnels (err=%v)", len(empty), err)
	}
}

func TestGatewayBoundedTunnelsAndExpiry(t *testing.T) {
	ctx := context.Background()
	const maxTunnels = 16
	svc := app.NewService(nil).WithMaxInMemoryTunnels(maxTunnels).WithActiveConnLimits(4, 16)
	ws := contracts.WorkspaceID("ws_gw_bounds")

	// Expiry check closes expired agent connection without touching active agent connection.
	shortTTL := time.Now().UTC().Add(200 * time.Millisecond)
	longTTL := time.Now().UTC().Add(30 * time.Minute)
	if _, err := svc.RegisterTunnel(ctx, app.RegisterTunnelInput{
		WorkspaceID:   ws,
		AgentID:       "expiring-agent",
		SPIFFEURI:     "spiffe://soak.intermind.local/ns/ws_gw_bounds/sa/expiring-agent",
		Protocol:      domain.ProtocolYamux,
		RemoteAddr:    "10.51.0.1:443",
		CertExpiresAt: shortTTL,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.RegisterTunnel(ctx, app.RegisterTunnelInput{
		WorkspaceID:   ws,
		AgentID:       "active-agent",
		SPIFFEURI:     "spiffe://soak.intermind.local/ns/ws_gw_bounds/sa/active-agent",
		Protocol:      domain.ProtocolQUIC,
		RemoteAddr:    "10.51.0.2:443",
		CertExpiresAt: longTTL,
	}); err != nil {
		t.Fatal(err)
	}
	expCloser, actCloser := &soakCloser{}, &soakCloser{}
	if !svc.TryRegisterActiveConn(ws, "expiring-agent", expCloser) || !svc.TryRegisterActiveConn(ws, "active-agent", actCloser) {
		t.Fatal("failed to register test conns")
	}
	closed, err := svc.ExpireTunnels(ctx, ws, shortTTL.Add(time.Second))
	if err != nil {
		t.Fatal(err)
	}
	if closed != 1 || expCloser.closed.Load() != 1 || actCloser.closed.Load() != 0 {
		t.Fatalf("unexpected expiry behavior: closed=%d exp=%d act=%d", closed, expCloser.closed.Load(), actCloser.closed.Load())
	}

	// Bounded FIFO tunnel store cap.
	for i := 0; i < 40; i++ {
		agent := fmt.Sprintf("agent-cap-%02d", i)
		if _, err := svc.RegisterTunnel(ctx, app.RegisterTunnelInput{
			WorkspaceID:   ws,
			AgentID:       agent,
			SPIFFEURI:     fmt.Sprintf("spiffe://soak.intermind.local/ns/ws_gw_bounds/sa/%s", agent),
			Protocol:      domain.ProtocolQUIC,
			RemoteAddr:    "10.51.1.1:443",
			CertExpiresAt: longTTL,
		}); err != nil {
			t.Fatal(err)
		}
	}
	list, err := svc.ListTunnels(ctx, ws)
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != maxTunnels {
		t.Fatalf("expected bounded tunnel count == %d, got %d", maxTunnels, len(list))
	}
}
