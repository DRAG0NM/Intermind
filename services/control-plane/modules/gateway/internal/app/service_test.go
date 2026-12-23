package app_test

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/DRAG0NM/Intermind/services/control-plane/modules/gateway/internal/app"
	"github.com/DRAG0NM/Intermind/services/control-plane/modules/gateway/internal/domain"
	"github.com/DRAG0NM/Intermind/services/control-plane/pkg/contracts"
)

type mockCloser struct {
	closed atomic.Int32
}

func (m *mockCloser) Close() error {
	m.closed.Add(1)
	return nil
}

func TestRevokeAgentImmediatelyClosesOnlyRevokedAgentConnections(t *testing.T) {
	ctx := context.Background()
	svc := app.NewService(nil)
	ws1 := contracts.WorkspaceID("ws_gw_01")
	ws2 := contracts.WorkspaceID("ws_gw_02")

	_, err := svc.RegisterTunnel(ctx, app.RegisterTunnelInput{
		WorkspaceID:   ws1,
		AgentID:       "agent-bad",
		SPIFFEURI:     "spiffe://intermind.local/ns/ws_gw_01/sa/agent-bad",
		Protocol:      domain.ProtocolQUIC,
		RemoteAddr:    "10.0.0.10:4433",
		CertExpiresAt: time.Now().UTC().Add(time.Hour),
	})
	if err != nil {
		t.Fatal(err)
	}
	_, err = svc.RegisterTunnel(ctx, app.RegisterTunnelInput{
		WorkspaceID:   ws1,
		AgentID:       "agent-good",
		SPIFFEURI:     "spiffe://intermind.local/ns/ws_gw_01/sa/agent-good",
		Protocol:      domain.ProtocolYamux,
		RemoteAddr:    "10.0.0.11:4434",
		CertExpiresAt: time.Now().UTC().Add(time.Hour),
	})
	if err != nil {
		t.Fatal(err)
	}

	badConn1 := &mockCloser{}
	badConn2 := &mockCloser{}
	goodConn := &mockCloser{}
	otherWSConn := &mockCloser{}

	svc.RegisterActiveConn(ws1, "agent-bad", badConn1)
	svc.RegisterActiveConn(ws1, "agent-bad", badConn2)
	svc.RegisterActiveConn(ws1, "agent-good", goodConn)
	svc.RegisterActiveConn(ws2, "agent-bad", otherWSConn)

	if got := svc.ActiveConnCount(ws1, "agent-bad"); got != 2 {
		t.Fatalf("expected 2 active conns for agent-bad, got %d", got)
	}

	closed, err := svc.RevokeAgent(ctx, ws1, "agent-bad")
	if err != nil {
		t.Fatalf("RevokeAgent failed: %v", err)
	}
	if closed != 2 {
		t.Fatalf("expected 2 closed conns, got %d", closed)
	}
	if badConn1.closed.Load() != 1 || badConn2.closed.Load() != 1 {
		t.Fatalf("expected both revoked agent connections closed immediately, got %d and %d", badConn1.closed.Load(), badConn2.closed.Load())
	}
	if goodConn.closed.Load() != 0 {
		t.Fatalf("other agent connection must NOT be closed, got %d", goodConn.closed.Load())
	}
	if otherWSConn.closed.Load() != 0 {
		t.Fatalf("same agent_id in different workspace must NOT be closed, got %d", otherWSConn.closed.Load())
	}
	if got := svc.ActiveConnCount(ws1, "agent-bad"); got != 0 {
		t.Fatalf("expected 0 remaining active conns for revoked agent, got %d", got)
	}

	// Verify tunnel state is also persisted as revoked.
	tunnels, err := svc.ListTunnels(ctx, ws1)
	if err != nil {
		t.Fatal(err)
	}
	for _, tun := range tunnels {
		if tun.AgentID == "agent-bad" && tun.State != domain.StateRevoked {
			t.Fatalf("expected agent-bad tunnel state revoked, got %q", tun.State)
		}
		if tun.AgentID == "agent-good" && tun.State != domain.StateConnected {
			t.Fatalf("expected agent-good tunnel state connected, got %q", tun.State)
		}
	}
}

func TestRevokeTunnelAndLeaseExpiryCloseActiveConnections(t *testing.T) {
	ctx := context.Background()
	svc := app.NewService(nil)
	ws := contracts.WorkspaceID("ws_gw_exp")

	t1, err := svc.RegisterTunnel(ctx, app.RegisterTunnelInput{
		WorkspaceID:   ws,
		AgentID:       "agent-rev",
		SPIFFEURI:     "spiffe://intermind.local/ns/ws_gw_exp/sa/agent-rev",
		Protocol:      domain.ProtocolQUIC,
		RemoteAddr:    "10.0.1.1:4433",
		CertExpiresAt: time.Now().UTC().Add(time.Hour),
	})
	if err != nil {
		t.Fatal(err)
	}
	revConn := &mockCloser{}
	svc.RegisterActiveConn(ws, "agent-rev", revConn)

	if _, err := svc.RevokeTunnel(ctx, ws, t1.ID); err != nil {
		t.Fatalf("RevokeTunnel failed: %v", err)
	}
	if revConn.closed.Load() != 1 {
		t.Fatalf("expected RevokeTunnel to immediately close active connection, got %d", revConn.closed.Load())
	}

	// Lease expiry closes active connections for expired tunnels only.
	expAt := time.Now().UTC().Add(30 * time.Second)
	_, err = svc.RegisterTunnel(ctx, app.RegisterTunnelInput{
		WorkspaceID:   ws,
		AgentID:       "agent-exp",
		SPIFFEURI:     "spiffe://intermind.local/ns/ws_gw_exp/sa/agent-exp",
		Protocol:      domain.ProtocolYamux,
		RemoteAddr:    "10.0.1.2:4434",
		CertExpiresAt: expAt,
	})
	if err != nil {
		t.Fatal(err)
	}
	expConn := &mockCloser{}
	svc.RegisterActiveConn(ws, "agent-exp", expConn)

	closed, err := svc.ExpireTunnels(ctx, ws, expAt.Add(time.Second))
	if err != nil {
		t.Fatalf("ExpireTunnels failed: %v", err)
	}
	if closed != 1 || expConn.closed.Load() != 1 {
		t.Fatalf("expected expired tunnel connection closed, closed=%d calls=%d", closed, expConn.closed.Load())
	}
}

func TestActiveConnRegistryConcurrentSafety(t *testing.T) {
	svc := app.NewService(nil)
	ws := contracts.WorkspaceID("ws_race_01")

	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c := &mockCloser{}
			svc.RegisterActiveConn(ws, "agent-race", c)
			svc.UnregisterActiveConn(ws, "agent-race", c)
			svc.RegisterActiveConn(ws, "agent-race", c)
			_, _ = svc.RevokeAgent(context.Background(), ws, "agent-race")
		}()
	}
	wg.Wait()
}
