package app_test

import (
	"context"
	"fmt"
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

func TestGatewayMemoryRepoEvictsOldestTunnels(t *testing.T) {
	ctx := context.Background()
	svc := app.NewService(nil).WithMaxInMemoryTunnels(3)
	ws := contracts.WorkspaceID("ws_gw_bound")

	ids := make([]string, 0, 5)
	for i := 0; i < 5; i++ {
		tun, err := svc.RegisterTunnel(ctx, app.RegisterTunnelInput{
			WorkspaceID:   ws,
			AgentID:       fmt.Sprintf("agent-%d", i),
			SPIFFEURI:     fmt.Sprintf("spiffe://intermind.local/ns/ws_gw_bound/sa/agent-%d", i),
			Protocol:      domain.ProtocolQUIC,
			RemoteAddr:    fmt.Sprintf("10.0.0.%d:4433", i+1),
			CertExpiresAt: time.Now().UTC().Add(time.Hour),
		})
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, tun.ID)
	}
	list, err := svc.ListTunnels(ctx, ws)
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 3 {
		t.Fatalf("expected 3 tunnels after FIFO eviction, got %d", len(list))
	}
	present := make(map[string]bool, len(list))
	for _, tun := range list {
		present[tun.ID] = true
	}
	if present[ids[0]] || present[ids[1]] {
		t.Fatalf("expected oldest tunnels %s, %s to be evicted", ids[0], ids[1])
	}
	if !present[ids[4]] {
		t.Fatalf("expected newest tunnel %s to remain", ids[4])
	}
}

func TestGatewayActiveConnCapsCloseRejectedClosers(t *testing.T) {
	svc := app.NewService(nil).WithActiveConnLimits(2, 3)
	ws := contracts.WorkspaceID("ws_gw_caps")

	c1 := &mockCloser{}
	c2 := &mockCloser{}
	c3 := &mockCloser{}
	if !svc.TryRegisterActiveConn(ws, "agent-a", c1) {
		t.Fatal("expected c1 to register")
	}
	if !svc.TryRegisterActiveConn(ws, "agent-a", c2) {
		t.Fatal("expected c2 to register")
	}
	// Idempotent re-registration must succeed and not consume another slot.
	if !svc.TryRegisterActiveConn(ws, "agent-a", c1) {
		t.Fatal("expected duplicate c1 registration to return true")
	}
	// Exceeds per-agent cap (2): must reject and immediately close c3.
	if svc.TryRegisterActiveConn(ws, "agent-a", c3) {
		t.Fatal("expected c3 to be rejected due to per-agent cap")
	}
	if c3.closed.Load() != 1 {
		t.Fatalf("expected rejected per-agent closer c3 to be closed immediately, got %d", c3.closed.Load())
	}

	// Global cap is 3: agent-b can register 1, second must be rejected and closed.
	c4 := &mockCloser{}
	c5 := &mockCloser{}
	if !svc.TryRegisterActiveConn(ws, "agent-b", c4) {
		t.Fatal("expected c4 to register under global cap")
	}
	if svc.TryRegisterActiveConn(ws, "agent-b", c5) {
		t.Fatal("expected c5 to be rejected due to global cap")
	}
	if c5.closed.Load() != 1 {
		t.Fatalf("expected rejected global closer c5 to be closed immediately, got %d", c5.closed.Load())
	}
	if got := svc.TotalActiveConnCount(); got != 3 {
		t.Fatalf("expected TotalActiveConnCount=3, got %d", got)
	}

	// Unregistering frees a slot.
	svc.UnregisterActiveConn(ws, "agent-a", c1)
	if got := svc.TotalActiveConnCount(); got != 2 {
		t.Fatalf("expected TotalActiveConnCount=2 after unregister, got %d", got)
	}
	c6 := &mockCloser{}
	if !svc.TryRegisterActiveConn(ws, "agent-b", c6) {
		t.Fatal("expected c6 to register after freeing slot")
	}
}

func TestGatewayConcurrentRegisterRevokeExpireRace(t *testing.T) {
	ctx := context.Background()
	svc := app.NewService(nil).WithActiveConnLimits(8, 32).WithMaxInMemoryTunnels(64)
	ws := contracts.WorkspaceID("ws_gw_stress")

	var wg sync.WaitGroup
	start := make(chan struct{})
	const workers = 16
	const iterations = 25

	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			<-start
			agent := fmt.Sprintf("agent-%d", id%4)
			for i := 0; i < iterations; i++ {
				if i%5 == 0 {
					_, _ = svc.RegisterTunnel(ctx, app.RegisterTunnelInput{
						WorkspaceID:   ws,
						AgentID:       agent,
						SPIFFEURI:     fmt.Sprintf("spiffe://intermind.local/ns/ws_gw_stress/sa/%s", agent),
						Protocol:      domain.ProtocolQUIC,
						RemoteAddr:    fmt.Sprintf("10.0.%d.%d:4433", id, i),
						CertExpiresAt: time.Now().UTC().Add(time.Duration(i-10) * time.Millisecond),
					})
				}
				c := &mockCloser{}
				svc.RegisterActiveConn(ws, agent, c)
				if i%3 == 0 {
					svc.UnregisterActiveConn(ws, agent, c)
				}
				if i%4 == 0 {
					_, _ = svc.RevokeAgent(ctx, ws, agent)
				}
				if i%6 == 0 {
					_, _ = svc.ExpireTunnels(ctx, ws, time.Now().UTC())
				}
			}
		}(w)
	}
	close(start)
	wg.Wait()

	// Final sweep revokes all agents and ensures counts return cleanly to zero.
	for i := 0; i < 4; i++ {
		if _, err := svc.RevokeAgent(ctx, ws, fmt.Sprintf("agent-%d", i)); err != nil {
			t.Fatalf("final RevokeAgent failed: %v", err)
		}
	}
	if got := svc.TotalActiveConnCount(); got != 0 {
		t.Fatalf("expected TotalActiveConnCount=0 after full revocation, got %d", got)
	}
}
