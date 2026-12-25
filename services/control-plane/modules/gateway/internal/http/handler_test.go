package http_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/DRAG0NM/Intermind/services/control-plane/kernel"
	"github.com/DRAG0NM/Intermind/services/control-plane/modules/gateway/internal/app"
	"github.com/DRAG0NM/Intermind/services/control-plane/modules/gateway/internal/domain"
	gwhttp "github.com/DRAG0NM/Intermind/services/control-plane/modules/gateway/internal/http"
	"github.com/DRAG0NM/Intermind/services/control-plane/pkg/contracts"
	"github.com/gin-gonic/gin"
)

type spyCloser struct {
	closed atomic.Int32
}

func (s *spyCloser) Close() error {
	s.closed.Add(1)
	return nil
}

func setupGatewayRouter(t *testing.T) (*gin.Engine, *app.Service, []byte) {
	t.Helper()
	gin.SetMode(gin.TestMode)
	secret := []byte("gateway-http-test-secret-32bytes")
	svc := app.NewService(nil)
	h := gwhttp.NewHandler(svc)
	r := gin.New()
	r.Use(kernel.WorkspaceActorMiddleware(secret, true))
	r.GET("/api/v1/gateway/tunnels", h.ListTunnels)
	r.POST("/api/v1/gateway/tunnels/:id/revoke", h.RevokeTunnel)
	return r, svc, secret
}

func mintGatewayToken(t *testing.T, secret []byte, ws string) string {
	t.Helper()
	tok, err := kernel.MintSignedToken(secret, kernel.SignedTokenClaims{
		WorkspaceID: contracts.WorkspaceID(ws),
		ActorID:     "gw-tester",
		Roles:       []string{"operator"},
		Exp:         time.Now().UTC().Add(5 * time.Minute).Unix(),
	})
	if err != nil {
		t.Fatalf("MintSignedToken failed: %v", err)
	}
	return tok
}

func TestGatewayHandlerListRevokeAndIsolation(t *testing.T) {
	r, svc, secret := setupGatewayRouter(t)
	tokA := mintGatewayToken(t, secret, "ws_gw_a")
	tokB := mintGatewayToken(t, secret, "ws_gw_b")

	// Register a tunnel in wsA via service (HTTP layer only exposes ListTunnels and RevokeTunnel;
	// tunnel registration is performed exclusively by mTLS QUIC/Yamux listeners).
	tun, err := svc.RegisterTunnel(context.Background(), app.RegisterTunnelInput{
		WorkspaceID:   "ws_gw_a",
		AgentID:       "agent-01",
		SPIFFEURI:     "spiffe://intermind.local/ns/ws_gw_a/sa/agent-01",
		Protocol:      domain.ProtocolQUIC,
		RemoteAddr:    "10.0.1.20:45123",
		CertExpiresAt: time.Now().UTC().Add(1 * time.Hour),
	})
	if err != nil {
		t.Fatalf("RegisterTunnel failed: %v", err)
	}
	conn := &spyCloser{}
	svc.RegisterActiveConn("ws_gw_a", "agent-01", conn)

	// List tunnels in wsA -> 200 count=1.
	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/api/v1/gateway/tunnels", nil)
	req.Header.Set(kernel.HeaderAuthorization, "Bearer "+tokA)
	r.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200 list tunnels, got %d: %s", w.Code, w.Body.String())
	}
	var listA struct {
		Count   int `json:"count"`
		Tunnels []struct {
			ID        string `json:"id"`
			AgentID   string `json:"agent_id"`
			SPIFFEURI string `json:"spiffe_uri"`
			Protocol  string `json:"protocol"`
			State     string `json:"state"`
		} `json:"tunnels"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &listA); err != nil {
		t.Fatal(err)
	}
	if listA.Count != 1 || listA.Tunnels[0].ID != tun.ID || listA.Tunnels[0].State != "connected" {
		t.Fatalf("unexpected wsA list response: %+v", listA)
	}

	// Workspace isolation: wsB sees empty list and gets 404 revoking wsA's tunnel.
	w = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/api/v1/gateway/tunnels", nil)
	req.Header.Set(kernel.HeaderAuthorization, "Bearer "+tokB)
	r.ServeHTTP(w, req)
	var listB struct {
		Count int `json:"count"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &listB); err != nil || listB.Count != 0 {
		t.Fatalf("expected wsB empty tunnel list, got count=%d err=%v", listB.Count, err)
	}

	w = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/api/v1/gateway/tunnels/"+tun.ID+"/revoke", nil)
	req.Header.Set(kernel.HeaderAuthorization, "Bearer "+tokB)
	r.ServeHTTP(w, req)
	if w.Code != http.StatusNotFound {
		t.Fatalf("expected 404 cross-workspace revoke, got %d: %s", w.Code, w.Body.String())
	}
	if conn.closed.Load() != 0 {
		t.Fatal("cross-workspace revoke must not close wsA active connection")
	}

	// Missing tunnel -> 404.
	w = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/api/v1/gateway/tunnels/missing-id/revoke", nil)
	req.Header.Set(kernel.HeaderAuthorization, "Bearer "+tokA)
	r.ServeHTTP(w, req)
	if w.Code != http.StatusNotFound {
		t.Fatalf("expected 404 missing tunnel revoke, got %d: %s", w.Code, w.Body.String())
	}

	// Owner workspace revoke -> 200 state=revoked and active connection closed.
	w = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/api/v1/gateway/tunnels/"+tun.ID+"/revoke", nil)
	req.Header.Set(kernel.HeaderAuthorization, "Bearer "+tokA)
	r.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200 revoke tunnel, got %d: %s", w.Code, w.Body.String())
	}
	var revoked struct {
		ID    string `json:"id"`
		State string `json:"state"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &revoked); err != nil {
		t.Fatal(err)
	}
	if revoked.ID != tun.ID || revoked.State != "revoked" {
		t.Fatalf("unexpected revoke response: %+v", revoked)
	}
	if conn.closed.Load() != 1 {
		t.Fatalf("expected active conn closed once on revoke, got %d", conn.closed.Load())
	}

	// Missing workspace context fails closed with 400.
	bare := gin.New()
	bare.GET("/api/v1/gateway/tunnels", gwhttp.NewHandler(app.NewService(nil)).ListTunnels)
	w = httptest.NewRecorder()
	bare.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/api/v1/gateway/tunnels", nil))
	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 without workspace context, got %d: %s", w.Code, w.Body.String())
	}
}

func TestGatewayHandlerMarksExpiredTunnelDisconnectedOnList(t *testing.T) {
	r, svc, secret := setupGatewayRouter(t)
	tok := mintGatewayToken(t, secret, "ws_gw_exp")

	// Registering an already-expired SVID is rejected.
	if _, err := svc.RegisterTunnel(context.Background(), app.RegisterTunnelInput{
		WorkspaceID:   "ws_gw_exp",
		AgentID:       "agent-bad-exp",
		SPIFFEURI:     "spiffe://intermind.local/ns/ws_gw_exp/sa/agent-bad-exp",
		Protocol:      domain.ProtocolYamux,
		RemoteAddr:    "10.0.1.30:45124",
		CertExpiresAt: time.Now().UTC().Add(-1 * time.Minute),
	}); err == nil {
		t.Fatal("expected RegisterTunnel to reject already-expired SPIFFE SVID")
	}

	// Register with a short valid TTL, let it expire, then list -> disconnected.
	_, err := svc.RegisterTunnel(context.Background(), app.RegisterTunnelInput{
		WorkspaceID:   "ws_gw_exp",
		AgentID:       "agent-exp",
		SPIFFEURI:     "spiffe://intermind.local/ns/ws_gw_exp/sa/agent-exp",
		Protocol:      domain.ProtocolYamux,
		RemoteAddr:    "10.0.1.30:45124",
		CertExpiresAt: time.Now().UTC().Add(150 * time.Millisecond),
	})
	if err != nil {
		t.Fatalf("RegisterTunnel failed: %v", err)
	}
	time.Sleep(200 * time.Millisecond)

	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/api/v1/gateway/tunnels", nil)
	req.Header.Set(kernel.HeaderAuthorization, "Bearer "+tok)
	r.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200 list expired tunnel, got %d: %s", w.Code, w.Body.String())
	}
	var resp struct {
		Tunnels []struct {
			State string `json:"state"`
		} `json:"tunnels"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if len(resp.Tunnels) != 1 || resp.Tunnels[0].State != "disconnected" {
		t.Fatalf("expected expired tunnel state=disconnected, got %+v", resp)
	}
}
