package gateway_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/DRAG0NM/Intermind/services/control-plane/kernel"
	"github.com/DRAG0NM/Intermind/services/control-plane/modules/gateway"
	"github.com/DRAG0NM/Intermind/services/control-plane/pkg/contracts"
	"github.com/gin-gonic/gin"
)

type stubCloser struct {
	closed atomic.Int32
}

func (s *stubCloser) Close() error {
	s.closed.Add(1)
	return nil
}

func selfSignedServerCert(t *testing.T) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "gateway-test"},
		NotBefore:             time.Now().UTC().Add(-time.Hour),
		NotAfter:              time.Now().UTC().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	return tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  key,
		Leaf:        cert,
	}, pool
}

func TestGatewayModuleRoutesCapabilitiesAndRevocation(t *testing.T) {
	gin.SetMode(gin.TestMode)
	secret := []byte("gateway-module-secret-32-bytes!!")
	ws := contracts.WorkspaceID("ws_gw_mod")
	serverCert, rootPool := selfSignedServerCert(t)

	reg := kernel.NewCapabilityRegistry(kernel.NewRoleWorkspaceAuthorizer())
	mod := gateway.New(nil, reg, rootPool, "intermind.local")
	if mod == nil {
		t.Fatal("expected non-nil gateway module")
	}
	if err := mod.RegisterCapabilities(); err != nil {
		t.Fatalf("RegisterCapabilities failed: %v", err)
	}
	if _, ok := reg.Get(gateway.ListTunnelsCapability); !ok {
		t.Fatalf("expected capability %q to be registered", gateway.ListTunnelsCapability)
	}

	router := gin.New()
	router.Use(kernel.WorkspaceActorMiddleware(secret, true))
	mod.RegisterRoutes(router)

	tok, err := kernel.MintSignedToken(secret, kernel.SignedTokenClaims{
		WorkspaceID: ws,
		ActorID:     "ops-admin",
		Roles:       []string{"operator"},
		Exp:         time.Now().UTC().Add(5 * time.Minute).Unix(),
	})
	if err != nil {
		t.Fatal(err)
	}
	doReq := func(method, path string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		req := httptest.NewRequest(method, path, nil)
		req.Header.Set(kernel.HeaderAuthorization, "Bearer "+tok)
		router.ServeHTTP(w, req)
		return w
	}

	// List tunnels starts empty.
	w := doReq(http.MethodGet, "/api/v1/gateway/tunnels")
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200 on GET tunnels, got %d: %s", w.Code, w.Body.String())
	}
	var listResp struct {
		Count int `json:"count"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &listResp); err != nil {
		t.Fatal(err)
	}
	if listResp.Count != 0 {
		t.Fatalf("expected 0 tunnels initially, got %d", listResp.Count)
	}

	// Revoking unknown tunnel ID returns 404.
	w = doReq(http.MethodPost, "/api/v1/gateway/tunnels/missing-id/revoke")
	if w.Code != http.StatusNotFound {
		t.Fatalf("expected 404 revoking unknown tunnel, got %d: %s", w.Code, w.Body.String())
	}

	// Active connection registration + unregistration + RevokeAgent.
	c1 := &stubCloser{}
	c2 := &stubCloser{}
	mod.RegisterActiveConn(ws, "edge-1", c1)
	mod.UnregisterActiveConn(ws, "edge-1", c1)
	mod.RegisterActiveConn(ws, "edge-2", c2)

	revoked, err := mod.RevokeAgent(context.Background(), ws, "edge-2")
	if err != nil {
		t.Fatalf("RevokeAgent failed: %v", err)
	}
	if revoked != 1 {
		t.Fatalf("expected 1 active connection closed, got %d", revoked)
	}
	if c1.closed.Load() != 0 {
		t.Fatalf("expected unregistered conn c1 not closed, got %d", c1.closed.Load())
	}
	if c2.closed.Load() != 1 {
		t.Fatalf("expected active conn c2 closed once, got %d", c2.closed.Load())
	}

	// Invoke capability.
	actor := contracts.ActorContext{WorkspaceID: ws, ActorID: "ops-admin", Roles: []string{"viewer"}}
	res, err := reg.Invoke(context.Background(), actor, kernel.InvokeRequest{
		WorkspaceID:   ws,
		Capability:    gateway.ListTunnelsCapability,
		ArgumentsJSON: `{}`,
	})
	if err != nil || res.Status != "ok" {
		t.Fatalf("gateway.list_tunnels invoke failed: res=%+v err=%v", res, err)
	}

	// StartYamux binds an ephemeral loopback port and shuts down cleanly via context cancel.
	ctx, cancel := context.WithCancel(context.Background())
	ln, err := mod.StartYamux(ctx, "127.0.0.1:0", serverCert, nil)
	if err != nil {
		cancel()
		t.Fatalf("StartYamux failed: %v", err)
	}
	if ln.Addr() == nil {
		cancel()
		t.Fatal("expected non-nil Yamux listener address")
	}
	cancel()
	if err := ln.Close(); err != nil {
		// Closing an already context-cancelled listener is tolerated; just verify no panic.
		t.Logf("listener Close after cancel returned: %v", err)
	}
}
