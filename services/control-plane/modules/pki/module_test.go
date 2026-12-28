package pki_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/DRAG0NM/Intermind/services/control-plane/kernel"
	"github.com/DRAG0NM/Intermind/services/control-plane/modules/pki"
	"github.com/DRAG0NM/Intermind/services/control-plane/pkg/contracts"
	"github.com/gin-gonic/gin"
)

func TestPKIModuleRoutesCapabilitiesAndIssueSVID(t *testing.T) {
	gin.SetMode(gin.TestMode)
	secret := []byte("pki-module-test-secret-32-bytes!")
	ws := contracts.WorkspaceID("ws_pki_mod")

	reg := kernel.NewCapabilityRegistry(kernel.NewRoleWorkspaceAuthorizer())
	mod, err := pki.New("intermind.local", reg)
	if err != nil {
		t.Fatalf("pki.New failed: %v", err)
	}
	if mod.TrustDomain() != "intermind.local" {
		t.Fatalf("unexpected trust domain: %q", mod.TrustDomain())
	}
	if mod.RootPool() == nil {
		t.Fatal("expected non-nil root cert pool")
	}

	if err := mod.RegisterCapabilities(); err != nil {
		t.Fatalf("RegisterCapabilities failed: %v", err)
	}
	if _, ok := reg.Get(pki.GetTrustBundleCapability); !ok {
		t.Fatalf("expected capability %q to be registered", pki.GetTrustBundleCapability)
	}

	// IssueSVID helper directly.
	tlsCert, leaf, err := mod.IssueSVID(ws, "agent-01", 30*time.Minute, []string{"agent-01.local"}, []net.IP{net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Fatalf("IssueSVID failed: %v", err)
	}
	if len(tlsCert.Certificate) == 0 || leaf == nil {
		t.Fatal("expected issued certificate and parsed leaf")
	}

	router := gin.New()
	router.Use(kernel.WorkspaceActorMiddleware(secret, true))
	mod.RegisterRoutes(router)

	adminTok, err := kernel.MintSignedToken(secret, kernel.SignedTokenClaims{
		WorkspaceID: ws,
		ActorID:     "pki-admin",
		Roles:       []string{"admin"},
		Exp:         time.Now().UTC().Add(5 * time.Minute).Unix(),
	})
	if err != nil {
		t.Fatal(err)
	}
	doReq := func(method, path, body string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		req := httptest.NewRequest(method, path, bytes.NewBufferString(body))
		req.Header.Set(kernel.HeaderAuthorization, "Bearer "+adminTok)
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		router.ServeHTTP(w, req)
		return w
	}

	// GET CA bundle.
	w := doReq(http.MethodGet, "/api/v1/pki/ca.pem", "")
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "BEGIN CERTIFICATE") {
		t.Fatalf("expected 200 PEM CA bundle, got %d: %s", w.Code, w.Body.String())
	}

	// POST issue SVID.
	w = doReq(http.MethodPost, "/api/v1/pki/svids", `{"agent_id":"edge-01","ttl_seconds":600,"ips":["127.0.0.1"]}`)
	if w.Code != http.StatusCreated {
		t.Fatalf("expected 201 on POST /api/v1/pki/svids, got %d: %s", w.Code, w.Body.String())
	}
	var svidResp struct {
		SPIFFEID string `json:"spiffe_id"`
		CertPEM  string `json:"cert_pem"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &svidResp); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(svidResp.SPIFFEID, "spiffe://intermind.local/") || !strings.Contains(svidResp.CertPEM, "BEGIN CERTIFICATE") {
		t.Fatalf("unexpected SVID response: %+v", svidResp)
	}

	// Cross-workspace SVID request is forbidden.
	w = doReq(http.MethodPost, "/api/v1/pki/svids", `{"workspace_id":"ws_other","agent_id":"edge-01"}`)
	if w.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for cross-workspace SVID request, got %d: %s", w.Code, w.Body.String())
	}

	// Invoke trust bundle capability.
	actor := contracts.ActorContext{WorkspaceID: ws, ActorID: "pki-admin", Roles: []string{"viewer"}}
	res, err := reg.Invoke(context.Background(), actor, kernel.InvokeRequest{
		WorkspaceID:   ws,
		Capability:    pki.GetTrustBundleCapability,
		ArgumentsJSON: `{}`,
	})
	if err != nil || res.Status != "ok" {
		t.Fatalf("pki.get_trust_bundle invoke failed: res=%+v err=%v", res, err)
	}
}
