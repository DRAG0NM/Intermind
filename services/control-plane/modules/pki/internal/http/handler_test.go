package http_test

import (
	"bytes"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/DRAG0NM/Intermind/services/control-plane/kernel"
	"github.com/DRAG0NM/Intermind/services/control-plane/modules/pki/internal/app"
	"github.com/DRAG0NM/Intermind/services/control-plane/modules/pki/internal/domain"
	pkihttp "github.com/DRAG0NM/Intermind/services/control-plane/modules/pki/internal/http"
	"github.com/DRAG0NM/Intermind/services/control-plane/pkg/contracts"
	"github.com/gin-gonic/gin"
)

func setupPKIRouter(t *testing.T) (*gin.Engine, *app.Service, []byte) {
	t.Helper()
	gin.SetMode(gin.TestMode)
	secret := []byte("pki-http-test-auth-secret-32byte")
	svc, err := app.NewService(domain.DefaultTrustDomain)
	if err != nil {
		t.Fatalf("app.NewService failed: %v", err)
	}
	h := pkihttp.NewHandler(svc)
	r := gin.New()
	r.Use(kernel.WorkspaceActorMiddleware(secret, true), kernel.RequireRoles("admin"))
	r.POST("/api/v1/pki/svids", h.IssueSVID)
	return r, svc, secret
}

func mintAdminToken(t *testing.T, secret []byte, ws string) string {
	t.Helper()
	tok, err := kernel.MintSignedToken(secret, kernel.SignedTokenClaims{
		WorkspaceID: contractsWorkspaceID(ws),
		ActorID:     "pki-admin",
		Roles:       []string{"admin"},
		Exp:         time.Now().UTC().Add(5 * time.Minute).Unix(),
	})
	if err != nil {
		t.Fatalf("MintSignedToken failed: %v", err)
	}
	return tok
}

func contractsWorkspaceID(ws string) contracts.WorkspaceID {
	return contracts.WorkspaceID(ws)
}

func TestIssueSVIDHTTPValidAndRoundTrip(t *testing.T) {
	r, svc, secret := setupPKIRouter(t)
	tok := mintAdminToken(t, secret, "ws_alpha_01")

	// Omitted ttl_seconds defaults to 1h.
	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/api/v1/pki/svids", bytes.NewBufferString(`{
		"agent_id": "agent-web-01",
		"dns_names": ["agent-web-01.internal.example"],
		"ips": ["10.1.2.3"]
	}`))
	req.Header.Set(kernel.HeaderAuthorization, "Bearer "+tok)
	req.Header.Set("Content-Type", "application/json")
	r.ServeHTTP(w, req)
	if w.Code != http.StatusCreated {
		t.Fatalf("expected 201, got %d: %s", w.Code, w.Body.String())
	}

	var resp struct {
		SPIFFEID  string `json:"spiffe_id"`
		CertPEM   string `json:"cert_pem"`
		ExpiresAt string `json:"expires_at"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if resp.SPIFFEID != "spiffe://intermind.local/ns/ws_alpha_01/sa/agent-web-01" {
		t.Fatalf("unexpected spiffe_id: %q", resp.SPIFFEID)
	}
	block, _ := pem.Decode([]byte(resp.CertPEM))
	if block == nil {
		t.Fatalf("expected PEM cert block, got %q", resp.CertPEM)
	}
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatalf("parse returned cert: %v", err)
	}
	id, err := svc.VerifySVID(leaf)
	if err != nil {
		t.Fatalf("VerifySVID round-trip failed: %v", err)
	}
	if id.WorkspaceID != "ws_alpha_01" || id.AgentID != "agent-web-01" {
		t.Fatalf("unexpected verified SPIFFE ID: %+v", id)
	}
	// Default TTL should be ~1h.
	remaining := time.Until(leaf.NotAfter)
	if remaining < 55*time.Minute || remaining > 65*time.Minute {
		t.Fatalf("expected default ~1h TTL, got remaining=%s", remaining)
	}

	// Matching workspace_id in body is allowed.
	w = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/api/v1/pki/svids", bytes.NewBufferString(`{
		"workspace_id": "ws_alpha_01",
		"agent_id": "agent-web-02",
		"ttl_seconds": 86400
	}`))
	req.Header.Set(kernel.HeaderAuthorization, "Bearer "+tok)
	req.Header.Set("Content-Type", "application/json")
	r.ServeHTTP(w, req)
	if w.Code != http.StatusCreated {
		t.Fatalf("expected 201 for matching workspace_id and 24h TTL, got %d: %s", w.Code, w.Body.String())
	}
}

func TestIssueSVIDHTTPWorkspaceIsolation(t *testing.T) {
	r, _, secret := setupPKIRouter(t)
	tok := mintAdminToken(t, secret, "ws_alpha_01")

	for _, body := range []string{
		`{"workspace_id":"ws_beta_99","agent_id":"agent-forged"}`,
		`{"workspace_id":"00000000-0000-0000-0000-000000000000","agent_id":"gateway-server"}`,
		`{"workspace_id":" ws_alpha_01 ","agent_id":"agent-ws-space"}`,
		`{"workspace_id":"   ","agent_id":"agent-blank"}`,
	} {
		w := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/api/v1/pki/svids", bytes.NewBufferString(body))
		req.Header.Set(kernel.HeaderAuthorization, "Bearer "+tok)
		req.Header.Set("Content-Type", "application/json")
		r.ServeHTTP(w, req)
		if w.Code != http.StatusForbidden {
			t.Fatalf("expected 403 for cross-workspace body %s, got %d: %s", body, w.Code, w.Body.String())
		}
	}

	// Missing workspace context returns 401 fail-closed.
	svc, err := app.NewService(domain.DefaultTrustDomain)
	if err != nil {
		t.Fatal(err)
	}
	unauthed := gin.New()
	unauthed.POST("/api/v1/pki/svids", pkihttp.NewHandler(svc).IssueSVID)
	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/api/v1/pki/svids", bytes.NewBufferString(`{"agent_id":"agent-1"}`))
	req.Header.Set("Content-Type", "application/json")
	unauthed.ServeHTTP(w, req)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 when workspace missing from gin context, got %d: %s", w.Code, w.Body.String())
	}
}

func TestIssueSVIDHTTPRejectsBadTTLAndSANs(t *testing.T) {
	r, _, secret := setupPKIRouter(t)
	tok := mintAdminToken(t, secret, "ws_alpha_01")

	excessiveDNS := make([]string, domain.MaxSVIDSANCount+1)
	for i := range excessiveDNS {
		excessiveDNS[i] = fmt.Sprintf("svc-%d.internal.example", i)
	}
	excessiveDNSJSON, _ := json.Marshal(excessiveDNS)

	excessiveIPs := make([]string, domain.MaxSVIDSANCount+1)
	for i := range excessiveIPs {
		excessiveIPs[i] = fmt.Sprintf("10.0.0.%d", i+1)
	}
	excessiveIPsJSON, _ := json.Marshal(excessiveIPs)

	cases := []struct {
		name string
		body string
	}{
		{"ttl_zero", `{"agent_id":"agent-1","ttl_seconds":0}`},
		{"ttl_negative", `{"agent_id":"agent-1","ttl_seconds":-60}`},
		{"ttl_over_24h", `{"agent_id":"agent-1","ttl_seconds":86401}`},
		{"ttl_100_years", `{"agent_id":"agent-1","ttl_seconds":3153600000}`},
		{"ttl_int64_overflow", `{"agent_id":"agent-1","ttl_seconds":9223372036854775807}`},
		{"wildcard_dns", `{"agent_id":"agent-1","dns_names":["*.example.com"]}`},
		{"crlf_dns", `{"agent_id":"agent-1","dns_names":["ok.example.com\r\nX-Evil:1"]}`},
		{"overlong_dns", fmt.Sprintf(`{"agent_id":"agent-1","dns_names":[%q]}`, strings.Repeat("a.", 127)+"com")},
		{"excessive_dns", fmt.Sprintf(`{"agent_id":"agent-1","dns_names":%s}`, excessiveDNSJSON)},
		{"excessive_ips", fmt.Sprintf(`{"agent_id":"agent-1","ips":%s}`, excessiveIPsJSON)},
		{"invalid_ip", `{"agent_id":"agent-1","ips":["not-an-ip"]}`},
		{"agent_path_traversal", `{"agent_id":"agent/../../evil"}`},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			w := httptest.NewRecorder()
			req := httptest.NewRequest(http.MethodPost, "/api/v1/pki/svids", bytes.NewBufferString(tc.body))
			req.Header.Set(kernel.HeaderAuthorization, "Bearer "+tok)
			req.Header.Set("Content-Type", "application/json")
			r.ServeHTTP(w, req)
			if w.Code != http.StatusBadRequest {
				t.Fatalf("expected 400 for %s, got %d: %s", tc.name, w.Code, w.Body.String())
			}
		})
	}
}
