package http_test

import (
	"bytes"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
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
	r.POST("/api/v1/pki/svids/revoke", h.RevokeSVID)
	return r, svc, secret
}

func mintRoleToken(t *testing.T, secret []byte, ws, role string) string {
	t.Helper()
	tok, err := kernel.MintSignedToken(secret, kernel.SignedTokenClaims{
		WorkspaceID: contractsWorkspaceID(ws),
		ActorID:     "pki-" + role,
		Roles:       []string{role},
		Exp:         time.Now().UTC().Add(5 * time.Minute).Unix(),
	})
	if err != nil {
		t.Fatalf("MintSignedToken failed: %v", err)
	}
	return tok
}

func mintAdminToken(t *testing.T, secret []byte, ws string) string {
	t.Helper()
	return mintRoleToken(t, secret, ws, "admin")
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

func TestRevokeSVIDHTTPLifecycleIsolationAndValidation(t *testing.T) {
	r, svc, secret := setupPKIRouter(t)
	alphaAdmin := mintAdminToken(t, secret, "ws_alpha_01")
	betaAdmin := mintAdminToken(t, secret, "ws_beta_02")
	alphaViewer := mintRoleToken(t, secret, "ws_alpha_01", "viewer")
	alphaOperator := mintRoleToken(t, secret, "ws_alpha_01", "operator")

	// 1. Issue SVID for ws_alpha_01 and verify it succeeds.
	issueW := httptest.NewRecorder()
	issueReq := httptest.NewRequest(http.MethodPost, "/api/v1/pki/svids", bytes.NewBufferString(`{"agent_id":"agent-rev-01"}`))
	issueReq.Header.Set(kernel.HeaderAuthorization, "Bearer "+alphaAdmin)
	issueReq.Header.Set("Content-Type", "application/json")
	r.ServeHTTP(issueW, issueReq)
	if issueW.Code != http.StatusCreated {
		t.Fatalf("expected 201 issuing svid, got %d: %s", issueW.Code, issueW.Body.String())
	}
	var issued struct {
		CertPEM string `json:"cert_pem"`
	}
	if err := json.Unmarshal(issueW.Body.Bytes(), &issued); err != nil {
		t.Fatalf("decode issued response: %v", err)
	}
	block, _ := pem.Decode([]byte(issued.CertPEM))
	if block == nil {
		t.Fatalf("expected PEM cert block, got %q", issued.CertPEM)
	}
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatalf("parse cert: %v", err)
	}
	if _, err := svc.VerifySVID(leaf); err != nil {
		t.Fatalf("expected fresh SVID to verify, got %v", err)
	}
	serial := leaf.SerialNumber.String()
	revokeBody := fmt.Sprintf(`{"serial":%q}`, serial)

	// 2. Viewer and operator tokens are denied with 403.
	for name, tok := range map[string]string{
		"viewer":   alphaViewer,
		"operator": alphaOperator,
	} {
		w := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/api/v1/pki/svids/revoke", bytes.NewBufferString(revokeBody))
		req.Header.Set(kernel.HeaderAuthorization, "Bearer "+tok)
		req.Header.Set("Content-Type", "application/json")
		r.ServeHTTP(w, req)
		if w.Code != http.StatusForbidden {
			t.Fatalf("expected 403 for %s revoke, got %d: %s", name, w.Code, w.Body.String())
		}
	}

	// 3. Cross-workspace revoke is denied with 403 and leaves SVID valid.
	crossW := httptest.NewRecorder()
	crossReq := httptest.NewRequest(http.MethodPost, "/api/v1/pki/svids/revoke", bytes.NewBufferString(revokeBody))
	crossReq.Header.Set(kernel.HeaderAuthorization, "Bearer "+betaAdmin)
	crossReq.Header.Set("Content-Type", "application/json")
	r.ServeHTTP(crossW, crossReq)
	if crossW.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for cross-workspace revoke, got %d: %s", crossW.Code, crossW.Body.String())
	}
	if _, err := svc.VerifySVID(leaf); err != nil {
		t.Fatalf("cross-workspace revoke should not invalidate SVID, got %v", err)
	}

	// 4. Malformed JSON, unknown fields, trailing payload, empty/invalid serial return 400.
	badCases := []struct {
		name string
		body string
	}{
		{"malformed_json", `{not-valid`},
		{"array_json", `[]`},
		{"empty_body", ``},
		{"unknown_field", fmt.Sprintf(`{"serial":%q,"extra":true}`, serial)},
		{"trailing_garbage", fmt.Sprintf(`{"serial":%q}{"serial":"extra"}`, serial)},
		{"missing_serial", `{}`},
		{"empty_serial", `{"serial":""}`},
		{"whitespace_serial", `{"serial":"  12345  "}`},
		{"control_char_serial", `{"serial":"123\n45"}`},
	}
	for _, tc := range badCases {
		t.Run(tc.name, func(t *testing.T) {
			w := httptest.NewRecorder()
			req := httptest.NewRequest(http.MethodPost, "/api/v1/pki/svids/revoke", bytes.NewBufferString(tc.body))
			req.Header.Set(kernel.HeaderAuthorization, "Bearer "+alphaAdmin)
			req.Header.Set("Content-Type", "application/json")
			r.ServeHTTP(w, req)
			if w.Code != http.StatusBadRequest {
				t.Fatalf("expected 400 for %s, got %d: %s", tc.name, w.Code, w.Body.String())
			}
		})
	}

	// 5. Missing workspace context fails closed with 401.
	unauthed := gin.New()
	unauthed.POST("/api/v1/pki/svids/revoke", pkihttp.NewHandler(svc).RevokeSVID)
	unauthW := httptest.NewRecorder()
	unauthReq := httptest.NewRequest(http.MethodPost, "/api/v1/pki/svids/revoke", bytes.NewBufferString(revokeBody))
	unauthReq.Header.Set("Content-Type", "application/json")
	unauthed.ServeHTTP(unauthW, unauthReq)
	if unauthW.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without workspace context, got %d: %s", unauthW.Code, unauthW.Body.String())
	}

	// 6. Owner admin revokes SVID -> 200 {"revoked": true, "serial": "..."}, repeat is idempotent.
	for attempt := 1; attempt <= 2; attempt++ {
		revW := httptest.NewRecorder()
		revReq := httptest.NewRequest(http.MethodPost, "/api/v1/pki/svids/revoke", bytes.NewBufferString(revokeBody))
		revReq.Header.Set(kernel.HeaderAuthorization, "Bearer "+alphaAdmin)
		revReq.Header.Set("Content-Type", "application/json")
		r.ServeHTTP(revW, revReq)
		if revW.Code != http.StatusOK {
			t.Fatalf("attempt %d: expected 200 revoking svid, got %d: %s", attempt, revW.Code, revW.Body.String())
		}
		var revResp struct {
			Revoked bool   `json:"revoked"`
			Serial  string `json:"serial"`
		}
		if err := json.Unmarshal(revW.Body.Bytes(), &revResp); err != nil {
			t.Fatalf("decode revoke response: %v", err)
		}
		if !revResp.Revoked || revResp.Serial != serial {
			t.Fatalf("unexpected revoke response: %+v (want revoked=true serial=%q)", revResp, serial)
		}
	}

	// 7. Verify now returns ErrSVIDRevoked.
	if _, err := svc.VerifySVID(leaf); !errors.Is(err, app.ErrSVIDRevoked) {
		t.Fatalf("expected ErrSVIDRevoked after HTTP revoke, got %v", err)
	}
}
