package http_test

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/DRAG0NM/Intermind/services/control-plane/kernel"
	"github.com/DRAG0NM/Intermind/services/control-plane/modules/console/internal/app"
	consolehttp "github.com/DRAG0NM/Intermind/services/control-plane/modules/console/internal/http"
	"github.com/DRAG0NM/Intermind/services/control-plane/pkg/contracts"
	"github.com/gin-gonic/gin"
)

func setupConsoleRouter(t *testing.T) (*gin.Engine, []byte) {
	t.Helper()
	gin.SetMode(gin.TestMode)
	secret := []byte("console-http-test-secret-32bytes")
	svc := app.NewService(nil).WithChainKey([]byte("console-test-hmac-chain-key-32by"))
	h := consolehttp.NewHandler(svc)
	r := gin.New()
	r.Use(kernel.WorkspaceActorMiddleware(secret, true))
	r.POST("/api/v1/console/sessions", h.CreateSession)
	r.GET("/api/v1/console/sessions", h.ListSessions)
	r.GET("/api/v1/console/sessions/:id", h.GetSession)
	r.POST("/api/v1/console/sessions/:id/exec", h.ExecuteCommand)
	r.POST("/api/v1/console/sessions/:id/close", h.CloseSession)
	r.GET("/api/v1/console/sessions/:id/verify", h.VerifyIntegrity)
	return r, secret
}

func mintConsoleToken(t *testing.T, secret []byte, ws, actor string) string {
	t.Helper()
	tok, err := kernel.MintSignedToken(secret, kernel.SignedTokenClaims{
		WorkspaceID: contracts.WorkspaceID(ws),
		ActorID:     actor,
		Roles:       []string{"operator"},
		Exp:         time.Now().UTC().Add(5 * time.Minute).Unix(),
	})
	if err != nil {
		t.Fatalf("MintSignedToken failed: %v", err)
	}
	return tok
}

func doConsoleJSON(r *gin.Engine, tok, method, path, body string) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	req := httptest.NewRequest(method, path, bytes.NewBufferString(body))
	if tok != "" {
		req.Header.Set(kernel.HeaderAuthorization, "Bearer "+tok)
	}
	req.Header.Set("Content-Type", "application/json")
	r.ServeHTTP(w, req)
	return w
}

func TestConsoleHandlerSessionLifecycleAndGuard(t *testing.T) {
	r, secret := setupConsoleRouter(t)
	tok := mintConsoleToken(t, secret, "ws_console_01", "alice")

	// Create session ignores client-supplied actor_id.
	w := doConsoleJSON(r, tok, http.MethodPost, "/api/v1/console/sessions", `{
		"target_urn": "urn:host:prod/node/web-01",
		"kind": "ssh_readonly",
		"actor_id": "spoofed-admin"
	}`)
	if w.Code != http.StatusCreated {
		t.Fatalf("expected 201 create session, got %d: %s", w.Code, w.Body.String())
	}
	var sess struct {
		ID        string `json:"id"`
		ActorID   string `json:"actor_id"`
		Status    string `json:"status"`
		ReadOnly  bool   `json:"read_only"`
		Workspace string `json:"workspace_id"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &sess); err != nil {
		t.Fatalf("decode create session: %v", err)
	}
	if sess.ID == "" || sess.ActorID != "alice" || sess.Status != "active" || !sess.ReadOnly || sess.Workspace != "ws_console_01" {
		t.Fatalf("unexpected session DTO: %+v", sess)
	}

	// List & Get session.
	w = doConsoleJSON(r, tok, http.MethodGet, "/api/v1/console/sessions", "")
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200 list sessions, got %d: %s", w.Code, w.Body.String())
	}
	var listResp struct {
		Count int `json:"count"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &listResp); err != nil || listResp.Count != 1 {
		t.Fatalf("expected count=1, got count=%d err=%v body=%s", listResp.Count, err, w.Body.String())
	}

	w = doConsoleJSON(r, tok, http.MethodGet, "/api/v1/console/sessions/"+sess.ID, "")
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200 get session, got %d: %s", w.Code, w.Body.String())
	}

	// Allowed read-only command.
	w = doConsoleJSON(r, tok, http.MethodPost, "/api/v1/console/sessions/"+sess.ID+"/exec", `{"command":"ps aux"}`)
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200 allowed exec, got %d: %s", w.Code, w.Body.String())
	}
	var execResp struct {
		Simulated      bool   `json:"simulated"`
		TranscriptHash string `json:"transcript_hash"`
		EntryCount     int    `json:"entry_count"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &execResp); err != nil {
		t.Fatal(err)
	}
	if !execResp.Simulated || execResp.TranscriptHash == "" || execResp.EntryCount != 2 {
		t.Fatalf("unexpected exec response: %+v", execResp)
	}

	// Blocked mutating command -> 403.
	w = doConsoleJSON(r, tok, http.MethodPost, "/api/v1/console/sessions/"+sess.ID+"/exec", `{"command":"rm -rf /tmp/foo"}`)
	if w.Code != http.StatusForbidden {
		t.Fatalf("expected 403 blocked command, got %d: %s", w.Code, w.Body.String())
	}
	var blockedResp struct {
		ErrorCode      string `json:"error_code"`
		TranscriptHash string `json:"transcript_hash"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &blockedResp); err != nil {
		t.Fatal(err)
	}
	if blockedResp.ErrorCode != "CONSOLE_COMMAND_BLOCKED" || blockedResp.TranscriptHash == "" {
		t.Fatalf("unexpected blocked response: %+v", blockedResp)
	}

	// Oversized command -> 413.
	bigCmd, _ := json.Marshal(map[string]string{"command": strings.Repeat("a", app.MaxCommandBytes+1)})
	w = doConsoleJSON(r, tok, http.MethodPost, "/api/v1/console/sessions/"+sess.ID+"/exec", string(bigCmd))
	if w.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413 oversized command, got %d: %s", w.Code, w.Body.String())
	}

	// Verify transcript integrity -> 200 valid=true.
	w = doConsoleJSON(r, tok, http.MethodGet, "/api/v1/console/sessions/"+sess.ID+"/verify", "")
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200 verify integrity, got %d: %s", w.Code, w.Body.String())
	}
	var verifyResp struct {
		Valid      bool `json:"valid"`
		EntryCount int  `json:"entry_count"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &verifyResp); err != nil {
		t.Fatal(err)
	}
	if !verifyResp.Valid || verifyResp.EntryCount != 3 {
		t.Fatalf("expected valid=true entry_count=3, got %+v", verifyResp)
	}

	// Close session -> 200, subsequent exec -> 409 conflict.
	w = doConsoleJSON(r, tok, http.MethodPost, "/api/v1/console/sessions/"+sess.ID+"/close", "")
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200 close session, got %d: %s", w.Code, w.Body.String())
	}
	w = doConsoleJSON(r, tok, http.MethodPost, "/api/v1/console/sessions/"+sess.ID+"/exec", `{"command":"ps aux"}`)
	if w.Code != http.StatusConflict {
		t.Fatalf("expected 409 exec on closed session, got %d: %s", w.Code, w.Body.String())
	}
}

func TestConsoleHandlerErrorsAndWorkspaceIsolation(t *testing.T) {
	r, secret := setupConsoleRouter(t)
	tokA := mintConsoleToken(t, secret, "ws_console_a", "alice")
	tokB := mintConsoleToken(t, secret, "ws_console_b", "bob")

	// Unauthenticated direct handler call -> 401.
	bare := gin.New()
	bare.POST("/api/v1/console/sessions", consolehttp.NewHandler(app.NewService(nil)).CreateSession)
	w := doConsoleJSON(bare, "", http.MethodPost, "/api/v1/console/sessions", `{"target_urn":"urn:host:a","kind":"ssh_readonly"}`)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without actor context, got %d: %s", w.Code, w.Body.String())
	}

	// Invalid JSON -> 400.
	w = doConsoleJSON(r, tokA, http.MethodPost, "/api/v1/console/sessions", `{bad-json`)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 invalid JSON on create, got %d: %s", w.Code, w.Body.String())
	}
	w = doConsoleJSON(r, tokA, http.MethodPost, "/api/v1/console/sessions/missing/exec", `{bad-json`)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 invalid JSON on exec, got %d: %s", w.Code, w.Body.String())
	}

	// Invalid session kind / URN -> 400.
	w = doConsoleJSON(r, tokA, http.MethodPost, "/api/v1/console/sessions", `{"target_urn":"not-a-urn","kind":"ssh_readonly"}`)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 invalid URN, got %d: %s", w.Code, w.Body.String())
	}
	w = doConsoleJSON(r, tokA, http.MethodPost, "/api/v1/console/sessions", `{"target_urn":"urn:host:a","kind":"root_shell"}`)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 invalid kind, got %d: %s", w.Code, w.Body.String())
	}

	// Missing session -> 404 across endpoints.
	for _, tc := range []struct{ method, path, body string }{
		{http.MethodGet, "/api/v1/console/sessions/nonexistent", ""},
		{http.MethodPost, "/api/v1/console/sessions/nonexistent/exec", `{"command":"ps"}`},
		{http.MethodPost, "/api/v1/console/sessions/nonexistent/close", ""},
		{http.MethodGet, "/api/v1/console/sessions/nonexistent/verify", ""},
	} {
		w = doConsoleJSON(r, tokA, tc.method, tc.path, tc.body)
		if w.Code != http.StatusNotFound {
			t.Fatalf("expected 404 for %s %s, got %d: %s", tc.method, tc.path, w.Code, w.Body.String())
		}
	}

	// Workspace isolation: create in wsA, verify wsB gets 404 and empty list.
	w = doConsoleJSON(r, tokA, http.MethodPost, "/api/v1/console/sessions", `{"target_urn":"urn:host:iso/node/1","kind":"sql_workbench"}`)
	if w.Code != http.StatusCreated {
		t.Fatalf("setup create failed: %d %s", w.Code, w.Body.String())
	}
	var created struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &created); err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct{ method, path, body string }{
		{http.MethodGet, "/api/v1/console/sessions/" + created.ID, ""},
		{http.MethodPost, "/api/v1/console/sessions/" + created.ID + "/exec", `{"command":"SELECT 1"}`},
		{http.MethodPost, "/api/v1/console/sessions/" + created.ID + "/close", ""},
		{http.MethodGet, "/api/v1/console/sessions/" + created.ID + "/verify", ""},
	} {
		w = doConsoleJSON(r, tokB, tc.method, tc.path, tc.body)
		if w.Code != http.StatusNotFound {
			t.Fatalf("expected 404 cross-workspace %s %s, got %d: %s", tc.method, tc.path, w.Code, w.Body.String())
		}
	}

	w = doConsoleJSON(r, tokB, http.MethodGet, "/api/v1/console/sessions", "")
	var listB struct {
		Count int `json:"count"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &listB); err != nil || listB.Count != 0 {
		t.Fatalf("expected wsB empty list, got count=%d err=%v", listB.Count, err)
	}
}
