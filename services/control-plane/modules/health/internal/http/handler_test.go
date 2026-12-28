package http_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/DRAG0NM/Intermind/services/control-plane/kernel"
	"github.com/DRAG0NM/Intermind/services/control-plane/modules/health/internal/app"
	"github.com/DRAG0NM/Intermind/services/control-plane/modules/health/internal/domain"
	healthhttp "github.com/DRAG0NM/Intermind/services/control-plane/modules/health/internal/http"
	"github.com/DRAG0NM/Intermind/services/control-plane/pkg/contracts"
	"github.com/gin-gonic/gin"
)

type stubProbeRepo struct {
	lastWS contracts.WorkspaceID
	probe  domain.Probe
	err    error
}

func (s *stubProbeRepo) Ping(_ context.Context, ws contracts.WorkspaceID) (domain.Probe, error) {
	s.lastWS = ws
	if s.err != nil {
		return domain.Probe{}, s.err
	}
	p := s.probe
	p.WorkspaceID = ws
	return p, nil
}

func (s *stubProbeRepo) BatchGet(_ context.Context, _ contracts.WorkspaceID, _ []string) ([]domain.Probe, error) {
	return nil, nil
}

func mintHealthToken(t *testing.T, secret []byte, ws string) string {
	t.Helper()
	tok, err := kernel.MintSignedToken(secret, kernel.SignedTokenClaims{
		WorkspaceID: contracts.WorkspaceID(ws),
		ActorID:     "health-probe",
		Roles:       []string{"viewer"},
		Exp:         time.Now().UTC().Add(5 * time.Minute).Unix(),
	})
	if err != nil {
		t.Fatalf("MintSignedToken failed: %v", err)
	}
	return tok
}

func TestHealthHandlerHealthzAndCapabilities(t *testing.T) {
	gin.SetMode(gin.TestMode)
	secret := []byte("health-http-test-secret-32-bytes")
	reg := kernel.NewCapabilityRegistry(nil)
	if err := reg.Register(contracts.CapabilityManifest{
		Capability:  "health.ping",
		Version:     "v1",
		Description: "Health probe capability",
		RiskLevel:   contracts.RiskRead,
	}, func(_ context.Context, _ contracts.ActorContext, _ kernel.InvokeRequest) (kernel.InvokeResponse, error) {
		return kernel.InvokeResponse{Status: "ok"}, nil
	}); err != nil {
		t.Fatalf("Register capability failed: %v", err)
	}

	svc := app.NewService(nil)
	h := healthhttp.NewHandler(svc, reg)
	r := gin.New()
	r.Use(kernel.WorkspaceActorMiddleware(secret, true))
	r.GET("/healthz", h.Healthz)
	r.GET("/api/v1/capabilities", h.ListCapabilities)

	tok := mintHealthToken(t, secret, "ws_health_01")
	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	req.Header.Set(kernel.HeaderAuthorization, "Bearer "+tok)
	r.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200 /healthz, got %d: %s", w.Code, w.Body.String())
	}
	var resp struct {
		Status      string `json:"status"`
		Component   string `json:"component"`
		WorkspaceID string `json:"workspace_id"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if resp.Status != "healthy" || resp.Component != "control-plane" || resp.WorkspaceID != "ws_health_01" {
		t.Fatalf("unexpected /healthz response: %+v", resp)
	}

	// Capabilities list.
	w = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/api/v1/capabilities", nil)
	req.Header.Set(kernel.HeaderAuthorization, "Bearer "+tok)
	r.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200 /api/v1/capabilities, got %d: %s", w.Code, w.Body.String())
	}
	var capsResp struct {
		Count        int                            `json:"count"`
		Capabilities []contracts.CapabilityManifest `json:"capabilities"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &capsResp); err != nil {
		t.Fatal(err)
	}
	if capsResp.Count != 1 || capsResp.Capabilities[0].Capability != "health.ping" {
		t.Fatalf("unexpected capabilities response: %+v", capsResp)
	}
}

func TestHealthHandlerDefaultWorkspaceAndFailure(t *testing.T) {
	gin.SetMode(gin.TestMode)
	reg := kernel.NewCapabilityRegistry(nil)

	// Without actor middleware, falls back to DefaultWorkspaceID.
	unauthed := gin.New()
	unauthed.GET("/healthz", healthhttp.NewHandler(app.NewService(nil), reg).Healthz)
	w := httptest.NewRecorder()
	unauthed.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/healthz", nil))
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200 without auth middleware, got %d: %s", w.Code, w.Body.String())
	}
	var resp struct {
		WorkspaceID string `json:"workspace_id"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if resp.WorkspaceID != app.DefaultWorkspaceID.String() {
		t.Fatalf("expected default workspace %q, got %q", app.DefaultWorkspaceID, resp.WorkspaceID)
	}

	// Failing DB pinger -> 503 with redacted DSN.
	failingSvc := app.NewService(nil).WithDBPinger(func(context.Context) error {
		return errors.New("dial failed postgres://cp_role:supersecretpass@127.0.0.1:5432/intermind")
	})
	failRouter := gin.New()
	failRouter.GET("/healthz", healthhttp.NewHandler(failingSvc, reg).Healthz)
	w = httptest.NewRecorder()
	failRouter.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/healthz", nil))
	if w.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 when pinger fails, got %d: %s", w.Code, w.Body.String())
	}
	if strings.Contains(w.Body.String(), "supersecretpass") {
		t.Fatalf("expected 503 health response to redact DSN password, got: %s", w.Body.String())
	}
	if !strings.Contains(w.Body.String(), "[REDACTED]") {
		t.Fatalf("expected [REDACTED] in 503 health message, got: %s", w.Body.String())
	}

	// Workspace-scoped repo receives exact actor workspace ID.
	baseProbe, err := domain.NewProbe("p-1", "ws_health_repo", "postgres", domain.ProbeHealthy, 2, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	repo := &stubProbeRepo{probe: baseProbe}
	secret := []byte("health-repo-test-secret-32-bytes")
	repoRouter := gin.New()
	repoRouter.Use(kernel.WorkspaceActorMiddleware(secret, true))
	repoRouter.GET("/healthz", healthhttp.NewHandler(app.NewService(repo), reg).Healthz)

	tok := mintHealthToken(t, secret, "ws_health_iso")
	w = httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	req.Header.Set(kernel.HeaderAuthorization, "Bearer "+tok)
	repoRouter.ServeHTTP(w, req)
	if w.Code != http.StatusOK || repo.lastWS != "ws_health_iso" {
		t.Fatalf("expected 200 with repo ws=ws_health_iso, got code=%d ws=%q", w.Code, repo.lastWS)
	}
}
