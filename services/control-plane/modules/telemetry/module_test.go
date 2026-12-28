package telemetry_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/DRAG0NM/Intermind/services/control-plane/kernel"
	"github.com/DRAG0NM/Intermind/services/control-plane/modules/telemetry"
	"github.com/DRAG0NM/Intermind/services/control-plane/pkg/contracts"
	"github.com/gin-gonic/gin"
)

type stubOutboxWriter struct {
	mu      sync.Mutex
	records []kernel.OutboxRecord
}

func (s *stubOutboxWriter) Append(_ context.Context, rec kernel.OutboxRecord) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.records = append(s.records, rec)
	return nil
}

func (s *stubOutboxWriter) count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.records)
}

type stubPublisher struct {
	mu     sync.Mutex
	events []kernel.CloudEvent
}

func (s *stubPublisher) Publish(_ context.Context, evt kernel.CloudEvent) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.events = append(s.events, evt)
	return nil
}

func (s *stubPublisher) count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.events)
}

func TestTelemetryModuleRoutesCapabilitiesAndOutboxOption(t *testing.T) {
	gin.SetMode(gin.TestMode)
	secret := []byte("telemetry-module-secret-32-bytes")
	ws := contracts.WorkspaceID("ws_tel_mod")

	outbox := &stubOutboxWriter{}
	pub := &stubPublisher{}
	reg := kernel.NewCapabilityRegistry(kernel.NewRoleWorkspaceAuthorizer())
	mod := telemetry.New(nil, pub, reg).
		WithOutboxStore(outbox).
		WithOutboxRelayActive(true)
	if mod == nil {
		t.Fatal("expected non-nil telemetry module")
	}

	if err := mod.RegisterCapabilities(); err != nil {
		t.Fatalf("RegisterCapabilities failed: %v", err)
	}
	if _, ok := reg.Get(telemetry.QueryAlertsCapability); !ok {
		t.Fatalf("expected capability %q to be registered", telemetry.QueryAlertsCapability)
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
	doReq := func(method, path, body string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		req := httptest.NewRequest(method, path, bytes.NewBufferString(body))
		req.Header.Set(kernel.HeaderAuthorization, "Bearer "+tok)
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		router.ServeHTTP(w, req)
		return w
	}

	// Ingest alert via HTTP -> must go to outboxStore and NOT double-publish directly.
	w := doReq(http.MethodPost, "/api/v1/telemetry/alerts", `{
		"alert_id":"alert-100",
		"severity":"critical",
		"title":"High Memory",
		"summary":"RAM usage above 95%",
		"target_urn":"urn:host:prod/node/web-01",
		"source_system":"prometheus"
	}`)
	if w.Code != http.StatusAccepted {
		t.Fatalf("expected 202 on POST /api/v1/telemetry/alerts, got %d: %s", w.Code, w.Body.String())
	}
	if outbox.count() != 1 {
		t.Fatalf("expected 1 outbox record appended, got %d", outbox.count())
	}
	if pub.count() != 0 {
		t.Fatalf("expected 0 direct publishes when outbox relay active, got %d", pub.count())
	}

	// Query alerts via HTTP.
	w = doReq(http.MethodGet, "/api/v1/telemetry/alerts?severity=critical&limit=10", "")
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200 on GET /api/v1/telemetry/alerts, got %d: %s", w.Code, w.Body.String())
	}
	var listResp struct {
		Count int `json:"count"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &listResp); err != nil {
		t.Fatal(err)
	}
	if listResp.Count != 1 {
		t.Fatalf("expected 1 alert, got %d", listResp.Count)
	}

	// Invoke capability (must mark output tainted).
	actor := contracts.ActorContext{WorkspaceID: ws, ActorID: "ops-admin", Roles: []string{"viewer"}}
	res, err := reg.Invoke(context.Background(), actor, kernel.InvokeRequest{
		WorkspaceID:   ws,
		Capability:    telemetry.QueryAlertsCapability,
		ArgumentsJSON: `{"severity":"critical","limit":5}`,
	})
	if err != nil || res.Status != "ok" || !res.Tainted {
		t.Fatalf("telemetry.query_alerts invoke failed: res=%+v err=%v", res, err)
	}

	// Invalid JSON arguments fail cleanly.
	if _, err := reg.Invoke(context.Background(), actor, kernel.InvokeRequest{
		WorkspaceID:   ws,
		Capability:    telemetry.QueryAlertsCapability,
		ArgumentsJSON: `{bad`,
	}); err == nil {
		t.Fatal("expected invalid JSON arguments error from telemetry.query_alerts")
	}
}
