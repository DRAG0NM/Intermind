package http_test

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/DRAG0NM/Intermind/services/control-plane/kernel"
	"github.com/DRAG0NM/Intermind/services/control-plane/modules/telemetry/internal/app"
	telhttp "github.com/DRAG0NM/Intermind/services/control-plane/modules/telemetry/internal/http"
	"github.com/DRAG0NM/Intermind/services/control-plane/pkg/contracts"
	"github.com/gin-gonic/gin"
)

func setupTelemetryRouter(t *testing.T) (*gin.Engine, []byte) {
	t.Helper()
	gin.SetMode(gin.TestMode)
	secret := []byte("telemetry-http-test-secret-32byt")
	svc := app.NewService(nil, nil)
	h := telhttp.NewHandler(svc)
	r := gin.New()
	r.Use(kernel.WorkspaceActorMiddleware(secret, true))
	r.POST("/api/v1/telemetry/alerts", h.IngestAlert)
	r.GET("/api/v1/telemetry/alerts", h.QueryAlerts)
	return r, secret
}

func mintTelemetryToken(t *testing.T, secret []byte, ws string) string {
	t.Helper()
	tok, err := kernel.MintSignedToken(secret, kernel.SignedTokenClaims{
		WorkspaceID: contracts.WorkspaceID(ws),
		ActorID:     "telemetry-tester",
		Roles:       []string{"operator"},
		Exp:         time.Now().UTC().Add(5 * time.Minute).Unix(),
	})
	if err != nil {
		t.Fatalf("MintSignedToken failed: %v", err)
	}
	return tok
}

func TestTelemetryHandlerIngestQueryAndIsolation(t *testing.T) {
	r, secret := setupTelemetryRouter(t)
	tokA := mintTelemetryToken(t, secret, "ws_tel_a")
	tokB := mintTelemetryToken(t, secret, "ws_tel_b")

	starts := time.Now().UTC().Add(-2 * time.Minute)
	ends := starts.Add(time.Minute)
	payload, _ := json.Marshal(map[string]any{
		"alert_id":      "alert-001",
		"severity":      "CRITICAL",
		"title":         "High CPU utilization",
		"summary":       "CPU > 95% on web-01",
		"target_urn":    "urn:intermind:host:web-01",
		"source_system": "prometheus",
		"starts_at":     starts.Format(time.RFC3339),
		"ends_at":       ends.Format(time.RFC3339),
		"labels":        map[string]string{"env": "prod"},
	})
	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/api/v1/telemetry/alerts", bytes.NewReader(payload))
	req.Header.Set(kernel.HeaderAuthorization, "Bearer "+tokA)
	req.Header.Set("Content-Type", "application/json")
	r.ServeHTTP(w, req)
	if w.Code != http.StatusAccepted {
		t.Fatalf("expected 202 ingest alert, got %d: %s", w.Code, w.Body.String())
	}
	var ingested struct {
		WorkspaceID string `json:"workspace_id"`
		Severity    string `json:"severity"`
		Fingerprint string `json:"fingerprint"`
		EndsAt      string `json:"ends_at"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &ingested); err != nil {
		t.Fatal(err)
	}
	if ingested.WorkspaceID != "ws_tel_a" || ingested.Severity != "critical" || ingested.Fingerprint == "" || ingested.EndsAt == "" {
		t.Fatalf("unexpected ingested alert: %+v", ingested)
	}

	// Query filtered by target_urn, severity, and limit.
	w = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/api/v1/telemetry/alerts?target_urn=urn:intermind:host:web-01&severity=critical&limit=10", nil)
	req.Header.Set(kernel.HeaderAuthorization, "Bearer "+tokA)
	r.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200 query alerts, got %d: %s", w.Code, w.Body.String())
	}
	var qA struct {
		Count int `json:"count"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &qA); err != nil || qA.Count != 1 {
		t.Fatalf("expected 1 alert in wsA, got count=%d err=%v", qA.Count, err)
	}

	// Workspace isolation: wsB must not see wsA alerts.
	w = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/api/v1/telemetry/alerts", nil)
	req.Header.Set(kernel.HeaderAuthorization, "Bearer "+tokB)
	r.ServeHTTP(w, req)
	var qB struct {
		Count int `json:"count"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &qB); err != nil || qB.Count != 0 {
		t.Fatalf("expected 0 alerts in wsB, got count=%d err=%v", qB.Count, err)
	}
}

func TestTelemetryHandlerValidationErrors(t *testing.T) {
	r, secret := setupTelemetryRouter(t)
	tok := mintTelemetryToken(t, secret, "ws_tel_val")

	// Invalid JSON -> 400.
	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/api/v1/telemetry/alerts", bytes.NewBufferString(`{not-json`))
	req.Header.Set(kernel.HeaderAuthorization, "Bearer "+tok)
	req.Header.Set("Content-Type", "application/json")
	r.ServeHTTP(w, req)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid JSON, got %d: %s", w.Code, w.Body.String())
	}

	now := time.Now().UTC()
	cases := []struct {
		name string
		body map[string]any
	}{
		{
			name: "invalid_severity",
			body: map[string]any{
				"alert_id": "a1", "severity": "fatal", "title": "t",
				"target_urn": "urn:intermind:host:h1", "source_system": "prom",
			},
		},
		{
			name: "invalid_target_urn",
			body: map[string]any{
				"alert_id": "a2", "severity": "warning", "title": "t",
				"target_urn": "host:h1", "source_system": "prom",
			},
		},
		{
			name: "ends_before_starts",
			body: map[string]any{
				"alert_id": "a3", "severity": "error", "title": "t",
				"target_urn": "urn:intermind:host:h1", "source_system": "prom",
				"starts_at": now.Format(time.RFC3339),
				"ends_at":   now.Add(-5 * time.Minute).Format(time.RFC3339),
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			b, _ := json.Marshal(tc.body)
			w := httptest.NewRecorder()
			req := httptest.NewRequest(http.MethodPost, "/api/v1/telemetry/alerts", bytes.NewReader(b))
			req.Header.Set(kernel.HeaderAuthorization, "Bearer "+tok)
			req.Header.Set("Content-Type", "application/json")
			r.ServeHTTP(w, req)
			if w.Code != http.StatusBadRequest {
				t.Fatalf("expected 400 for %s, got %d: %s", tc.name, w.Code, w.Body.String())
			}
		})
	}

	// Missing workspace context -> 400.
	unauthed := gin.New()
	unauthed.GET("/api/v1/telemetry/alerts", telhttp.NewHandler(app.NewService(nil, nil)).QueryAlerts)
	w = httptest.NewRecorder()
	unauthed.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/api/v1/telemetry/alerts", nil))
	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 without workspace context, got %d: %s", w.Code, w.Body.String())
	}
}
