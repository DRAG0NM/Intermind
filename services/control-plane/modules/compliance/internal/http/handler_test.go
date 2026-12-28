package http

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/DRAG0NM/Intermind/services/control-plane/kernel"
	"github.com/DRAG0NM/Intermind/services/control-plane/modules/compliance/internal/app"
	"github.com/DRAG0NM/Intermind/services/control-plane/modules/compliance/internal/domain"
	"github.com/DRAG0NM/Intermind/services/control-plane/pkg/contracts"
	"github.com/gin-gonic/gin"
)

type tamperableComplianceRepo struct {
	inner     *app.MemoryComplianceRepository
	mu        sync.RWMutex
	tampered  map[contracts.WorkspaceID]bool
	failForWS map[contracts.WorkspaceID]error
}

func newTamperableComplianceRepo() *tamperableComplianceRepo {
	return &tamperableComplianceRepo{
		inner:     app.NewMemoryComplianceRepository(),
		tampered:  make(map[contracts.WorkspaceID]bool),
		failForWS: make(map[contracts.WorkspaceID]error),
	}
}

func (r *tamperableComplianceRepo) AppendAudit(ctx context.Context, entry domain.AuditEntry) error {
	return r.inner.AppendAudit(ctx, entry)
}

func (r *tamperableComplianceRepo) AppendAuditChained(ctx context.Context, entry domain.AuditEntry) (domain.AuditEntry, error) {
	return r.inner.AppendAuditChained(ctx, entry)
}

func (r *tamperableComplianceRepo) ListAudit(ctx context.Context, ws contracts.WorkspaceID, limit int) ([]domain.AuditEntry, error) {
	return r.inner.ListAudit(ctx, ws, limit)
}

func (r *tamperableComplianceRepo) ListAuditChronological(ctx context.Context, ws contracts.WorkspaceID) ([]domain.AuditEntry, error) {
	r.mu.RLock()
	errInjected := r.failForWS[ws]
	shouldTamper := r.tampered[ws]
	r.mu.RUnlock()
	if errInjected != nil {
		return nil, errInjected
	}
	entries, err := r.inner.ListAuditChronological(ctx, ws)
	if err != nil {
		return nil, err
	}
	if shouldTamper && len(entries) > 0 {
		entries[0].Action = "tampered.action"
	}
	return entries, nil
}

func (r *tamperableComplianceRepo) SaveLegalHold(ctx context.Context, hold domain.LegalHold) error {
	return r.inner.SaveLegalHold(ctx, hold)
}

func (r *tamperableComplianceRepo) ListLegalHolds(ctx context.Context, ws contracts.WorkspaceID) ([]domain.LegalHold, error) {
	return r.inner.ListLegalHolds(ctx, ws)
}

func (r *tamperableComplianceRepo) setTampered(ws contracts.WorkspaceID, v bool) {
	r.mu.Lock()
	r.tampered[ws] = v
	r.mu.Unlock()
}

func (r *tamperableComplianceRepo) setError(ws contracts.WorkspaceID, err error) {
	r.mu.Lock()
	r.failForWS[ws] = err
	r.mu.Unlock()
}

func TestVerifyAuditChainHandler(t *testing.T) {
	gin.SetMode(gin.TestMode)
	secret := []byte("compliance-verify-http-secret-32")

	mint := func(ws contracts.WorkspaceID, role string) string {
		tok, err := kernel.MintSignedToken(secret, kernel.SignedTokenClaims{
			WorkspaceID: ws,
			ActorID:     "auditor-1",
			Roles:       []string{role},
			Exp:         time.Now().UTC().Add(5 * time.Minute).Unix(),
		})
		if err != nil {
			t.Fatal(err)
		}
		return tok
	}

	repo := newTamperableComplianceRepo()
	svc, err := app.NewServiceWithEnv(repo, func(string) string { return "" })
	if err != nil {
		t.Fatal(err)
	}
	h := NewHandler(svc)

	router := gin.New()
	router.Use(kernel.WorkspaceActorMiddleware(secret, true))
	router.GET("/api/v1/compliance/audit/verify", h.VerifyAuditChain)

	// Direct unauthenticated router without auth middleware must also return 401.
	bareRouter := gin.New()
	bareRouter.GET("/api/v1/compliance/audit/verify", h.VerifyAuditChain)

	wsEmpty := contracts.WorkspaceID("ws_verify_empty")
	wsA := contracts.WorkspaceID("ws_verify_alpha")
	wsB := contracts.WorkspaceID("ws_verify_beta")
	wsErr := contracts.WorkspaceID("ws_verify_err")

	call := func(r *gin.Engine, tok string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/api/v1/compliance/audit/verify", nil)
		if tok != "" {
			req.Header.Set(kernel.HeaderAuthorization, "Bearer "+tok)
		}
		r.ServeHTTP(w, req)
		return w
	}

	// 1. Unauthenticated returns 401 (both through middleware and directly on handler).
	if w := call(router, ""); w.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without bearer token, got %d: %s", w.Code, w.Body.String())
	}
	if w := call(bareRouter, ""); w.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without workspace context in handler, got %d: %s", w.Code, w.Body.String())
	}

	// 2. Empty workspace returns 200 valid:true, verified_count:0.
	w := call(router, mint(wsEmpty, "auditor"))
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200 for empty workspace, got %d: %s", w.Code, w.Body.String())
	}
	var okResp struct {
		Valid         bool `json:"valid"`
		VerifiedCount int  `json:"verified_count"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &okResp); err != nil {
		t.Fatal(err)
	}
	if !okResp.Valid || okResp.VerifiedCount != 0 {
		t.Fatalf("expected {valid:true, verified_count:0}, got %+v", okResp)
	}

	// 3. Chained audit records in wsA (3) and wsB (2) return 200 valid:true with exact counts.
	ctx := context.Background()
	for i := 0; i < 3; i++ {
		if _, err := svc.AppendAudit(ctx, wsA, "actor-a", "compliance.check", fmt.Sprintf("urn:a:%d", i), "allow", map[string]any{"i": i}); err != nil {
			t.Fatal(err)
		}
	}
	for i := 0; i < 2; i++ {
		if _, err := svc.AppendAudit(ctx, wsB, "actor-b", "compliance.check", fmt.Sprintf("urn:b:%d", i), "allow", map[string]any{"i": i}); err != nil {
			t.Fatal(err)
		}
	}

	w = call(router, mint(wsA, "viewer"))
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200 for valid wsA chain, got %d: %s", w.Code, w.Body.String())
	}
	okResp = struct {
		Valid         bool `json:"valid"`
		VerifiedCount int  `json:"verified_count"`
	}{}
	if err := json.Unmarshal(w.Body.Bytes(), &okResp); err != nil {
		t.Fatal(err)
	}
	if !okResp.Valid || okResp.VerifiedCount != 3 {
		t.Fatalf("expected wsA {valid:true, verified_count:3}, got %+v", okResp)
	}

	// 4. Tampered wsA chain returns 409 valid:false, error:"audit_chain_tampered".
	repo.setTampered(wsA, true)
	w = call(router, mint(wsA, "auditor"))
	if w.Code != http.StatusConflict {
		t.Fatalf("expected 409 for tampered wsA chain, got %d: %s", w.Code, w.Body.String())
	}
	var conflictResp struct {
		Valid bool   `json:"valid"`
		Error string `json:"error"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &conflictResp); err != nil {
		t.Fatal(err)
	}
	if conflictResp.Valid || conflictResp.Error != "audit_chain_tampered" {
		t.Fatalf("expected {valid:false, error:\"audit_chain_tampered\"}, got %+v", conflictResp)
	}

	// 5. Cross-workspace isolation: tampering wsA MUST NOT affect wsB's 200.
	w = call(router, mint(wsB, "operator"))
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200 for untampered wsB while wsA is tampered, got %d: %s", w.Code, w.Body.String())
	}
	okResp = struct {
		Valid         bool `json:"valid"`
		VerifiedCount int  `json:"verified_count"`
	}{}
	if err := json.Unmarshal(w.Body.Bytes(), &okResp); err != nil {
		t.Fatal(err)
	}
	if !okResp.Valid || okResp.VerifiedCount != 2 {
		t.Fatalf("expected wsB {valid:true, verified_count:2}, got %+v", okResp)
	}

	// 6. Internal repository errors return 500 without leaking internal error details.
	repo.setError(wsErr, errors.New("postgres://secret:pw@db:5432/intermind connection reset"))
	w = call(router, mint(wsErr, "admin"))
	if w.Code != http.StatusInternalServerError {
		t.Fatalf("expected 500 for internal error, got %d: %s", w.Code, w.Body.String())
	}
	if bytes.Contains(w.Body.Bytes(), []byte("postgres://")) || bytes.Contains(w.Body.Bytes(), []byte("secret:pw")) {
		t.Fatalf("500 response leaked internal error details: %s", w.Body.String())
	}
}

func TestCreateEvidenceBundleOversizedReturns413(t *testing.T) {
	gin.SetMode(gin.TestMode)
	secret := []byte("compliance-http-test-secret-32by")
	tok, err := kernel.MintSignedToken(secret, kernel.SignedTokenClaims{
		WorkspaceID: "ws_comp_http",
		ActorID:     "auditor-1",
		Roles:       []string{"operator"},
		Exp:         time.Now().UTC().Add(5 * time.Minute).Unix(),
	})
	if err != nil {
		t.Fatal(err)
	}

	svc, err := app.NewServiceWithEnv(nil, func(string) string { return "" })
	if err != nil {
		t.Fatal(err)
	}
	h := NewHandler(svc)

	router := gin.New()
	router.Use(kernel.WorkspaceActorMiddleware(secret, true))
	router.POST("/api/v1/compliance/evidence-bundles", h.CreateEvidenceBundle)

	files := make([]map[string]string, app.MaxEvidenceBundleFiles+1)
	for i := range files {
		files[i] = map[string]string{"path": fmt.Sprintf("f-%d.txt", i), "content": "x"}
	}
	body, err := json.Marshal(map[string]any{"files": files})
	if err != nil {
		t.Fatal(err)
	}

	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/api/v1/compliance/evidence-bundles", bytes.NewReader(body))
	req.Header.Set(kernel.HeaderAuthorization, "Bearer "+tok)
	req.Header.Set("Content-Type", "application/json")
	router.ServeHTTP(w, req)

	if w.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413 for oversized evidence bundle, got %d: %s", w.Code, w.Body.String())
	}
}
