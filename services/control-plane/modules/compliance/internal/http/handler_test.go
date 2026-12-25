package http

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/DRAG0NM/Intermind/services/control-plane/kernel"
	"github.com/DRAG0NM/Intermind/services/control-plane/modules/compliance/internal/app"
	"github.com/gin-gonic/gin"
)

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
