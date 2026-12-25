package http_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/DRAG0NM/Intermind/services/control-plane/kernel"
	"github.com/DRAG0NM/Intermind/services/control-plane/modules/iam/internal/app"
	"github.com/DRAG0NM/Intermind/services/control-plane/modules/iam/internal/domain"
	iamhttp "github.com/DRAG0NM/Intermind/services/control-plane/modules/iam/internal/http"
	"github.com/DRAG0NM/Intermind/services/control-plane/pkg/contracts"
	"github.com/gin-gonic/gin"
)

type failingIAMRepo struct{}

func (failingIAMRepo) ListWorkspaces(context.Context, contracts.WorkspaceID) ([]domain.Workspace, error) {
	return nil, errors.New("iam store unavailable")
}
func (failingIAMRepo) GetWorkspace(context.Context, contracts.WorkspaceID) (domain.Workspace, error) {
	return domain.Workspace{}, errors.New("not implemented")
}
func (failingIAMRepo) CreateWorkspace(context.Context, domain.Workspace) error {
	return nil
}
func (failingIAMRepo) ListRoleBindings(context.Context, contracts.WorkspaceID) ([]domain.RoleBinding, error) {
	return nil, nil
}
func (failingIAMRepo) SaveRoleBinding(context.Context, domain.RoleBinding) error {
	return nil
}

func setupIAMRouter(t *testing.T, svc *app.Service) (*gin.Engine, []byte) {
	t.Helper()
	gin.SetMode(gin.TestMode)
	secret := []byte("iam-http-test-auth-secret-32byte")
	h := iamhttp.NewHandler(svc)
	r := gin.New()
	r.Use(kernel.WorkspaceActorMiddleware(secret, true))
	r.GET("/api/v1/iam/workspaces", h.ListWorkspaces)
	r.POST("/api/v1/iam/workspaces", h.CreateWorkspace)
	r.GET("/api/v1/iam/roles", h.ListRoles)
	return r, secret
}

func mintIAMToken(t *testing.T, secret []byte, ws string) string {
	t.Helper()
	tok, err := kernel.MintSignedToken(secret, kernel.SignedTokenClaims{
		WorkspaceID: contracts.WorkspaceID(ws),
		ActorID:     "iam-admin",
		Roles:       []string{"admin"},
		Exp:         time.Now().UTC().Add(5 * time.Minute).Unix(),
	})
	if err != nil {
		t.Fatalf("MintSignedToken failed: %v", err)
	}
	return tok
}

func TestIAMHandlerWorkspaceCRUDAndIsolation(t *testing.T) {
	svc := app.NewService(nil)
	r, secret := setupIAMRouter(t, svc)
	adminTok := mintIAMToken(t, secret, "ws_iam_admin")

	// Create workspace -> 201.
	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/api/v1/iam/workspaces", bytes.NewBufferString(`{"slug":"acme-prod","name":"Acme Prod"}`))
	req.Header.Set(kernel.HeaderAuthorization, "Bearer "+adminTok)
	req.Header.Set("Content-Type", "application/json")
	r.ServeHTTP(w, req)
	if w.Code != http.StatusCreated {
		t.Fatalf("expected 201 create workspace, got %d: %s", w.Code, w.Body.String())
	}
	var created struct {
		ID   string `json:"id"`
		Slug string `json:"slug"`
		Name string `json:"name"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &created); err != nil {
		t.Fatal(err)
	}
	if created.ID == "" || created.Slug != "acme-prod" || created.Name != "Acme Prod" {
		t.Fatalf("unexpected created workspace: %+v", created)
	}

	// Duplicate slug -> 400.
	w = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/api/v1/iam/workspaces", bytes.NewBufferString(`{"slug":"acme-prod","name":"Duplicate"}`))
	req.Header.Set(kernel.HeaderAuthorization, "Bearer "+adminTok)
	req.Header.Set("Content-Type", "application/json")
	r.ServeHTTP(w, req)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 duplicate slug, got %d: %s", w.Code, w.Body.String())
	}

	// Invalid JSON -> 400.
	w = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/api/v1/iam/workspaces", bytes.NewBufferString(`{invalid`))
	req.Header.Set(kernel.HeaderAuthorization, "Bearer "+adminTok)
	req.Header.Set("Content-Type", "application/json")
	r.ServeHTTP(w, req)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 invalid JSON, got %d: %s", w.Code, w.Body.String())
	}

	// Invalid slug / empty name -> 400.
	for _, body := range []string{
		`{"slug":"BAD SLUG!","name":"Valid Name"}`,
		`{"slug":"valid-slug","name":"   "}`,
	} {
		w = httptest.NewRecorder()
		req = httptest.NewRequest(http.MethodPost, "/api/v1/iam/workspaces", bytes.NewBufferString(body))
		req.Header.Set(kernel.HeaderAuthorization, "Bearer "+adminTok)
		req.Header.Set("Content-Type", "application/json")
		r.ServeHTTP(w, req)
		if w.Code != http.StatusBadRequest {
			t.Fatalf("expected 400 for body %s, got %d: %s", body, w.Code, w.Body.String())
		}
	}

	// Workspace isolation on ListWorkspaces: actor scoped to created.ID sees it; other workspace sees empty.
	ownerTok := mintIAMToken(t, secret, created.ID)
	w = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/api/v1/iam/workspaces", nil)
	req.Header.Set(kernel.HeaderAuthorization, "Bearer "+ownerTok)
	r.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200 list workspaces, got %d: %s", w.Code, w.Body.String())
	}
	var listOwner struct {
		Count      int `json:"count"`
		Workspaces []struct {
			ID string `json:"id"`
		} `json:"workspaces"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &listOwner); err != nil {
		t.Fatal(err)
	}
	if listOwner.Count != 1 || listOwner.Workspaces[0].ID != created.ID {
		t.Fatalf("expected owner to see own workspace %s, got %+v", created.ID, listOwner)
	}

	otherTok := mintIAMToken(t, secret, "ws_iam_other")
	w = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/api/v1/iam/workspaces", nil)
	req.Header.Set(kernel.HeaderAuthorization, "Bearer "+otherTok)
	r.ServeHTTP(w, req)
	var listOther struct {
		Count int `json:"count"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &listOther); err != nil || listOther.Count != 0 {
		t.Fatalf("expected other workspace to see 0 workspaces, got %+v err=%v", listOther, err)
	}
}

func TestIAMHandlerListRolesAndRepoError(t *testing.T) {
	r, secret := setupIAMRouter(t, app.NewService(nil))
	tok := mintIAMToken(t, secret, "ws_iam_roles")

	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/api/v1/iam/roles", nil)
	req.Header.Set(kernel.HeaderAuthorization, "Bearer "+tok)
	r.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200 list roles, got %d: %s", w.Code, w.Body.String())
	}
	var rolesResp struct {
		Roles []string `json:"roles"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &rolesResp); err != nil {
		t.Fatal(err)
	}
	if len(rolesResp.Roles) != 4 {
		t.Fatalf("expected 4 built-in roles, got %v", rolesResp.Roles)
	}

	// Failing repository -> 500.
	failRouter, failSecret := setupIAMRouter(t, app.NewService(failingIAMRepo{}))
	failTok := mintIAMToken(t, failSecret, "ws_iam_err")
	w = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/api/v1/iam/workspaces", nil)
	req.Header.Set(kernel.HeaderAuthorization, "Bearer "+failTok)
	failRouter.ServeHTTP(w, req)
	if w.Code != http.StatusInternalServerError {
		t.Fatalf("expected 500 on repo error, got %d: %s", w.Code, w.Body.String())
	}
}
