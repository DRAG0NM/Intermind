package kernel_test

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/DRAG0NM/Intermind/services/control-plane/kernel"
	"github.com/DRAG0NM/Intermind/services/control-plane/pkg/contracts"
	"github.com/gin-gonic/gin"
)

func TestResolveAuthSecretFailClosedAndEphemeral(t *testing.T) {
	if _, _, err := kernel.ResolveAuthSecretFromEnv(func(string) string { return "" }); !errors.Is(err, kernel.ErrAuthSecretRequired) {
		t.Fatalf("expected ErrAuthSecretRequired, got %v", err)
	}
	secret, ephem, err := kernel.ResolveAuthSecretFromEnv(func(k string) string {
		if k == kernel.AuthSecretEnvVar {
			return "my-secret"
		}
		return ""
	})
	if err != nil || ephem || string(secret) != "my-secret" {
		t.Fatalf("unexpected configured secret result: len=%d ephem=%v err=%v", len(secret), ephem, err)
	}
	secret, ephem, err = kernel.ResolveAuthSecretFromEnv(func(k string) string {
		if k == kernel.DevEphemeralSecretEnvVar {
			return "true"
		}
		return ""
	})
	if err != nil || !ephem || len(secret) != 32 {
		t.Fatalf("expected 32-byte ephemeral secret, got len=%d ephem=%v err=%v", len(secret), ephem, err)
	}

	// Both "production" and "prod" (case-insensitive, trimmed) fail closed even with dev ephemeral flag.
	for _, envVal := range []string{"production", "prod", " PROD ", "Production"} {
		if !kernel.IsProductionEnv(envVal) {
			t.Fatalf("expected IsProductionEnv(%q)=true", envVal)
		}
		if _, _, err := kernel.ResolveAuthSecretFromEnv(func(k string) string {
			switch k {
			case kernel.IntermindEnvVar:
				return envVal
			case kernel.DevEphemeralSecretEnvVar:
				return "true"
			default:
				return ""
			}
		}); !errors.Is(err, kernel.ErrAuthSecretRequired) {
			t.Fatalf("expected ErrAuthSecretRequired for INTERMIND_ENV=%q, got %v", envVal, err)
		}
	}
	for _, envVal := range []string{"", "development", "dev", "staging", "prod2", "production-local"} {
		if kernel.IsProductionEnv(envVal) {
			t.Fatalf("expected IsProductionEnv(%q)=false", envVal)
		}
	}
}

func TestMintAndVerifySignedToken(t *testing.T) {
	secret := []byte("super-secret-signing-key-for-tests")
	now := time.Now().UTC().Truncate(time.Second)

	tok, err := kernel.MintSignedToken(secret, kernel.SignedTokenClaims{
		WorkspaceID: "ws_alpha",
		ActorID:     "alice",
		Roles:       []string{"Operator", "operator", "viewer"},
		Exp:         now.Add(10 * time.Minute).Unix(),
	})
	if err != nil {
		t.Fatalf("MintSignedToken failed: %v", err)
	}

	claims, err := kernel.VerifySignedToken(secret, tok, now)
	if err != nil {
		t.Fatalf("VerifySignedToken failed: %v", err)
	}
	if claims.WorkspaceID != "ws_alpha" || claims.ActorID != "alice" || len(claims.Roles) != 2 {
		t.Fatalf("unexpected claims: %+v", claims)
	}

	// Wrong secret rejected.
	if _, err := kernel.VerifySignedToken([]byte("wrong-secret"), tok, now); !errors.Is(err, kernel.ErrInvalidAuthToken) {
		t.Fatalf("expected ErrInvalidAuthToken for wrong secret, got %v", err)
	}

	// Tampered payload rejected.
	if _, err := kernel.VerifySignedToken(secret, "x"+tok[1:], now); !errors.Is(err, kernel.ErrInvalidAuthToken) {
		t.Fatalf("expected ErrInvalidAuthToken for tampered token, got %v", err)
	}

	// Expired token rejected.
	if _, err := kernel.VerifySignedToken(secret, tok, now.Add(11*time.Minute)); !errors.Is(err, kernel.ErrExpiredAuthToken) {
		t.Fatalf("expected ErrExpiredAuthToken, got %v", err)
	}
}

func TestWorkspaceActorMiddlewareIgnoresSpoofedHeaders(t *testing.T) {
	gin.SetMode(gin.TestMode)
	secret := []byte("middleware-signing-secret")
	tok, err := kernel.MintSignedToken(secret, kernel.SignedTokenClaims{
		WorkspaceID: "ws_verified",
		ActorID:     "real-user",
		Roles:       []string{"viewer"},
		Exp:         time.Now().UTC().Add(time.Minute).Unix(),
	})
	if err != nil {
		t.Fatal(err)
	}

	r := gin.New()
	r.Use(kernel.MaxBodyBytesMiddleware(64), kernel.WorkspaceActorMiddleware(secret, true))
	r.POST("/whoami", func(c *gin.Context) {
		buf := make([]byte, 128)
		if _, err := c.Request.Body.Read(buf); err != nil && err.Error() != "EOF" {
			c.JSON(http.StatusRequestEntityTooLarge, gin.H{"error": err.Error()})
			return
		}
		actor, _ := kernel.ActorFromGin(c)
		c.JSON(http.StatusOK, gin.H{
			"workspace_id": actor.WorkspaceID,
			"actor_id":     actor.ActorID,
			"roles":        actor.Roles,
		})
	})

	// Missing Authorization even with spoofed headers -> 401.
	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/whoami", bytes.NewBufferString("{}"))
	req.Header.Set("X-Workspace-ID", "ws_evil")
	req.Header.Set("X-Actor-ID", "admin")
	req.Header.Set("X-Actor-Roles", "admin")
	req.Header.Set("X-Biscuit-Token", "fake")
	r.ServeHTTP(w, req)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d: %s", w.Code, w.Body.String())
	}

	// Valid token with spoofed X-* headers -> derives identity ONLY from token.
	w = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/whoami", bytes.NewBufferString("{}"))
	req.Header.Set(kernel.HeaderAuthorization, "Bearer "+tok)
	req.Header.Set("X-Workspace-ID", "ws_evil")
	req.Header.Set("X-Actor-ID", "ceo")
	req.Header.Set("X-Actor-Roles", "admin")
	r.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}
	body := w.Body.String()
	if !bytes.Contains([]byte(body), []byte(`"ws_verified"`)) || !bytes.Contains([]byte(body), []byte(`"real-user"`)) || bytes.Contains([]byte(body), []byte(`"admin"`)) {
		t.Fatalf("middleware leaked spoofed headers: %s", body)
	}

	// Oversized body (>64 bytes) rejected by MaxBodyBytesMiddleware.
	w = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/whoami", bytes.NewBuffer(bytes.Repeat([]byte("a"), 128)))
	req.Header.Set(kernel.HeaderAuthorization, "Bearer "+tok)
	r.ServeHTTP(w, req)
	if w.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413 for oversized body, got %d", w.Code)
	}
}

func TestRoleWorkspaceAuthorizer(t *testing.T) {
	auth := kernel.NewRoleWorkspaceAuthorizer()
	readManifest := contracts.CapabilityManifest{Capability: "k8s.list", RiskLevel: contracts.RiskRead}
	writeManifest := contracts.CapabilityManifest{Capability: "k8s.scale", RiskLevel: contracts.RiskWrite}

	// Cross-workspace denied.
	err := auth.Authorize(context.Background(),
		contracts.ActorContext{ActorID: "u1", WorkspaceID: "ws_a", Roles: []string{"admin"}},
		readManifest,
		kernel.InvokeRequest{WorkspaceID: "ws_b", Capability: "k8s.list"},
	)
	if err == nil {
		t.Fatal("expected cross-workspace authorization error")
	}

	// Viewer cannot invoke write capability.
	err = auth.Authorize(context.Background(),
		contracts.ActorContext{ActorID: "u1", WorkspaceID: "ws_a", Roles: []string{"viewer"}},
		writeManifest,
		kernel.InvokeRequest{WorkspaceID: "ws_a", Capability: "k8s.scale"},
	)
	if err == nil {
		t.Fatal("expected viewer to be denied write capability")
	}

	// Operator can invoke write capability in own workspace.
	err = auth.Authorize(context.Background(),
		contracts.ActorContext{ActorID: "u1", WorkspaceID: "ws_a", Roles: []string{"operator"}},
		writeManifest,
		kernel.InvokeRequest{WorkspaceID: "ws_a", Capability: "k8s.scale"},
	)
	if err != nil {
		t.Fatalf("expected operator to be allowed write capability, got %v", err)
	}
}
