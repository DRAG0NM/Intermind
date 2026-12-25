package adapter

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestKubeRESTClientGetScaleAndRollbackAgainstTLSServer(t *testing.T) {
	var (
		gotMethod      string
		gotPath        string
		gotAuth        string
		gotContentType string
		gotBody        string
		returnWrongImg bool
	)

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotMethod = r.Method
		gotPath = r.URL.Path
		gotAuth = r.Header.Get("Authorization")
		gotContentType = r.Header.Get("Content-Type")
		b, _ := io.ReadAll(r.Body)
		gotBody = string(b)

		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/apis/apps/v1/namespaces/checkout/deployments/api":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"metadata": map[string]any{
					"name":      "api",
					"namespace": "checkout",
					"labels":    map[string]string{"app": "api"},
					"annotations": map[string]string{
						"deployment.kubernetes.io/revision": "7",
					},
				},
				"spec": map[string]any{
					"replicas": 3,
					"template": map[string]any{
						"spec": map[string]any{
							"containers": []map[string]any{{"name": "checkout-api", "image": "registry.local/api:v7"}},
						},
					},
				},
				"status": map[string]any{"availableReplicas": 3},
			})
		case r.Method == http.MethodPatch && r.URL.Path == "/apis/apps/v1/namespaces/checkout/deployments/api/scale":
			var req struct {
				Spec struct {
					Replicas int32 `json:"replicas"`
				} `json:"spec"`
			}
			_ = json.Unmarshal(b, &req)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"metadata": map[string]any{"name": "api", "namespace": "checkout"},
				"spec":     map[string]any{"replicas": req.Spec.Replicas},
			})
		case r.Method == http.MethodPatch && r.URL.Path == "/apis/apps/v1/namespaces/checkout/deployments/api":
			img := "registry.local/api:v5"
			if returnWrongImg {
				img = "registry.local/api:v7"
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"metadata": map[string]any{
					"name":      "api",
					"namespace": "checkout",
					"annotations": map[string]string{
						"deployment.kubernetes.io/revision": "8",
						annotationRollbackTargetRevision:    "5",
					},
				},
				"spec": map[string]any{
					"replicas": 4,
					"template": map[string]any{
						"spec": map[string]any{
							"containers": []map[string]any{{"name": "checkout-api", "image": img}},
						},
					},
				},
				"status": map[string]any{"availableReplicas": 4},
			})
		default:
			http.Error(w, "unexpected route", http.StatusNotFound)
		}
	}))
	defer srv.Close()

	client, err := NewKubeRESTClient(KubeClientConfig{
		BaseURL:     srv.URL,
		BearerToken: "test-sa-token",
		HTTPClient:  srv.Client(),
	})
	if err != nil {
		t.Fatalf("NewKubeRESTClient failed: %v", err)
	}
	fixedNow := time.Date(2026, 12, 22, 10, 30, 0, 0, time.UTC)
	client.nowFn = func() time.Time { return fixedNow }

	ctx := context.Background()

	// 1. GetDeployment
	dep, err := client.GetDeployment(ctx, "checkout", "api")
	if err != nil {
		t.Fatalf("GetDeployment failed: %v", err)
	}
	if gotMethod != http.MethodGet || gotAuth != "Bearer test-sa-token" {
		t.Fatalf("unexpected GET metadata: method=%s auth=%q", gotMethod, gotAuth)
	}
	if dep.Replicas != 3 || dep.Revision != 7 || dep.Image != "registry.local/api:v7" || dep.ContainerName != "checkout-api" {
		t.Fatalf("unexpected deployment parsed: %+v", dep)
	}

	// 2. ScaleDeployment
	scaleRes, err := client.ScaleDeployment(ctx, "checkout", "api", 5)
	if err != nil {
		t.Fatalf("ScaleDeployment failed: %v", err)
	}
	if gotMethod != http.MethodPatch || gotPath != "/apis/apps/v1/namespaces/checkout/deployments/api/scale" {
		t.Fatalf("unexpected scale request: %s %s", gotMethod, gotPath)
	}
	if gotContentType != "application/merge-patch+json" {
		t.Fatalf("expected merge-patch+json, got %q", gotContentType)
	}
	if !strings.Contains(gotBody, `"replicas":5`) || scaleRes.Replicas != 5 {
		t.Fatalf("unexpected scale body=%s result=%+v", gotBody, scaleRes)
	}

	// 3. RollbackDeployment patches real spec.replicas + container image & verifies returned object.
	rbDep, err := client.RollbackDeployment(ctx, "checkout", "api", 5, "registry.local/api:v5", 4)
	if err != nil {
		t.Fatalf("RollbackDeployment failed: %v", err)
	}
	if gotContentType != "application/strategic-merge-patch+json" {
		t.Fatalf("expected strategic-merge-patch+json, got %q", gotContentType)
	}
	for _, want := range []string{
		`"intermind.io/rollback-target-revision":"5"`,
		`"replicas":4`,
		`"name":"checkout-api"`,
		`"image":"registry.local/api:v5"`,
		fixedNow.Format(time.RFC3339),
	} {
		if !strings.Contains(gotBody, want) {
			t.Fatalf("expected rollback patch body to contain %s, got: %s", want, gotBody)
		}
	}
	if rbDep.Revision != 8 || rbDep.Replicas != 4 || rbDep.Image != "registry.local/api:v5" {
		t.Fatalf("unexpected rollback response: %+v", rbDep)
	}

	// 4. RollbackDeployment MUST fail if cluster response does not match target image/replicas.
	returnWrongImg = true
	if _, err := client.RollbackDeployment(ctx, "checkout", "api", 5, "registry.local/api:v5", 4); err == nil || !strings.Contains(err.Error(), "verification failed") {
		t.Fatalf("expected rollback verification failure when image mismatches, got %v", err)
	}

	// 5. RollbackDeployment rejects empty target image (no fake annotation-only restart).
	if _, err := client.RollbackDeployment(ctx, "checkout", "api", 5, "", 4); err == nil {
		t.Fatal("expected error for empty target image")
	}
}

func TestKubeRESTClientTokenFileAndValidation(t *testing.T) {
	tokFile := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(tokFile, []byte("file-token-xyz\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	var seenAuth string
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenAuth = r.Header.Get("Authorization")
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte(`{"message":"boom"}`))
	}))
	defer srv.Close()

	client, err := NewKubeRESTClient(KubeClientConfig{
		BaseURL:    srv.URL,
		TokenFile:  tokFile,
		HTTPClient: srv.Client(),
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()

	// Rejects invalid path segments and out-of-range replicas before hitting server.
	if _, err := client.GetDeployment(ctx, "../kube-system", "api"); err == nil {
		t.Fatal("expected error for traversal namespace")
	}
	if _, err := client.ScaleDeployment(ctx, "default", "api", -1); err == nil {
		t.Fatal("expected error for negative replicas")
	}

	// Non-2xx returns explicit error and sends token read from TokenFile.
	if _, err := client.GetDeployment(ctx, "default", "api"); err == nil || !strings.Contains(err.Error(), "HTTP 500") {
		t.Fatalf("expected HTTP 500 error, got %v", err)
	}
	if seenAuth != "Bearer file-token-xyz" {
		t.Fatalf("expected token from file, got %q", seenAuth)
	}
}

func TestNewKubeRESTClientFromEnvUnset(t *testing.T) {
	c, err := NewKubeRESTClientFromEnv(func(string) string { return "" })
	if err != nil || c != nil {
		t.Fatalf("expected (nil, nil) when KUBE_API_URL unset, got (%v, %v)", c, err)
	}
}

func TestScopedWorkspaceTokensRotationAndFailClosed(t *testing.T) {
	var (
		mu       = make(chan string, 16)
		hitCount int
	)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hitCount++
		mu <- r.Header.Get("Authorization")
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"metadata": map[string]any{"name": "api", "namespace": "default"},
			"spec": map[string]any{
				"replicas": 2,
				"template": map[string]any{
					"spec": map[string]any{
						"containers": []map[string]any{{"name": "api", "image": "registry.local/api:v1"}},
					},
				},
			},
			"status": map[string]any{"availableReplicas": 2},
		})
	}))
	defer srv.Close()

	// Validate ParseWorkspaceTokens preserves '=' padding in base64/JWT tokens and rejects malformed inputs.
	parsed, err := ParseWorkspaceTokens("ws-a=tokA==;ws-b=tokB.sig==")
	if err != nil {
		t.Fatalf("ParseWorkspaceTokens failed: %v", err)
	}
	if parsed["ws-a"] != "tokA==" || parsed["ws-b"] != "tokB.sig==" {
		t.Fatalf("unexpected parsed tokens: %+v", parsed)
	}
	if _, err := ParseWorkspaceTokens("bad-entry-without-equals"); err == nil {
		t.Fatal("expected error for malformed KUBE_WORKSPACE_TOKENS entry")
	}
	if _, err := ParseWorkspaceTokens("../escape=tok"); err == nil {
		t.Fatal("expected error for traversal workspace ID in KUBE_WORKSPACE_TOKENS")
	}

	tokenDir := t.TempDir()
	wsA := "11111111-1111-1111-1111-111111111111"
	wsB := "22222222-2222-2222-2222-222222222222"
	wsC := "33333333-3333-3333-3333-333333333333"
	wsRot := "44444444-4444-4444-4444-444444444444"

	tokRotPath := filepath.Join(tokenDir, wsRot+".token")
	if err := os.WriteFile(tokRotPath, []byte("rotated-token-v1\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	client, err := NewKubeRESTClient(KubeClientConfig{
		BaseURL:               srv.URL,
		BearerToken:           "shared-cluster-token-must-never-be-used",
		WorkspaceTokenDir:     tokenDir,
		WorkspaceTokens:       map[string]string{wsA: "token-ws-a", wsB: "token-ws-b"},
		RequireWorkspaceToken: true,
		HTTPClient:            srv.Client(),
	})
	if err != nil {
		t.Fatalf("NewKubeRESTClient failed: %v", err)
	}

	// 1. Workspace A sends Token A, Workspace B sends Token B.
	if _, err := client.GetDeployment(WithWorkspaceID(context.Background(), wsA), "default", "api"); err != nil {
		t.Fatalf("wsA GetDeployment failed: %v", err)
	}
	if got := <-mu; got != "Bearer token-ws-a" {
		t.Fatalf("expected wsA to send Token A, got %q", got)
	}
	if _, err := client.GetDeployment(WithWorkspaceID(context.Background(), wsB), "default", "api"); err != nil {
		t.Fatalf("wsB GetDeployment failed: %v", err)
	}
	if got := <-mu; got != "Bearer token-ws-b" {
		t.Fatalf("expected wsB to send Token B, got %q", got)
	}

	// 2. Projected <workspace_uuid>.token rotation is picked up live without restart.
	if _, err := client.GetDeployment(WithWorkspaceID(context.Background(), wsRot), "default", "api"); err != nil {
		t.Fatalf("wsRot v1 GetDeployment failed: %v", err)
	}
	if got := <-mu; got != "Bearer rotated-token-v1" {
		t.Fatalf("expected rotated-token-v1, got %q", got)
	}
	if err := os.WriteFile(tokRotPath, []byte("rotated-token-v2\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := client.GetDeployment(WithWorkspaceID(context.Background(), wsRot), "default", "api"); err != nil {
		t.Fatalf("wsRot v2 GetDeployment failed: %v", err)
	}
	if got := <-mu; got != "Bearer rotated-token-v2" {
		t.Fatalf("expected live rotation to pick up rotated-token-v2, got %q", got)
	}

	// 3. RequireWorkspaceToken=true fails closed for unconfigured workspace C (NEVER falls back to shared token).
	hitsBefore := hitCount
	if _, err := client.GetDeployment(WithWorkspaceID(context.Background(), wsC), "default", "api"); err == nil || !strings.Contains(err.Error(), "missing required scoped kubernetes token") {
		t.Fatalf("expected fail-closed error for unconfigured workspace C, got %v", err)
	}
	if hitCount != hitsBefore {
		t.Fatalf("expected 0 API requests when RequireWorkspaceToken=true and token missing, got %d", hitCount-hitsBefore)
	}

	// 4. Reject traversal workspace ID in token dir resolution.
	if _, err := client.GetDeployment(WithWorkspaceID(context.Background(), "../../etc/passwd"), "default", "api"); err == nil {
		t.Fatal("expected traversal workspace ID to be rejected")
	}

	// 5. Verify NewKubeRESTClientFromEnv wires KUBE_WORKSPACE_TOKENS, KUBE_WORKSPACE_TOKEN_DIR, and KUBE_REQUIRE_WORKSPACE_TOKEN.
	env := map[string]string{
		EnvKubeAPIURL:                srv.URL,
		EnvKubeBearerToken:           "shared-fallback-token",
		EnvKubeWorkspaceTokens:       wsA + "=env-tok-a",
		EnvKubeWorkspaceTokenDir:     tokenDir,
		EnvKubeRequireWorkspaceToken: "true",
	}
	envClient, err := NewKubeRESTClientFromEnv(func(k string) string { return env[k] })
	if err != nil || envClient == nil {
		t.Fatalf("NewKubeRESTClientFromEnv failed: %v", err)
	}
	envClient.httpClient = srv.Client()
	if _, err := envClient.GetDeployment(WithWorkspaceID(context.Background(), wsA), "default", "api"); err != nil {
		t.Fatalf("envClient wsA failed: %v", err)
	}
	if got := <-mu; got != "Bearer env-tok-a" {
		t.Fatalf("expected env-tok-a, got %q", got)
	}
	if _, err := envClient.GetDeployment(WithWorkspaceID(context.Background(), wsC), "default", "api"); err == nil {
		t.Fatal("expected envClient to fail closed for unconfigured wsC")
	}

	// Invalid KUBE_REQUIRE_WORKSPACE_TOKEN value rejected.
	env[EnvKubeRequireWorkspaceToken] = "maybe"
	if _, err := NewKubeRESTClientFromEnv(func(k string) string { return env[k] }); err == nil {
		t.Fatal("expected invalid KUBE_REQUIRE_WORKSPACE_TOKEN to fail")
	}
}

func TestNewKubeRESTClientFromEnvProductionFailClosedDefault(t *testing.T) {
	var seenAuth string
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenAuth = r.Header.Get("Authorization")
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"metadata": map[string]any{"name": "api", "namespace": "default"},
			"spec": map[string]any{
				"replicas": 1,
				"template": map[string]any{
					"spec": map[string]any{
						"containers": []map[string]any{{"name": "api", "image": "registry.local/api:v1"}},
					},
				},
			},
			"status": map[string]any{"availableReplicas": 1},
		})
	}))
	defer srv.Close()

	wsA := "11111111-1111-1111-1111-111111111111"
	wsMissing := "99999999-9999-9999-9999-999999999999"

	// 1. INTERMIND_ENV=production, INTERMIND_ENV=prod, APP_ENV=production with unset KUBE_REQUIRE_WORKSPACE_TOKEN
	// default to fail-closed: reject shared fallback token, accept scoped workspace token.
	for _, tc := range []struct {
		name   string
		envKey string
		envVal string
	}{
		{"intermind_production", "INTERMIND_ENV", "production"},
		{"intermind_prod", "INTERMIND_ENV", "PROD"},
		{"app_env_production", "APP_ENV", "production"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			seenAuth = ""
			env := map[string]string{
				tc.envKey:              tc.envVal,
				EnvKubeAPIURL:          srv.URL,
				EnvKubeBearerToken:     "shared-sa-token",
				EnvKubeWorkspaceTokens: wsA + "=scoped-tok-a",
			}
			c, err := NewKubeRESTClientFromEnv(func(k string) string { return env[k] })
			if err != nil || c == nil {
				t.Fatalf("NewKubeRESTClientFromEnv failed: %v", err)
			}
			c.httpClient = srv.Client()

			if _, err := c.GetDeployment(WithWorkspaceID(context.Background(), wsMissing), "default", "api"); err == nil || !strings.Contains(err.Error(), "missing required scoped kubernetes token") {
				t.Fatalf("expected fail-closed error in %s=%s when workspace token missing, got %v", tc.envKey, tc.envVal, err)
			}
			if seenAuth != "" {
				t.Fatalf("expected no request sent with shared fallback token, saw auth=%q", seenAuth)
			}

			if _, err := c.GetDeployment(WithWorkspaceID(context.Background(), wsA), "default", "api"); err != nil {
				t.Fatalf("expected scoped workspace token to succeed in prod: %v", err)
			}
			if seenAuth != "Bearer scoped-tok-a" {
				t.Fatalf("expected Bearer scoped-tok-a, got %q", seenAuth)
			}
		})
	}

	// 2. Explicitly disabling KUBE_REQUIRE_WORKSPACE_TOKEN in production is refused at startup.
	for _, badVal := range []string{"false", "0", "FALSE"} {
		env := map[string]string{
			"INTERMIND_ENV":               "production",
			EnvKubeAPIURL:                 srv.URL,
			EnvKubeBearerToken:            "shared-sa-token",
			EnvKubeRequireWorkspaceToken:  badVal,
		}
		if _, err := NewKubeRESTClientFromEnv(func(k string) string { return env[k] }); err == nil {
			t.Fatalf("expected KUBE_REQUIRE_WORKSPACE_TOKEN=%q to be refused in production", badVal)
		}
	}

	// 3. Non-prod with unset KUBE_REQUIRE_WORKSPACE_TOKEN preserves backward-compatible fallback behavior.
	seenAuth = ""
	devEnv := map[string]string{
		"INTERMIND_ENV":    "development",
		EnvKubeAPIURL:      srv.URL,
		EnvKubeBearerToken: "dev-shared-token",
	}
	devClient, err := NewKubeRESTClientFromEnv(func(k string) string { return devEnv[k] })
	if err != nil || devClient == nil {
		t.Fatalf("NewKubeRESTClientFromEnv dev failed: %v", err)
	}
	devClient.httpClient = srv.Client()
	if _, err := devClient.GetDeployment(WithWorkspaceID(context.Background(), wsMissing), "default", "api"); err != nil {
		t.Fatalf("expected non-prod fallback to succeed, got %v", err)
	}
	if seenAuth != "Bearer dev-shared-token" {
		t.Fatalf("expected Bearer dev-shared-token in dev, got %q", seenAuth)
	}
}
