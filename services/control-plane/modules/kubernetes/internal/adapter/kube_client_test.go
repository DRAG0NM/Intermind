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
							"containers": []map[string]any{{"image": "registry.local/api:v7"}},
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
					"replicas": 3,
					"template": map[string]any{
						"spec": map[string]any{
							"containers": []map[string]any{{"image": "registry.local/api:v5"}},
						},
					},
				},
				"status": map[string]any{"availableReplicas": 3},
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
	if dep.Replicas != 3 || dep.Revision != 7 || dep.Image != "registry.local/api:v7" {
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

	// 3. RollbackDeployment
	rbDep, err := client.RollbackDeployment(ctx, "checkout", "api", 5)
	if err != nil {
		t.Fatalf("RollbackDeployment failed: %v", err)
	}
	if gotContentType != "application/strategic-merge-patch+json" {
		t.Fatalf("expected strategic-merge-patch+json, got %q", gotContentType)
	}
	if !strings.Contains(gotBody, `"intermind.io/rollback-target-revision":"5"`) {
		t.Fatalf("expected rollback revision annotation in patch body: %s", gotBody)
	}
	if !strings.Contains(gotBody, fixedNow.Format(time.RFC3339)) {
		t.Fatalf("expected restartedAt annotation in patch body: %s", gotBody)
	}
	if rbDep.Revision != 8 {
		t.Fatalf("unexpected rollback response: %+v", rbDep)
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
