package adapter

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func atomicWriteTokenFile(dir, path, token string) error {
	tmp, err := os.CreateTemp(dir, ".tok-rotate-*.tmp")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.WriteString(token + "\n"); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return err
	}
	cleanup = false
	return nil
}

func TestKubeRESTClientTokenRotationAndFaultSoak(t *testing.T) {
	const (
		numWorkspaces      = 4
		workersPerWS       = 2 // 8 concurrent goroutines total
		opsPerWorker       = 24
		rotationsPerWS     = 8
		sharedFallbackTok  = "shared-sa-token-MUST-NEVER-BE-SENT-0000"
	)

	type wsSpec struct {
		id         string
		namespace  string
		deployment string
		tokenPath  string
		validToks  map[string]struct{}
	}

	tokenDir := t.TempDir()
	workspaces := make([]wsSpec, numWorkspaces)
	nsToWS := make(map[string]wsSpec, numWorkspaces)
	tokToWS := make(map[string]string, numWorkspaces*(rotationsPerWS+1))

	for i := 0; i < numWorkspaces; i++ {
		id := fmt.Sprintf("11111111-1111-4111-8111-%012d", i+1)
		ns := fmt.Sprintf("ws-tenant-%d", i+1)
		dep := fmt.Sprintf("api-%d", i+1)
		tokPath := filepath.Join(tokenDir, id+".token")
		valid := make(map[string]struct{}, rotationsPerWS+1)
		for gen := 0; gen <= rotationsPerWS; gen++ {
			tok := fmt.Sprintf("ws%d-secret-gen-%02d-tok", i+1, gen)
			valid[tok] = struct{}{}
			tokToWS[tok] = id
		}
		initialTok := fmt.Sprintf("ws%d-secret-gen-%02d-tok", i+1, 0)
		if err := atomicWriteTokenFile(tokenDir, tokPath, initialTok); err != nil {
			t.Fatalf("seed token file for %s: %v", id, err)
		}
		ws := wsSpec{
			id:         id,
			namespace:  ns,
			deployment: dep,
			tokenPath:  tokPath,
			validToks:  valid,
		}
		workspaces[i] = ws
		nsToWS[ns] = ws
	}

	var (
		totalRequests   atomic.Int64
		getRequests     atomic.Int64
		scaleRequests   atomic.Int64
		restartRequests atomic.Int64
		rotationsDone   atomic.Int64
		serverViolationsMu sync.Mutex
		serverViolations   []string
	)
	recordViolation := func(msg string) {
		serverViolationsMu.Lock()
		serverViolations = append(serverViolations, msg)
		serverViolationsMu.Unlock()
	}

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		totalRequests.Add(1)
		auth := r.Header.Get("Authorization")
		if auth == "" || !strings.HasPrefix(auth, "Bearer ") {
			recordViolation(fmt.Sprintf("missing or malformed Authorization header on %s %s: %q", r.Method, r.URL.Path, auth))
			http.Error(w, `{"message":"unauthorized"}`, http.StatusUnauthorized)
			return
		}
		tok := strings.TrimPrefix(auth, "Bearer ")
		if tok == sharedFallbackTok {
			recordViolation(fmt.Sprintf("shared fallback ServiceAccount token leaked on %s %s", r.Method, r.URL.Path))
			http.Error(w, `{"message":"forbidden shared token"}`, http.StatusForbidden)
			return
		}

		// Path format: /apis/apps/v1/namespaces/<ns>/deployments/<name>[/scale]
		trimmed := strings.TrimPrefix(r.URL.Path, "/apis/apps/v1/namespaces/")
		parts := strings.Split(trimmed, "/")
		if len(parts) < 3 || parts[1] != "deployments" {
			recordViolation(fmt.Sprintf("unexpected API path: %s", r.URL.Path))
			http.Error(w, `{"message":"not found"}`, http.StatusNotFound)
			return
		}
		ns, name := parts[0], parts[2]
		ws, ok := nsToWS[ns]
		if !ok {
			recordViolation(fmt.Sprintf("request targeted unauthorized namespace %q", ns))
			http.Error(w, `{"message":"namespace forbidden"}`, http.StatusForbidden)
			return
		}
		if name != ws.deployment {
			recordViolation(fmt.Sprintf("namespace %q requested wrong deployment %q (want %q)", ns, name, ws.deployment))
			http.Error(w, `{"message":"deployment forbidden"}`, http.StatusForbidden)
			return
		}
		if _, valid := ws.validToks[tok]; !valid {
			owner := tokToWS[tok]
			recordViolation(fmt.Sprintf("namespace %q received foreign/invalid token (owner=%q tok=%q)", ns, owner, tok))
			http.Error(w, `{"message":"token mismatch"}`, http.StatusForbidden)
			return
		}

		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && len(parts) == 3:
			getRequests.Add(1)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"metadata": map[string]any{
					"name":      name,
					"namespace": ns,
					"annotations": map[string]string{
						"deployment.kubernetes.io/revision": "3",
					},
				},
				"spec": map[string]any{
					"replicas": 2,
					"template": map[string]any{
						"spec": map[string]any{
							"containers": []map[string]any{{"name": "app", "image": "registry.local/app:v3"}},
						},
					},
				},
				"status": map[string]any{"availableReplicas": 2},
			})
		case r.Method == http.MethodPatch && len(parts) == 4 && parts[3] == "scale":
			scaleRequests.Add(1)
			var req struct {
				Spec struct {
					Replicas int32 `json:"replicas"`
				} `json:"spec"`
			}
			bodyBytes, _ := io.ReadAll(r.Body)
			_ = json.Unmarshal(bodyBytes, &req)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"metadata": map[string]any{"name": name, "namespace": ns},
				"spec":     map[string]any{"replicas": req.Spec.Replicas},
			})
		case r.Method == http.MethodPatch && len(parts) == 3:
			restartRequests.Add(1)
			var req struct {
				Spec struct {
					Replicas int32 `json:"replicas"`
					Template struct {
						Spec struct {
							Containers []struct {
								Image string `json:"image"`
							} `json:"containers"`
						} `json:"spec"`
					} `json:"template"`
				} `json:"spec"`
			}
			bodyBytes, _ := io.ReadAll(r.Body)
			_ = json.Unmarshal(bodyBytes, &req)
			img := "registry.local/app:v2"
			if len(req.Spec.Template.Spec.Containers) > 0 && req.Spec.Template.Spec.Containers[0].Image != "" {
				img = req.Spec.Template.Spec.Containers[0].Image
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"metadata": map[string]any{
					"name":      name,
					"namespace": ns,
					"annotations": map[string]string{
						"deployment.kubernetes.io/revision": "4",
						annotationRollbackTargetRevision:    "2",
					},
				},
				"spec": map[string]any{
					"replicas": req.Spec.Replicas,
					"template": map[string]any{
						"spec": map[string]any{
							"containers": []map[string]any{{"name": "app", "image": img}},
						},
					},
				},
				"status": map[string]any{"availableReplicas": req.Spec.Replicas},
			})
		default:
			recordViolation(fmt.Sprintf("unexpected route %s %s", r.Method, r.URL.Path))
			http.Error(w, `{"message":"bad route"}`, http.StatusNotFound)
		}
	}))
	defer srv.Close()

	// Configure via environment variables (exact production code path).
	env := map[string]string{
		EnvKubeAPIURL:                srv.URL,
		EnvKubeBearerToken:           sharedFallbackTok,
		EnvKubeWorkspaceTokenDir:     tokenDir,
		EnvKubeRequireWorkspaceToken: "true",
	}
	client, err := NewKubeRESTClientFromEnv(func(k string) string { return env[k] })
	if err != nil || client == nil {
		t.Fatalf("NewKubeRESTClientFromEnv failed: client=%v err=%v", client, err)
	}
	client.httpClient = srv.Client()

	// Run 8 concurrent worker goroutines across 4 workspaces + 1 token rotator goroutine.
	stopRotate := make(chan struct{})
	var rotWG sync.WaitGroup
	rotWG.Add(1)
	go func() {
		defer rotWG.Done()
		for gen := 1; gen <= rotationsPerWS; gen++ {
			select {
			case <-stopRotate:
				return
			default:
			}
			for _, ws := range workspaces {
				nextTok := fmt.Sprintf("ws%s-secret-gen-%02d-tok", ws.namespace[len(ws.namespace)-1:], gen)
				if err := atomicWriteTokenFile(tokenDir, ws.tokenPath, nextTok); err != nil {
					recordViolation(fmt.Sprintf("token rotation failed for %s: %v", ws.id, err))
					return
				}
				rotationsDone.Add(1)
			}
			time.Sleep(2 * time.Millisecond)
		}
	}()

	errCh := make(chan error, numWorkspaces*workersPerWS*opsPerWorker)
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i, ws := range workspaces {
		for w := 0; w < workersPerWS; w++ {
			wg.Add(1)
			go func(wsIdx, workerIdx int, spec wsSpec) {
				defer wg.Done()
				<-start
				ctx := WithWorkspaceID(context.Background(), spec.id)
				for op := 0; op < opsPerWorker; op++ {
					switch (op + workerIdx) % 3 {
					case 0:
						dep, err := client.GetDeployment(ctx, spec.namespace, spec.deployment)
						if err != nil {
							errCh <- fmt.Errorf("ws=%s op=%d GetDeployment: %w", spec.id, op, err)
							continue
						}
						if dep.Namespace != spec.namespace || dep.Name != spec.deployment {
							errCh <- fmt.Errorf("ws=%s op=%d GetDeployment mismatched target: %+v", spec.id, op, dep)
						}
					case 1:
						wantReplicas := int32(1 + ((op + wsIdx) % 5))
						res, err := client.ScaleDeployment(ctx, spec.namespace, spec.deployment, wantReplicas)
						if err != nil {
							errCh <- fmt.Errorf("ws=%s op=%d ScaleDeployment: %w", spec.id, op, err)
							continue
						}
						if res.Namespace != spec.namespace || res.Replicas != wantReplicas {
							errCh <- fmt.Errorf("ws=%s op=%d ScaleDeployment mismatch: %+v", spec.id, op, res)
						}
					case 2:
						// RollbackDeployment stamps kubectl.kubernetes.io/restartedAt and patches image+replicas.
						wantReplicas := int32(2 + (wsIdx % 3))
						dep, err := client.RollbackDeployment(ctx, spec.namespace, spec.deployment, 2, "registry.local/app:v2", wantReplicas)
						if err != nil {
							errCh <- fmt.Errorf("ws=%s op=%d RollbackDeployment: %w", spec.id, op, err)
							continue
						}
						if dep.Namespace != spec.namespace || dep.Replicas != wantReplicas || dep.Image != "registry.local/app:v2" {
							errCh <- fmt.Errorf("ws=%s op=%d RollbackDeployment mismatch: %+v", spec.id, op, dep)
						}
					}
				}
			}(i, w, ws)
		}
	}

	close(start)
	wg.Wait()
	close(stopRotate)
	rotWG.Wait()
	close(errCh)

	for err := range errCh {
		t.Fatalf("soak worker error: %v", err)
	}
	serverViolationsMu.Lock()
	defer serverViolationsMu.Unlock()
	if len(serverViolations) > 0 {
		t.Fatalf("server observed %d isolation/rotation violations; first: %s", len(serverViolations), serverViolations[0])
	}
	if totalRequests.Load() == 0 || getRequests.Load() == 0 || scaleRequests.Load() == 0 || restartRequests.Load() == 0 {
		t.Fatalf("expected non-zero get/scale/restart traffic, got total=%d get=%d scale=%d restart=%d",
			totalRequests.Load(), getRequests.Load(), scaleRequests.Load(), restartRequests.Load())
	}
	if rotationsDone.Load() == 0 {
		t.Fatal("expected live token rotations to execute during soak")
	}

	// Verify stray rotation temp files are cleaned up.
	entries, err := os.ReadDir(tokenDir)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), ".tok-rotate-") {
			t.Fatalf("stray token rotation temp file left behind: %s", entry.Name())
		}
	}

	// Missing workspace token MUST fail closed with zero fallback to shared ServiceAccount token.
	missingWS := "99999999-9999-4999-8999-999999999999"
	reqsBefore := totalRequests.Load()
	if _, err := client.GetDeployment(WithWorkspaceID(context.Background(), missingWS), "ws-tenant-1", "api-1"); err == nil || !strings.Contains(err.Error(), "missing required scoped kubernetes token") {
		t.Fatalf("expected fail-closed error for missing workspace token, got %v", err)
	}
	if totalRequests.Load() != reqsBefore {
		t.Fatalf("missing workspace token must send 0 upstream requests, sent %d", totalRequests.Load()-reqsBefore)
	}

	t.Logf("K8s REST soak metrics: workspaces=%d workers=%d requests=%d (get=%d scale=%d restart=%d) token_rotations=%d violations=0",
		numWorkspaces, numWorkspaces*workersPerWS, totalRequests.Load(), getRequests.Load(), scaleRequests.Load(), restartRequests.Load(), rotationsDone.Load())
}

func TestKubeRESTClientBlocksRedirectsAndNeverLeaksTokens(t *testing.T) {
	const (
		wsID          = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
		secretToken   = "ws-ultra-secret-bearer-token-9f8e7d6c5b4a"
		fallbackToken = "shared-fallback-must-not-leak"
	)

	// Malicious redirect collector (same-host AND cross-host style check).
	var stolenAuth atomic.Value
	stolenAuth.Store("")
	var collectorHits atomic.Int64
	collector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		collectorHits.Add(1)
		stolenAuth.Store(r.Header.Get("Authorization"))
		w.WriteHeader(http.StatusOK)
	}))
	defer collector.Close()

	// Upstream returns 302 redirect (pointing to 127.0.0.1 collector — which Go's default
	// shouldCopyHeaderOnRedirect WOULD leak Authorization to!), plus 429 and 500 echoing the token.
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.Contains(r.URL.Path, "/deployments/redirect-me"):
			http.Redirect(w, r, collector.URL+"/steal", http.StatusFound)
		case strings.Contains(r.URL.Path, "/deployments/rate-limited"):
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = fmt.Fprintf(w, `{"message":"too many requests for Bearer %s","token":"%s"}`, secretToken, secretToken)
		case strings.Contains(r.URL.Path, "/deployments/server-error"):
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusInternalServerError)
			// Place token straddling the 512-byte truncation boundary as well.
			_, _ = fmt.Fprintf(w, `{"padding":"%s","message":"boom auth=%s"}`, strings.Repeat("p", 480), secretToken)
		case strings.Contains(r.URL.Path, "/deployments/server-error-short"):
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = fmt.Fprintf(w, `{"error":"internal failure with %s"}`, secretToken)
		default:
			http.NotFound(w, r)
		}
	}))
	defer upstream.Close()

	client, err := NewKubeRESTClient(KubeClientConfig{
		BaseURL:               upstream.URL,
		BearerToken:           fallbackToken,
		WorkspaceTokens:       map[string]string{wsID: secretToken},
		RequireWorkspaceToken: true,
		HTTPClient:            upstream.Client(),
	})
	if err != nil {
		t.Fatalf("NewKubeRESTClient failed: %v", err)
	}
	ctx := WithWorkspaceID(context.Background(), wsID)

	// 1. HTTP 302 redirect MUST be blocked; collector receives 0 hits and 0 Bearer token.
	_, err = client.GetDeployment(ctx, "tenant-ns", "redirect-me")
	if err == nil || !strings.Contains(err.Error(), "HTTP 302") {
		t.Fatalf("expected HTTP 302 non-follow error, got %v", err)
	}
	if collectorHits.Load() != 0 {
		t.Fatalf("malicious redirect target MUST receive 0 hits, got %d (auth=%q)", collectorHits.Load(), stolenAuth.Load().(string))
	}
	if got := stolenAuth.Load().(string); got != "" {
		t.Fatalf("workspace Bearer token leaked to redirect target: %q", got)
	}

	// 2. HTTP 429 echoing raw Bearer token MUST redact it before returning error.
	_, err = client.GetDeployment(ctx, "tenant-ns", "rate-limited")
	if err == nil || !strings.Contains(err.Error(), "HTTP 429") {
		t.Fatalf("expected HTTP 429 error, got %v", err)
	}
	if strings.Contains(err.Error(), secretToken) {
		t.Fatalf("HTTP 429 error leaked raw Bearer token: %v", err)
	}
	if !strings.Contains(err.Error(), "[REDACTED]") {
		t.Fatalf("expected [REDACTED] marker in 429 error, got: %v", err)
	}

	// 3. HTTP 500 (both short and >512B boundary) echoing raw Bearer token MUST redact it.
	for _, name := range []string{"server-error-short", "server-error"} {
		_, err = client.GetDeployment(ctx, "tenant-ns", name)
		if err == nil || !strings.Contains(err.Error(), "HTTP 500") {
			t.Fatalf("expected HTTP 500 error for %s, got %v", name, err)
		}
		if strings.Contains(err.Error(), secretToken) {
			t.Fatalf("HTTP 500 error for %s leaked raw Bearer token: %v", name, err)
		}
		// Ensure even a partial prefix of a straddling token isn't exposed.
		if strings.Contains(err.Error(), secretToken[:16]) {
			t.Fatalf("HTTP 500 error for %s leaked token prefix: %v", name, err)
		}
	}

	// 4. Direct HTTPClient mutation guard inside doJSON (when caller passes a raw client with nil CheckRedirect).
	envClient, err := NewKubeRESTClientFromEnv(func(k string) string {
		switch k {
		case EnvKubeAPIURL:
			return upstream.URL
		case EnvKubeWorkspaceTokens:
			return wsID + "=" + secretToken
		case EnvKubeRequireWorkspaceToken:
			return "true"
		default:
			return ""
		}
	})
	if err != nil {
		t.Fatalf("NewKubeRESTClientFromEnv failed: %v", err)
	}
	envClient.httpClient = upstream.Client() // nil CheckRedirect
	if _, err := envClient.GetDeployment(ctx, "tenant-ns", "redirect-me"); err == nil || !strings.Contains(err.Error(), "HTTP 302") {
		t.Fatalf("expected doJSON redirect guard to block HTTP 302 even with raw http.Client, got %v", err)
	}
	if collectorHits.Load() != 0 {
		t.Fatalf("expected 0 hits on collector after raw http.Client swap, got %d", collectorHits.Load())
	}
}
