package app_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/DRAG0NM/Intermind/services/control-plane/modules/plugin/internal/app"
	"github.com/DRAG0NM/Intermind/services/control-plane/modules/plugin/internal/domain"
	"github.com/DRAG0NM/Intermind/services/control-plane/pkg/contracts"
)

func makeSoakL1Manifest(id string) domain.PluginManifest {
	rt, _ := json.Marshal(domain.L1Runtime{
		WASMArtifact: fmt.Sprintf("oci://registry.intermind.local/plugins/%s:1.0.0", id),
		WITInterface: "intermind:plugin/reader@1.0.0",
		Engine:       "wasmtime",
		Sandbox: domain.L1Sandbox{
			AllowFilesystem:    false,
			AllowNetwork:       false,
			AllowEnv:           false,
			MaxMemoryMB:        32,
			ExecutionTimeoutMS: 500,
		},
	})
	return domain.PluginManifest{
		APIVersion: domain.ExpectedAPIVersion,
		ID:         id,
		Name:       "Soak L1 " + id,
		Version:    "1.0.0",
		Tier:       domain.TierL1WASM,
		Capabilities: []domain.CapabilityDecl{
			{Name: "soak.inspect", RiskLevel: "read"},
		},
		Runtime: rt,
	}
}

func TestPluginConcurrentSoakAndSSRFIsolation(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	checker := app.NewHTTPHealthChecker(2 * time.Second)
	svc := app.NewService(nil, checker)

	workspaces := []contracts.WorkspaceID{
		"ws_plugin_soak_alpha",
		"ws_plugin_soak_beta",
		"ws_plugin_soak_gamma",
		"ws_plugin_soak_delta",
	}

	// Every target is rejected before any outbound dial/DNS lookup (scheme, credentials, loopback, private/CGNAT/link-local/IPv6 CIDR).
	blockedEndpoints := []string{
		"http://example.com/mcp",
		"https://127.0.0.1:8443/mcp",
		"https://localhost:8443/mcp",
		"https://localhost.:8443/mcp",
		"https://sub.localhost:8443/mcp",
		"https://10.0.0.1:8443/mcp",
		"https://100.64.0.1:8443/mcp",
		"https://172.16.0.5:8443/mcp",
		"https://192.168.1.10:8443/mcp",
		"https://169.254.169.254/latest/meta-data",
		"https://198.18.0.1:8443/mcp",
		"https://0.0.0.0:8443/mcp",
		"https://[::1]:8443/mcp",
		"https://[::ffff:127.0.0.1]:8443/mcp",
		"https://[::ffff:169.254.169.254]/latest/meta-data",
		"https://[fc00::1]:8443/mcp",
		"https://[fe80::1]:8443/mcp",
		"https://user:pass@example.com/mcp",
	}

	const totalWorkers = 16

	var (
		mu             sync.Mutex
		totalRegs      int
		totalProbed    int
		totalSSRFBlock int
		crossWSLeaks   int
		crossWSDenied  int
		wg             sync.WaitGroup
	)
	errCh := make(chan error, totalWorkers)
	start := make(chan struct{})

	for w := 0; w < totalWorkers; w++ {
		wg.Add(1)
		go func(workerID int) {
			defer wg.Done()
			ws := workspaces[workerID%len(workspaces)]
			otherWS := workspaces[(workerID+1)%len(workspaces)]
			wsPrefix := fmt.Sprintf("w%02d-", workerID)

			<-start

			// Register & probe one L1 WASM plugin per worker.
			l1ID := fmt.Sprintf("%sl1-reader", wsPrefix)
			if _, err := svc.RegisterPlugin(ctx, ws, makeSoakL1Manifest(l1ID)); err != nil {
				errCh <- fmt.Errorf("worker %d register L1 %s: %w", workerID, l1ID, err)
				return
			}
			l1Checked, err := svc.CheckHealth(ctx, ws, l1ID)
			if err != nil {
				errCh <- fmt.Errorf("worker %d probe L1 %s: %w", workerID, l1ID, err)
				return
			}
			if l1Checked.HealthStatus != domain.HealthUnknown {
				errCh <- fmt.Errorf("worker %d L1 %s expected HealthUnknown, got %q", workerID, l1ID, l1Checked.HealthStatus)
				return
			}
			mu.Lock()
			totalRegs++
			totalProbed++
			mu.Unlock()

			// Register, list, cross-workspace verify, and SSRF-probe every blocked endpoint.
			for i, ep := range blockedEndpoints {
				pluginID := fmt.Sprintf("%sssrf-%02d", wsPrefix, i)
				reg, err := svc.RegisterPlugin(ctx, ws, makeL2Manifest(pluginID, ep))
				if err != nil {
					errCh <- fmt.Errorf("worker %d register %s (%s): %w", workerID, pluginID, ep, err)
					return
				}
				if reg.WorkspaceID != ws {
					mu.Lock()
					crossWSLeaks++
					mu.Unlock()
					errCh <- fmt.Errorf("worker %d workspace mismatch on register: got %s, want %s", workerID, reg.WorkspaceID, ws)
					return
				}

				probed, err := svc.CheckHealth(ctx, ws, pluginID)
				if err != nil {
					errCh <- fmt.Errorf("worker %d CheckHealth %s (%s): %w", workerID, pluginID, ep, err)
					return
				}
				if probed.HealthStatus != domain.HealthUnhealthy {
					errCh <- fmt.Errorf("worker %d expected HealthUnhealthy for SSRF/insecure %q, got %q (%s)",
						workerID, ep, probed.HealthStatus, probed.LastHealthMsg)
					return
				}

				// Cross-workspace get/delete must fail with ErrPluginNotFound.
				if _, err := svc.GetPlugin(ctx, otherWS, pluginID); !errors.Is(err, app.ErrPluginNotFound) {
					mu.Lock()
					crossWSLeaks++
					mu.Unlock()
					errCh <- fmt.Errorf("worker %d cross-workspace GetPlugin leaked %s from %s to %s: %v",
						workerID, pluginID, ws, otherWS, err)
					return
				}
				if err := svc.DeletePlugin(ctx, otherWS, pluginID); !errors.Is(err, app.ErrPluginNotFound) {
					mu.Lock()
					crossWSLeaks++
					mu.Unlock()
					errCh <- fmt.Errorf("worker %d cross-workspace DeletePlugin allowed %s from %s via %s: %v",
						workerID, pluginID, ws, otherWS, err)
					return
				}

				// ListPlugins in own workspace must NEVER contain another workspace's registration.
				listed, err := svc.ListPlugins(ctx, ws, "")
				if err != nil {
					errCh <- fmt.Errorf("worker %d ListPlugins: %w", workerID, err)
					return
				}
				for _, item := range listed {
					if item.WorkspaceID != ws {
						mu.Lock()
						crossWSLeaks++
						mu.Unlock()
						errCh <- fmt.Errorf("worker %d ListPlugins leaked item %s belonging to %s into %s",
							workerID, item.PluginID, item.WorkspaceID, ws)
						return
					}
				}

				mu.Lock()
				totalRegs++
				totalProbed++
				totalSSRFBlock++
				crossWSDenied += 2
				mu.Unlock()
			}

			// Verify L2 tier filter returns only L2 plugins and zero foreign workspace entries.
			l2Only, err := svc.ListPlugins(ctx, ws, domain.TierL2OCIMCP)
			if err != nil {
				errCh <- fmt.Errorf("worker %d ListPlugins(L2): %w", workerID, err)
				return
			}
			for _, item := range l2Only {
				if item.WorkspaceID != ws || item.Tier != domain.TierL2OCIMCP {
					mu.Lock()
					crossWSLeaks++
					mu.Unlock()
					errCh <- fmt.Errorf("worker %d ListPlugins(L2) returned invalid entry ws=%s tier=%s",
						workerID, item.WorkspaceID, item.Tier)
					return
				}
			}

			// Cleanup worker's own registrations.
			for i := range blockedEndpoints {
				pluginID := fmt.Sprintf("%sssrf-%02d", wsPrefix, i)
				if err := svc.DeletePlugin(ctx, ws, pluginID); err != nil {
					errCh <- fmt.Errorf("worker %d cleanup delete %s: %w", workerID, pluginID, err)
					return
				}
			}
			if err := svc.DeletePlugin(ctx, ws, l1ID); err != nil {
				errCh <- fmt.Errorf("worker %d cleanup delete L1 %s: %w", workerID, l1ID, err)
				return
			}
		}(w)
	}

	close(start)
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatal(err)
	}

	wantSSRF := totalWorkers * len(blockedEndpoints)
	wantTotal := wantSSRF + totalWorkers
	if totalRegs != wantTotal || totalProbed != wantTotal {
		t.Fatalf("unexpected plugin soak counts: regs=%d probed=%d want=%d", totalRegs, totalProbed, wantTotal)
	}
	if totalSSRFBlock != wantSSRF {
		t.Fatalf("unexpected SSRF blocked count: got %d, want %d", totalSSRFBlock, wantSSRF)
	}
	if crossWSLeaks != 0 {
		t.Fatalf("expected 0 cross-workspace leaks, got %d", crossWSLeaks)
	}
	if crossWSDenied != wantSSRF*2 {
		t.Fatalf("unexpected cross-workspace denial count: got %d, want %d", crossWSDenied, wantSSRF*2)
	}
	for _, ws := range workspaces {
		rem, err := svc.ListPlugins(ctx, ws, "")
		if err != nil {
			t.Fatalf("post-soak ListPlugins(%s): %v", ws, err)
		}
		if len(rem) != 0 {
			t.Fatalf("expected 0 remaining plugins in %s after cleanup, got %d", ws, len(rem))
		}
	}
	t.Logf("plugin soak ok: workers=%d workspaces=%d regs=%d probed=%d ssrf_blocked=%d cross_ws_denied=%d leaks=0",
		totalWorkers, len(workspaces), totalRegs, totalProbed, totalSSRFBlock, crossWSDenied)
}
