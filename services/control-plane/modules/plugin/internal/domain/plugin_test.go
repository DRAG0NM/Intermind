package domain_test

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/DRAG0NM/Intermind/services/control-plane/modules/plugin/internal/domain"
	"github.com/DRAG0NM/Intermind/services/control-plane/pkg/contracts"
)

func validL1Manifest() domain.PluginManifest {
	rt, _ := json.Marshal(domain.L1Runtime{
		WASMArtifact: "oci://registry.intermind.local/plugins/log-parser:1.0.0",
		SHA256:       strings.Repeat("a", 64),
		WITInterface: "intermind:plugin/parser@1.0.0",
		Engine:       "wasmtime",
		Sandbox: domain.L1Sandbox{
			MaxMemoryMB:        64,
			ExecutionTimeoutMS: 500,
		},
	})
	return domain.PluginManifest{
		APIVersion: domain.ExpectedAPIVersion,
		ID:         "log-parser",
		Name:       "Log Parser",
		Version:    "1.0.0",
		Tier:       domain.TierL1WASM,
		Capabilities: []domain.CapabilityDecl{
			{Name: "logs.parse", RiskLevel: "read"},
			{Name: "logs.simulate", RiskLevel: "simulate"},
		},
		Runtime: rt,
	}
}

func validL2Manifest() domain.PluginManifest {
	rt, _ := json.Marshal(domain.L2Runtime{
		Image:      "oci://registry.intermind.local/plugins/k8s-ops:2.1.0",
		Endpoint:   "https://k8s-ops.intermind.local:8443/mcp",
		Transport:  "streamable_http_mtls",
		HealthPath: "/readyz",
		Auth: domain.L2Auth{
			SPIFFEID:          "spiffe://intermind.local/ns/ws_prod/sa/k8s-ops",
			BiscuitOperations: []string{"read", "write"},
		},
	})
	return domain.PluginManifest{
		APIVersion: domain.ExpectedAPIVersion,
		ID:         "k8s-ops",
		Name:       "Kubernetes Ops",
		Version:    "2.1.0",
		Tier:       domain.TierL2OCIMCP,
		Capabilities: []domain.CapabilityDecl{
			{Name: "k8s.get_pods", RiskLevel: "read"},
			{Name: "k8s.restart", RiskLevel: "write", TNRContractRef: "tnr://k8s/restart/v1"},
		},
		Runtime: rt,
	}
}

func TestPluginEnumsAndValidateManifestCommon(t *testing.T) {
	if !domain.TierL1WASM.Valid() || !domain.TierL2OCIMCP.Valid() || domain.PluginTier("l3").Valid() {
		t.Fatal("unexpected PluginTier.Valid results")
	}
	for _, h := range []domain.HealthStatus{domain.HealthUnknown, domain.HealthHealthy, domain.HealthDegraded, domain.HealthUnhealthy} {
		if !h.Valid() {
			t.Fatalf("expected health status %q valid", h)
		}
	}
	if domain.HealthStatus("broken").Valid() {
		t.Fatal("expected broken health status invalid")
	}

	if err := domain.ValidateManifest(validL1Manifest()); err != nil {
		t.Fatalf("expected valid L1 manifest, got %v", err)
	}
	if err := domain.ValidateManifest(validL2Manifest()); err != nil {
		t.Fatalf("expected valid L2 manifest, got %v", err)
	}

	m := validL1Manifest()
	m.APIVersion = "v0"
	if err := domain.ValidateManifest(m); err == nil {
		t.Fatal("expected apiVersion error")
	}
	m = validL1Manifest()
	m.ID = "INVALID!"
	if err := domain.ValidateManifest(m); err == nil {
		t.Fatal("expected plugin id pattern error")
	}
	m = validL1Manifest()
	m.Version = "1.2"
	if err := domain.ValidateManifest(m); err == nil {
		t.Fatal("expected semver error")
	}
	m = validL1Manifest()
	m.Capabilities = nil
	if err := domain.ValidateManifest(m); err == nil {
		t.Fatal("expected empty capabilities error")
	}
	m = validL1Manifest()
	m.Capabilities = []domain.CapabilityDecl{
		{Name: "logs.parse", RiskLevel: "read"},
		{Name: "logs.parse", RiskLevel: "simulate"},
	}
	if err := domain.ValidateManifest(m); err == nil {
		t.Fatal("expected duplicate capability error")
	}
	m = validL2Manifest()
	m.Capabilities = []domain.CapabilityDecl{{Name: "k8s.restart", RiskLevel: "write"}}
	if err := domain.ValidateManifest(m); !errors.Is(err, domain.ErrScopeViolation) {
		t.Fatalf("expected ErrScopeViolation when write cap omits tnr_contract_ref, got %v", err)
	}
	m = validL1Manifest()
	m.Runtime = nil
	if err := domain.ValidateManifest(m); err == nil {
		t.Fatal("expected missing runtime error")
	}
}

func TestValidateL1AndL2RuntimePolicies(t *testing.T) {
	// L1 sandbox violations.
	for _, mutate := range []func(*domain.L1Runtime){
		func(r *domain.L1Runtime) { r.Sandbox.AllowFilesystem = true },
		func(r *domain.L1Runtime) { r.Sandbox.AllowNetwork = true },
		func(r *domain.L1Runtime) { r.Sandbox.AllowEnv = true },
		func(r *domain.L1Runtime) { r.Sandbox.MaxMemoryMB = 512 },
		func(r *domain.L1Runtime) { r.Sandbox.ExecutionTimeoutMS = 5 },
	} {
		var rt domain.L1Runtime
		m := validL1Manifest()
		_ = json.Unmarshal(m.Runtime, &rt)
		mutate(&rt)
		m.Runtime, _ = json.Marshal(rt)
		if err := domain.ValidateManifest(m); !errors.Is(err, domain.ErrSandboxViolation) {
			t.Fatalf("expected ErrSandboxViolation, got %v", err)
		}
	}

	// L1 rejects write capabilities and invalid sha256/engine/unknown fields.
	m := validL1Manifest()
	m.Capabilities = []domain.CapabilityDecl{{Name: "logs.delete", RiskLevel: "write", TNRContractRef: "tnr://x"}}
	if err := domain.ValidateManifest(m); !errors.Is(err, domain.ErrScopeViolation) {
		t.Fatalf("expected ErrScopeViolation for write cap on L1, got %v", err)
	}
	m = validL1Manifest()
	m.Runtime = json.RawMessage(`{"wasm_artifact":"a","wit_interface":"b","extra":true,"sandbox":{}}`)
	if err := domain.ValidateManifest(m); err == nil {
		t.Fatal("expected error for unknown L1 runtime field")
	}
	var l1rt domain.L1Runtime
	m = validL1Manifest()
	_ = json.Unmarshal(m.Runtime, &l1rt)
	l1rt.SHA256 = "not-hex"
	m.Runtime, _ = json.Marshal(l1rt)
	if err := domain.ValidateManifest(m); err == nil {
		t.Fatal("expected error for invalid sha256 digest")
	}

	// L2 policies.
	m2 := validL2Manifest()
	var l2rt domain.L2Runtime
	_ = json.Unmarshal(m2.Runtime, &l2rt)
	l2rt.Auth.SPIFFEID = "spiffe://evil.local/ns/ws/sa/x"
	m2.Runtime, _ = json.Marshal(l2rt)
	if err := domain.ValidateManifest(m2); !errors.Is(err, domain.ErrScopeViolation) {
		t.Fatalf("expected ErrScopeViolation for bad SPIFFE prefix, got %v", err)
	}

	m2 = validL2Manifest()
	_ = json.Unmarshal(m2.Runtime, &l2rt)
	l2rt.Auth.BiscuitOperations = []string{"read"}
	m2.Runtime, _ = json.Marshal(l2rt)
	if err := domain.ValidateManifest(m2); !errors.Is(err, domain.ErrScopeViolation) {
		t.Fatalf("expected ErrScopeViolation when write cap exceeds biscuit_operations, got %v", err)
	}

	m2 = validL2Manifest()
	m2.Capabilities = append(m2.Capabilities, domain.CapabilityDecl{
		Name:           "k8s.nuke",
		RiskLevel:      "destructive",
		TNRContractRef: "tnr://k8s/nuke",
	})
	if err := domain.ValidateManifest(m2); !errors.Is(err, domain.ErrScopeViolation) {
		t.Fatalf("expected ErrScopeViolation for destructive L2 capability, got %v", err)
	}

	m2 = validL2Manifest()
	_ = json.Unmarshal(m2.Runtime, &l2rt)
	l2rt.Endpoint = "ftp://bad.host/mcp"
	m2.Runtime, _ = json.Marshal(l2rt)
	if err := domain.ValidateManifest(m2); err == nil {
		t.Fatal("expected error for non-http/https endpoint")
	}

	m2 = validL2Manifest()
	_ = json.Unmarshal(m2.Runtime, &l2rt)
	l2rt.Image = ""
	l2rt.Endpoint = ""
	m2.Runtime, _ = json.Marshal(l2rt)
	if err := domain.ValidateManifest(m2); err == nil {
		t.Fatal("expected error when both image and endpoint are empty")
	}
}

func TestNewPluginRegistrationAndExtractL2Endpoint(t *testing.T) {
	ws := contracts.WorkspaceID("ws_plugin_01")
	checked := time.Date(2026, 12, 25, 11, 0, 0, 0, time.UTC)
	reg, err := domain.NewPluginRegistration("reg-1", ws, validL2Manifest(), true, "", &checked, "ok", time.Time{}, time.Time{})
	if err != nil {
		t.Fatalf("NewPluginRegistration failed: %v", err)
	}
	if reg.HealthStatus != domain.HealthUnknown || reg.PluginID != "k8s-ops" {
		t.Fatalf("unexpected registration defaults: %+v", reg)
	}
	// Mutating caller pointer must not alter stored LastHealthAt.
	checked = checked.Add(24 * time.Hour)
	if reg.LastHealthAt.Day() != 25 {
		t.Fatalf("expected LastHealthAt copy isolation, got %v", reg.LastHealthAt)
	}
	ep, hp, ok := reg.ExtractL2Endpoint()
	if !ok || ep != "https://k8s-ops.intermind.local:8443/mcp" || hp != "/readyz" {
		t.Fatalf("unexpected ExtractL2Endpoint: ep=%q hp=%q ok=%v", ep, hp, ok)
	}

	// Default health path /healthz when omitted.
	m2 := validL2Manifest()
	var rt domain.L2Runtime
	_ = json.Unmarshal(m2.Runtime, &rt)
	rt.HealthPath = ""
	m2.Runtime, _ = json.Marshal(rt)
	reg2, err := domain.NewPluginRegistration("reg-2", ws, m2, true, domain.HealthHealthy, nil, "", checked, checked)
	if err != nil {
		t.Fatal(err)
	}
	if _, hp, ok := reg2.ExtractL2Endpoint(); !ok || hp != "/healthz" {
		t.Fatalf("expected default /healthz, got hp=%q ok=%v", hp, ok)
	}

	// L1 plugin returns ok=false.
	regL1, err := domain.NewPluginRegistration("reg-3", ws, validL1Manifest(), true, domain.HealthHealthy, nil, "", checked, checked)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, ok := regL1.ExtractL2Endpoint(); ok {
		t.Fatal("expected ExtractL2Endpoint to return false for L1 plugin")
	}

	// Invalid inputs.
	if _, err := domain.NewPluginRegistration(" ", ws, validL1Manifest(), true, domain.HealthHealthy, nil, "", checked, checked); err == nil {
		t.Fatal("expected error for empty id")
	}
	if _, err := domain.NewPluginRegistration("reg-x", "bad ws", validL1Manifest(), true, domain.HealthHealthy, nil, "", checked, checked); err == nil {
		t.Fatal("expected error for invalid workspace_id")
	}
	if _, err := domain.NewPluginRegistration("reg-x", ws, validL1Manifest(), true, "bad_status", nil, "", checked, checked); err == nil {
		t.Fatal("expected error for invalid health status")
	}
}
