package kernel_test

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/DRAG0NM/Intermind/services/control-plane/kernel"
	"github.com/DRAG0NM/Intermind/services/control-plane/pkg/contracts"
)

type stubAuthorizer struct {
	err error
}

func (s stubAuthorizer) Authorize(_ context.Context, _ contracts.ActorContext, _ contracts.CapabilityManifest, _ kernel.InvokeRequest) error {
	return s.err
}

func sampleWriteManifest() contracts.CapabilityManifest {
	return contracts.CapabilityManifest{
		Capability:   "k8s.rollout_rollback",
		RiskLevel:    contracts.RiskWrite,
		RequiresHITL: true,
		TNR: &contracts.TnrContract{
			RequiresIdempotencyKey:      true,
			RequiresTargetVersion:       true,
			SupportsDryRun:              true,
			PreSnapshotTool:             "k8s.capture_deployment_snapshot",
			RollbackTool:                "k8s.restore_deployment_snapshot",
			DefaultObservationWindowSec: 180,
			RollbackTimeoutSec:          60,
			InvariantChecks: []contracts.InvariantCheck{
				{Metric: "http_5xx_rate", Op: "<", Threshold: 0.01},
			},
		},
	}
}

func TestCapabilityRegistryLifecycle(t *testing.T) {
	reg := kernel.NewCapabilityRegistry(nil)

	// Reject write capability missing TNR contract.
	err := reg.Register(contracts.CapabilityManifest{
		Capability: "k8s.bad_write",
		RiskLevel:  contracts.RiskWrite,
	}, func(_ context.Context, _ contracts.ActorContext, _ kernel.InvokeRequest) (kernel.InvokeResponse, error) {
		return kernel.InvokeResponse{Status: "ok"}, nil
	})
	if err == nil {
		t.Fatalf("expected invalid write capability registration to fail")
	}

	// Register read + valid write capability.
	if err := reg.Register(contracts.CapabilityManifest{
		Capability: "system.ping",
		RiskLevel:  contracts.RiskRead,
	}, func(_ context.Context, _ contracts.ActorContext, _ kernel.InvokeRequest) (kernel.InvokeResponse, error) {
		return kernel.InvokeResponse{Status: "ok", ResultJSON: `{"pong":true}`}, nil
	}); err != nil {
		t.Fatalf("register system.ping failed: %v", err)
	}

	if err := reg.Register(sampleWriteManifest(), func(_ context.Context, _ contracts.ActorContext, _ kernel.InvokeRequest) (kernel.InvokeResponse, error) {
		return kernel.InvokeResponse{Status: "ok", SnapshotID: "snap_01"}, nil
	}); err != nil {
		t.Fatalf("register k8s.rollout_rollback failed: %v", err)
	}

	// Duplicate registration rejected.
	if err := reg.Register(contracts.CapabilityManifest{
		Capability: "system.ping",
		RiskLevel:  contracts.RiskRead,
	}, func(_ context.Context, _ contracts.ActorContext, _ kernel.InvokeRequest) (kernel.InvokeResponse, error) {
		return kernel.InvokeResponse{Status: "ok"}, nil
	}); err == nil {
		t.Fatalf("expected duplicate registration to fail")
	}

	// Discover returns sorted list.
	caps := reg.Discover()
	if len(caps) != 2 || caps[0].Capability != "k8s.rollout_rollback" || caps[1].Capability != "system.ping" {
		t.Fatalf("unexpected discover order: %+v", caps)
	}

	// Invoke write without idempotency key is denied.
	resp, err := reg.Invoke(context.Background(), contracts.ActorContext{WorkspaceID: "ws_prod_01"}, kernel.InvokeRequest{
		WorkspaceID:   "ws_prod_01",
		Capability:    "k8s.rollout_rollback",
		TargetVersion: "rev41",
	})
	if err == nil || resp.ErrorCode != "TNR_IDEMPOTENCY_KEY_REQUIRED" {
		t.Fatalf("expected TNR_IDEMPOTENCY_KEY_REQUIRED, got resp=%+v err=%v", resp, err)
	}

	// Invoke write without target version is denied.
	resp, err = reg.Invoke(context.Background(), contracts.ActorContext{WorkspaceID: "ws_prod_01"}, kernel.InvokeRequest{
		WorkspaceID:    "ws_prod_01",
		Capability:     "k8s.rollout_rollback",
		IdempotencyKey: "idem_01",
	})
	if err == nil || resp.ErrorCode != "TNR_TARGET_VERSION_REQUIRED" {
		t.Fatalf("expected TNR_TARGET_VERSION_REQUIRED, got resp=%+v err=%v", resp, err)
	}

	// Whitespace-only idempotency key is denied.
	resp, err = reg.Invoke(context.Background(), contracts.ActorContext{WorkspaceID: "ws_prod_01"}, kernel.InvokeRequest{
		WorkspaceID:    "ws_prod_01",
		Capability:     "k8s.rollout_rollback",
		IdempotencyKey: "   \t\n",
		TargetVersion:  "rev41",
	})
	if err == nil || resp.Status != "denied" || resp.ErrorCode != "TNR_IDEMPOTENCY_KEY_REQUIRED" {
		t.Fatalf("expected TNR_IDEMPOTENCY_KEY_REQUIRED for whitespace idempotency_key, got resp=%+v err=%v", resp, err)
	}

	// Whitespace-only target version is denied.
	resp, err = reg.Invoke(context.Background(), contracts.ActorContext{WorkspaceID: "ws_prod_01"}, kernel.InvokeRequest{
		WorkspaceID:    "ws_prod_01",
		Capability:     "k8s.rollout_rollback",
		IdempotencyKey: "idem_01",
		TargetVersion:  "  \t ",
	})
	if err == nil || resp.Status != "denied" || resp.ErrorCode != "TNR_TARGET_VERSION_REQUIRED" {
		t.Fatalf("expected TNR_TARGET_VERSION_REQUIRED for whitespace target_version, got resp=%+v err=%v", resp, err)
	}

	// Invalid/empty WorkspaceID is denied.
	resp, err = reg.Invoke(context.Background(), contracts.ActorContext{WorkspaceID: "ws_prod_01"}, kernel.InvokeRequest{
		Capability: "system.ping",
	})
	if err == nil || resp.Status != "denied" || resp.ErrorCode != "INVALID_WORKSPACE_ID" {
		t.Fatalf("expected INVALID_WORKSPACE_ID, got resp=%+v err=%v", resp, err)
	}

	// Oversized ArgumentsJSON is denied.
	resp, err = reg.Invoke(context.Background(), contracts.ActorContext{WorkspaceID: "ws_prod_01"}, kernel.InvokeRequest{
		WorkspaceID:   "ws_prod_01",
		Capability:    "system.ping",
		ArgumentsJSON: strings.Repeat("x", kernel.MaxCapabilityArgumentsBytes+1),
	})
	if err == nil || resp.Status != "denied" || resp.ErrorCode != "ARGUMENTS_TOO_LARGE" {
		t.Fatalf("expected ARGUMENTS_TOO_LARGE, got resp=%+v err=%v", resp, err)
	}

	// Invoke write with both succeeds.
	resp, err = reg.Invoke(context.Background(), contracts.ActorContext{WorkspaceID: "ws_prod_01"}, kernel.InvokeRequest{
		WorkspaceID:    "ws_prod_01",
		Capability:     "k8s.rollout_rollback",
		IdempotencyKey: "idem_01",
		TargetVersion:  "rev41",
	})
	if err != nil || resp.Status != "ok" || resp.SnapshotID != "snap_01" {
		t.Fatalf("unexpected write invoke result: resp=%+v err=%v", resp, err)
	}
}

func TestCapabilityRegistryBiscuitHook(t *testing.T) {
	reg := kernel.NewCapabilityRegistry(stubAuthorizer{err: errors.New("expired token")})
	if err := reg.Register(contracts.CapabilityManifest{
		Capability: "system.ping",
		RiskLevel:  contracts.RiskRead,
	}, func(_ context.Context, _ contracts.ActorContext, _ kernel.InvokeRequest) (kernel.InvokeResponse, error) {
		return kernel.InvokeResponse{Status: "ok"}, nil
	}); err != nil {
		t.Fatalf("register failed: %v", err)
	}

	resp, err := reg.Invoke(context.Background(), contracts.ActorContext{WorkspaceID: "ws_prod_01"}, kernel.InvokeRequest{
		WorkspaceID: "ws_prod_01",
		Capability:  "system.ping",
	})
	if !errors.Is(err, kernel.ErrUnauthorized) || resp.Status != "denied" {
		t.Fatalf("expected ErrUnauthorized/denied, got resp=%+v err=%v", resp, err)
	}
}
