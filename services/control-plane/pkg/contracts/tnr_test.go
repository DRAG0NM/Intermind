package contracts_test

import (
	"encoding/json"
	"testing"

	"github.com/intermind-ai/intermind/v2/services/control-plane/pkg/contracts"
)

func validTNRContract() *contracts.TnrContract {
	return &contracts.TnrContract{
		RequiresIdempotencyKey:      true,
		RequiresTargetVersion:       true,
		SupportsDryRun:              true,
		PreSnapshotTool:             "k8s.capture_deployment_snapshot",
		RollbackTool:                "k8s.restore_deployment_snapshot",
		DefaultObservationWindowSec: 180,
		RollbackTimeoutSec:          60,
		InvariantChecks: []contracts.InvariantCheck{
			{Metric: "http_5xx_rate", Op: "<", Threshold: 0.01},
			{Metric: "pg_active_conns_ratio", Op: "<", Threshold: 0.80},
		},
	}
}

func TestValidateTnrContract(t *testing.T) {
	tests := []struct {
		name     string
		manifest contracts.CapabilityManifest
		wantErr  bool
	}{
		{
			name: "read capability without TNR is valid",
			manifest: contracts.CapabilityManifest{
				Capability: "system.ping",
				RiskLevel:  contracts.RiskRead,
			},
			wantErr: false,
		},
		{
			name: "simulate capability without TNR is valid",
			manifest: contracts.CapabilityManifest{
				Capability: "k8s.diff_manifest",
				RiskLevel:  contracts.RiskSimulate,
			},
			wantErr: false,
		},
		{
			name: "write capability with complete TNR is valid",
			manifest: contracts.CapabilityManifest{
				Capability:   "k8s.rollout_rollback",
				RiskLevel:    contracts.RiskWrite,
				RequiresHITL: true,
				TNR:          validTNRContract(),
			},
			wantErr: false,
		},
		{
			name: "destructive capability with complete TNR is valid",
			manifest: contracts.CapabilityManifest{
				Capability:   "db.truncate_temp",
				RiskLevel:    contracts.RiskDestructive,
				RequiresHITL: true,
				TNR:          validTNRContract(),
			},
			wantErr: false,
		},
		{
			name: "write capability missing TNR is rejected",
			manifest: contracts.CapabilityManifest{
				Capability: "k8s.scale_deployment",
				RiskLevel:  contracts.RiskWrite,
			},
			wantErr: true,
		},
		{
			name: "write capability missing idempotency key is rejected",
			manifest: func() contracts.CapabilityManifest {
				tnr := validTNRContract()
				tnr.RequiresIdempotencyKey = false
				return contracts.CapabilityManifest{
					Capability: "k8s.scale_deployment",
					RiskLevel:  contracts.RiskWrite,
					TNR:        tnr,
				}
			}(),
			wantErr: true,
		},
		{
			name: "write capability missing target version is rejected",
			manifest: func() contracts.CapabilityManifest {
				tnr := validTNRContract()
				tnr.RequiresTargetVersion = false
				return contracts.CapabilityManifest{
					Capability: "k8s.scale_deployment",
					RiskLevel:  contracts.RiskWrite,
					TNR:        tnr,
				}
			}(),
			wantErr: true,
		},
		{
			name: "write capability missing pre_snapshot_tool is rejected",
			manifest: func() contracts.CapabilityManifest {
				tnr := validTNRContract()
				tnr.PreSnapshotTool = ""
				return contracts.CapabilityManifest{
					Capability: "k8s.scale_deployment",
					RiskLevel:  contracts.RiskWrite,
					TNR:        tnr,
				}
			}(),
			wantErr: true,
		},
		{
			name: "write capability missing rollback_tool is rejected",
			manifest: func() contracts.CapabilityManifest {
				tnr := validTNRContract()
				tnr.RollbackTool = ""
				return contracts.CapabilityManifest{
					Capability: "k8s.scale_deployment",
					RiskLevel:  contracts.RiskWrite,
					TNR:        tnr,
				}
			}(),
			wantErr: true,
		},
		{
			name: "write capability with empty invariant checks is rejected",
			manifest: func() contracts.CapabilityManifest {
				tnr := validTNRContract()
				tnr.InvariantChecks = nil
				return contracts.CapabilityManifest{
					Capability: "k8s.scale_deployment",
					RiskLevel:  contracts.RiskWrite,
					TNR:        tnr,
				}
			}(),
			wantErr: true,
		},
		{
			name: "write capability with invalid invariant op is rejected",
			manifest: func() contracts.CapabilityManifest {
				tnr := validTNRContract()
				tnr.InvariantChecks = []contracts.InvariantCheck{{Metric: "cpu", Op: "~=", Threshold: 0.5}}
				return contracts.CapabilityManifest{
					Capability: "k8s.scale_deployment",
					RiskLevel:  contracts.RiskWrite,
					TNR:        tnr,
				}
			}(),
			wantErr: true,
		},
		{
			name: "invalid capability name is rejected",
			manifest: contracts.CapabilityManifest{
				Capability: "Invalid-Name",
				RiskLevel:  contracts.RiskRead,
			},
			wantErr: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := contracts.ValidateTnrContract(tc.manifest)
			if tc.wantErr && err == nil {
				t.Fatalf("expected error, got nil")
			}
			if !tc.wantErr && err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
		})
	}
}

func TestRiskLevelJSONRoundTrip(t *testing.T) {
	raw, err := json.Marshal(contracts.RiskWrite)
	if err != nil {
		t.Fatalf("marshal failed: %v", err)
	}
	if string(raw) != `"write"` {
		t.Fatalf("expected \"write\", got %s", raw)
	}
	var decoded contracts.RiskLevel
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatalf("unmarshal failed: %v", err)
	}
	if decoded != contracts.RiskWrite {
		t.Fatalf("expected RiskWrite, got %v", decoded)
	}
}

func TestWorkspaceIDValidation(t *testing.T) {
	if err := contracts.WorkspaceID("ws_prod_01").Validate(); err != nil {
		t.Fatalf("expected slug to be valid: %v", err)
	}
	if err := contracts.WorkspaceID("01944b5e-1111-7000-8000-000000000001").ValidateUUID(); err != nil {
		t.Fatalf("expected uuid to be valid: %v", err)
	}
	if err := contracts.WorkspaceID("ws_prod_01").ValidateUUID(); err == nil {
		t.Fatalf("expected slug to fail ValidateUUID")
	}
	if err := contracts.WorkspaceID("bad workspace!").Validate(); err == nil {
		t.Fatalf("expected invalid characters to fail Validate")
	}
}
