package kubernetes

import (
	"context"
	"encoding/json"

	"github.com/DRAG0NM/Intermind/services/control-plane/kernel"
	"github.com/DRAG0NM/Intermind/services/control-plane/modules/kubernetes/internal/app"
	"github.com/DRAG0NM/Intermind/services/control-plane/pkg/contracts"
)

const (
	ListDeploymentsCapability    = "k8s.list_deployments"
	GetRolloutHistoryCapability  = "k8s.get_rollout_history"
	SnapshotDeploymentCapability = "k8s.snapshot_deployment"
	ScaleDeploymentCapability    = "k8s.scale_deployment"
	RolloutRollbackCapability    = "k8s.rollout_rollback"
)

func RegisterCapabilities(registry *kernel.CapabilityRegistry, svc *app.Service) error {
	if err := registry.Register(contracts.CapabilityManifest{
		Capability:       ListDeploymentsCapability,
		Description:      "Lists Kubernetes deployments within the caller workspace.",
		Version:          "v1",
		RiskLevel:        contracts.RiskRead,
		RequiresHITL:     false,
		InputSchemaJSON:  `{"type":"object","properties":{},"additionalProperties":false}`,
		OutputSchemaJSON: `{"type":"object","properties":{"count":{"type":"integer"},"deployments":{"type":"array"}}}`,
	}, func(ctx context.Context, actor contracts.ActorContext, req kernel.InvokeRequest) (kernel.InvokeResponse, error) {
		ws := actorOrReqWS(actor, req)
		deps, err := svc.ListDeployments(ctx, ws)
		if err != nil {
			return kernel.InvokeResponse{Status: "failed", ErrorCode: "K8S_LIST_FAILED", ErrorMessage: err.Error()}, err
		}
		raw, err := json.Marshal(map[string]any{"count": len(deps), "deployments": deps})
		if err != nil {
			return kernel.InvokeResponse{Status: "failed", ErrorCode: "SERIALIZATION_FAILED", ErrorMessage: err.Error()}, err
		}
		return kernel.InvokeResponse{Status: "ok", ResultJSON: string(raw)}, nil
	}); err != nil {
		return err
	}

	if err := registry.Register(contracts.CapabilityManifest{
		Capability:       GetRolloutHistoryCapability,
		Description:      "Returns rollout revision history for a deployment URN.",
		Version:          "v1",
		RiskLevel:        contracts.RiskRead,
		RequiresHITL:     false,
		InputSchemaJSON:  `{"type":"object","required":["urn"],"properties":{"urn":{"type":"string"}}}`,
		OutputSchemaJSON: `{"type":"object","properties":{"count":{"type":"integer"},"history":{"type":"array"}}}`,
	}, func(ctx context.Context, actor contracts.ActorContext, req kernel.InvokeRequest) (kernel.InvokeResponse, error) {
		var args struct {
			URN string `json:"urn"`
		}
		if err := json.Unmarshal([]byte(req.ArgumentsJSON), &args); err != nil {
			return kernel.InvokeResponse{Status: "failed", ErrorCode: "INVALID_ARGUMENTS", ErrorMessage: err.Error()}, err
		}
		history, err := svc.GetRolloutHistory(ctx, actorOrReqWS(actor, req), args.URN)
		if err != nil {
			return kernel.InvokeResponse{Status: "failed", ErrorCode: "K8S_HISTORY_FAILED", ErrorMessage: err.Error()}, err
		}
		raw, err := json.Marshal(map[string]any{"count": len(history), "history": history})
		if err != nil {
			return kernel.InvokeResponse{Status: "failed", ErrorCode: "SERIALIZATION_FAILED", ErrorMessage: err.Error()}, err
		}
		return kernel.InvokeResponse{Status: "ok", ResultJSON: string(raw)}, nil
	}); err != nil {
		return err
	}

	if err := registry.Register(contracts.CapabilityManifest{
		Capability:       SnapshotDeploymentCapability,
		Description:      "Captures an immutable pre-mutation snapshot for a Kubernetes deployment.",
		Version:          "v1",
		RiskLevel:        contracts.RiskRead,
		RequiresHITL:     false,
		InputSchemaJSON:  `{"type":"object","required":["urn"],"properties":{"urn":{"type":"string"}}}`,
		OutputSchemaJSON: `{"type":"object","properties":{"snapshot_id":{"type":"string"},"revision":{"type":"integer"}}}`,
	}, func(ctx context.Context, actor contracts.ActorContext, req kernel.InvokeRequest) (kernel.InvokeResponse, error) {
		var args struct {
			URN string `json:"urn"`
		}
		if err := json.Unmarshal([]byte(req.ArgumentsJSON), &args); err != nil {
			return kernel.InvokeResponse{Status: "failed", ErrorCode: "INVALID_ARGUMENTS", ErrorMessage: err.Error()}, err
		}
		snap, err := svc.CreateSnapshot(ctx, actorOrReqWS(actor, req), args.URN)
		if err != nil {
			return kernel.InvokeResponse{Status: "failed", ErrorCode: "K8S_SNAPSHOT_FAILED", ErrorMessage: err.Error()}, err
		}
		raw, err := json.Marshal(snap)
		if err != nil {
			return kernel.InvokeResponse{Status: "failed", ErrorCode: "SERIALIZATION_FAILED", ErrorMessage: err.Error()}, err
		}
		return kernel.InvokeResponse{Status: "ok", SnapshotID: snap.SnapshotID, ResultJSON: string(raw)}, nil
	}); err != nil {
		return err
	}

	scaleManifest := contracts.CapabilityManifest{
		Capability:      ScaleDeploymentCapability,
		Description:     "TNR-guarded scaling of a Kubernetes deployment with pre-snapshot and dry-run diff.",
		Version:         "v1",
		RiskLevel:       contracts.RiskWrite,
		RequiresHITL:    true,
		InputSchemaJSON: `{"type":"object","required":["urn","target_replicas","pre_snapshot_id"],"properties":{"urn":{"type":"string"},"target_replicas":{"type":"integer"},"pre_snapshot_id":{"type":"string"}}}`,
		TNR: &contracts.TnrContract{
			RequiresIdempotencyKey:      true,
			RequiresTargetVersion:       true,
			SupportsDryRun:              true,
			PreSnapshotTool:             SnapshotDeploymentCapability,
			RollbackTool:                RolloutRollbackCapability,
			DefaultObservationWindowSec: 60,
			RollbackTimeoutSec:          30,
			InvariantChecks: []contracts.InvariantCheck{
				{Metric: "error_rate", Op: "<", Threshold: 0.02},
				{Metric: "ready_ratio", Op: ">=", Threshold: 1.0},
			},
		},
	}
	if err := registry.Register(scaleManifest, func(ctx context.Context, actor contracts.ActorContext, req kernel.InvokeRequest) (kernel.InvokeResponse, error) {
		var args struct {
			URN            string `json:"urn"`
			TargetReplicas int32  `json:"target_replicas"`
			PreSnapshotID  string `json:"pre_snapshot_id"`
		}
		if err := json.Unmarshal([]byte(req.ArgumentsJSON), &args); err != nil {
			return kernel.InvokeResponse{Status: "failed", ErrorCode: "INVALID_ARGUMENTS", ErrorMessage: err.Error()}, err
		}
		res, err := svc.ScaleDeployment(ctx, app.ScaleInput{
			WorkspaceID:    actorOrReqWS(actor, req),
			URN:            args.URN,
			TargetReplicas: args.TargetReplicas,
			IdempotencyKey: req.IdempotencyKey,
			TargetVersion:  req.TargetVersion,
			PreSnapshotID:  args.PreSnapshotID,
			DryRun:         req.DryRun,
		})
		if err != nil {
			return kernel.InvokeResponse{Status: "denied", ErrorCode: "K8S_SCALE_DENIED", ErrorMessage: err.Error()}, err
		}
		raw, err := json.Marshal(res)
		if err != nil {
			return kernel.InvokeResponse{Status: "failed", ErrorCode: "SERIALIZATION_FAILED", ErrorMessage: err.Error()}, err
		}
		return kernel.InvokeResponse{Status: res.Status, SnapshotID: res.PreSnapshot.SnapshotID, ResultJSON: string(raw)}, nil
	}); err != nil {
		return err
	}

	rollbackManifest := contracts.CapabilityManifest{
		Capability:      RolloutRollbackCapability,
		Description:     "TNR-guarded rollout rollback to a previous Kubernetes deployment revision.",
		Version:         "v1",
		RiskLevel:       contracts.RiskWrite,
		RequiresHITL:    true,
		InputSchemaJSON: `{"type":"object","required":["urn","pre_snapshot_id"],"properties":{"urn":{"type":"string"},"target_revision":{"type":"integer"},"pre_snapshot_id":{"type":"string"}}}`,
		TNR: &contracts.TnrContract{
			RequiresIdempotencyKey:      true,
			RequiresTargetVersion:       true,
			SupportsDryRun:              true,
			PreSnapshotTool:             SnapshotDeploymentCapability,
			RollbackTool:                RolloutRollbackCapability,
			DefaultObservationWindowSec: 60,
			RollbackTimeoutSec:          30,
			InvariantChecks: []contracts.InvariantCheck{
				{Metric: "error_rate", Op: "<", Threshold: 0.02},
				{Metric: "ready_ratio", Op: ">=", Threshold: 1.0},
			},
		},
	}
	return registry.Register(rollbackManifest, func(ctx context.Context, actor contracts.ActorContext, req kernel.InvokeRequest) (kernel.InvokeResponse, error) {
		var args struct {
			URN            string `json:"urn"`
			TargetRevision int64  `json:"target_revision"`
			PreSnapshotID  string `json:"pre_snapshot_id"`
		}
		if err := json.Unmarshal([]byte(req.ArgumentsJSON), &args); err != nil {
			return kernel.InvokeResponse{Status: "failed", ErrorCode: "INVALID_ARGUMENTS", ErrorMessage: err.Error()}, err
		}
		res, err := svc.RollbackDeployment(ctx, app.RollbackInput{
			WorkspaceID:    actorOrReqWS(actor, req),
			URN:            args.URN,
			TargetRevision: args.TargetRevision,
			IdempotencyKey: req.IdempotencyKey,
			TargetVersion:  req.TargetVersion,
			PreSnapshotID:  args.PreSnapshotID,
			DryRun:         req.DryRun,
		})
		if err != nil {
			return kernel.InvokeResponse{Status: "denied", ErrorCode: "K8S_ROLLBACK_DENIED", ErrorMessage: err.Error()}, err
		}
		raw, err := json.Marshal(res)
		if err != nil {
			return kernel.InvokeResponse{Status: "failed", ErrorCode: "SERIALIZATION_FAILED", ErrorMessage: err.Error()}, err
		}
		return kernel.InvokeResponse{Status: res.Status, SnapshotID: res.PreSnapshot.SnapshotID, ResultJSON: string(raw)}, nil
	})
}

func actorOrReqWS(actor contracts.ActorContext, req kernel.InvokeRequest) contracts.WorkspaceID {
	if actor.WorkspaceID != "" {
		return actor.WorkspaceID
	}
	return req.WorkspaceID
}
