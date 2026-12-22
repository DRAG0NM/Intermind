package nginx

import (
	"context"
	"encoding/json"
	"time"

	"github.com/DRAG0NM/Intermind/services/control-plane/kernel"
	"github.com/DRAG0NM/Intermind/services/control-plane/modules/nginx/internal/app"
	"github.com/DRAG0NM/Intermind/services/control-plane/pkg/contracts"
)

const (
	InspectUpstreamsCapability = "nginx.inspect_upstreams"
	CheckTLSExpiryCapability   = "nginx.check_tls_expiry"
	SnapshotConfigCapability   = "nginx.snapshot_config"
	ReloadConfigCapability     = "nginx.reload_config"
)

func RegisterCapabilities(registry *kernel.CapabilityRegistry, svc *app.Service) error {
	if err := registry.Register(contracts.CapabilityManifest{
		Capability:       InspectUpstreamsCapability,
		Description:      "Lists Nginx upstreams, backends, and virtual hosts in the workspace.",
		Version:          "v1",
		RiskLevel:        contracts.RiskRead,
		RequiresHITL:     false,
		InputSchemaJSON:  `{"type":"object","properties":{},"additionalProperties":false}`,
		OutputSchemaJSON: `{"type":"object","properties":{"count":{"type":"integer"},"upstreams":{"type":"array"}}}`,
	}, func(ctx context.Context, actor contracts.ActorContext, req kernel.InvokeRequest) (kernel.InvokeResponse, error) {
		items, err := svc.ListUpstreams(ctx, actorOrReqWS(actor, req))
		if err != nil {
			return kernel.InvokeResponse{Status: "failed", ErrorCode: "NGINX_LIST_FAILED", ErrorMessage: err.Error()}, err
		}
		raw, err := json.Marshal(map[string]any{"count": len(items), "upstreams": items})
		if err != nil {
			return kernel.InvokeResponse{Status: "failed", ErrorCode: "SERIALIZATION_FAILED", ErrorMessage: err.Error()}, err
		}
		return kernel.InvokeResponse{Status: "ok", ResultJSON: string(raw)}, nil
	}); err != nil {
		return err
	}

	if err := registry.Register(contracts.CapabilityManifest{
		Capability:       CheckTLSExpiryCapability,
		Description:      "Inspects TLS certificate expiry states across Nginx virtual hosts.",
		Version:          "v1",
		RiskLevel:        contracts.RiskRead,
		RequiresHITL:     false,
		InputSchemaJSON:  `{"type":"object","properties":{},"additionalProperties":false}`,
		OutputSchemaJSON: `{"type":"object","properties":{"count":{"type":"integer"},"certificates":{"type":"array"}}}`,
	}, func(ctx context.Context, actor contracts.ActorContext, req kernel.InvokeRequest) (kernel.InvokeResponse, error) {
		certs, err := svc.InspectCertificates(ctx, actorOrReqWS(actor, req), time.Now().UTC())
		if err != nil {
			return kernel.InvokeResponse{Status: "failed", ErrorCode: "NGINX_CERTS_FAILED", ErrorMessage: err.Error()}, err
		}
		raw, err := json.Marshal(map[string]any{"count": len(certs), "certificates": certs})
		if err != nil {
			return kernel.InvokeResponse{Status: "failed", ErrorCode: "SERIALIZATION_FAILED", ErrorMessage: err.Error()}, err
		}
		return kernel.InvokeResponse{Status: "ok", ResultJSON: string(raw)}, nil
	}); err != nil {
		return err
	}

	if err := registry.Register(contracts.CapabilityManifest{
		Capability:       SnapshotConfigCapability,
		Description:      "Captures a pre-reload Nginx config snapshot for TNR rollback safety.",
		Version:          "v1",
		RiskLevel:        contracts.RiskRead,
		RequiresHITL:     false,
		InputSchemaJSON:  `{"type":"object","required":["urn"],"properties":{"urn":{"type":"string"}}}`,
		OutputSchemaJSON: `{"type":"object","properties":{"snapshot_id":{"type":"string"},"config_hash":{"type":"string"}}}`,
	}, func(ctx context.Context, actor contracts.ActorContext, req kernel.InvokeRequest) (kernel.InvokeResponse, error) {
		var args struct {
			URN string `json:"urn"`
		}
		if err := json.Unmarshal([]byte(req.ArgumentsJSON), &args); err != nil {
			return kernel.InvokeResponse{Status: "failed", ErrorCode: "INVALID_ARGUMENTS", ErrorMessage: err.Error()}, err
		}
		snap, err := svc.CreateSnapshot(ctx, actorOrReqWS(actor, req), args.URN)
		if err != nil {
			return kernel.InvokeResponse{Status: "failed", ErrorCode: "NGINX_SNAPSHOT_FAILED", ErrorMessage: err.Error()}, err
		}
		raw, err := json.Marshal(snap)
		if err != nil {
			return kernel.InvokeResponse{Status: "failed", ErrorCode: "SERIALIZATION_FAILED", ErrorMessage: err.Error()}, err
		}
		return kernel.InvokeResponse{Status: "ok", SnapshotID: snap.SnapshotID, ResultJSON: string(raw)}, nil
	}); err != nil {
		return err
	}

	reloadManifest := contracts.CapabilityManifest{
		Capability:      ReloadConfigCapability,
		Description:     "TNR-guarded Nginx reload requiring nginx -t dry-run validation and pre-snapshot.",
		Version:         "v1",
		RiskLevel:       contracts.RiskWrite,
		RequiresHITL:    true,
		InputSchemaJSON: `{"type":"object","required":["urn"],"properties":{"urn":{"type":"string"},"config_snippet":{"type":"string"},"pre_snapshot_id":{"type":"string"}}}`,
		TNR: &contracts.TnrContract{
			RequiresIdempotencyKey:      true,
			RequiresTargetVersion:       true,
			SupportsDryRun:              true,
			PreSnapshotTool:             SnapshotConfigCapability,
			RollbackTool:                ReloadConfigCapability,
			DefaultObservationWindowSec: 30,
			RollbackTimeoutSec:          15,
			InvariantChecks: []contracts.InvariantCheck{
				{Metric: "http_5xx_rate", Op: "<", Threshold: 0.01},
				{Metric: "worker_healthy", Op: "==", Threshold: 1},
			},
		},
	}
	return registry.Register(reloadManifest, func(ctx context.Context, actor contracts.ActorContext, req kernel.InvokeRequest) (kernel.InvokeResponse, error) {
		var args struct {
			URN           string `json:"urn"`
			ConfigSnippet string `json:"config_snippet"`
			PreSnapshotID string `json:"pre_snapshot_id"`
		}
		if err := json.Unmarshal([]byte(req.ArgumentsJSON), &args); err != nil {
			return kernel.InvokeResponse{Status: "failed", ErrorCode: "INVALID_ARGUMENTS", ErrorMessage: err.Error()}, err
		}
		res, err := svc.ReloadConfig(ctx, app.ReloadInput{
			WorkspaceID:    actorOrReqWS(actor, req),
			URN:            args.URN,
			ConfigSnippet:  args.ConfigSnippet,
			IdempotencyKey: req.IdempotencyKey,
			TargetVersion:  req.TargetVersion,
			PreSnapshotID:  args.PreSnapshotID,
			DryRun:         req.DryRun,
		})
		if err != nil {
			return kernel.InvokeResponse{Status: "denied", ErrorCode: "NGINX_RELOAD_DENIED", ErrorMessage: err.Error()}, err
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
