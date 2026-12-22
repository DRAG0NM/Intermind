package plugin

import (
	"context"
	"encoding/json"

	"github.com/DRAG0NM/Intermind/services/control-plane/kernel"
	"github.com/DRAG0NM/Intermind/services/control-plane/modules/plugin/internal/app"
	"github.com/DRAG0NM/Intermind/services/control-plane/modules/plugin/internal/domain"
	"github.com/DRAG0NM/Intermind/services/control-plane/pkg/contracts"
)

const (
	ListRegistrationsCapability = "plugin.list_registrations"
	HealthcheckCapability       = "plugin.healthcheck"
	ValidateManifestCapability  = "plugin.validate_manifest"
)

func RegisterCapabilities(registry *kernel.CapabilityRegistry, svc *app.Service) error {
	if err := registry.Register(contracts.CapabilityManifest{
		Capability:       ListRegistrationsCapability,
		Description:      "Lists registered L1 WASM and L2 OCI/mTLS MCP plugins in the workspace.",
		Version:          "v1",
		RiskLevel:        contracts.RiskRead,
		RequiresHITL:     false,
		InputSchemaJSON:  `{"type":"object","properties":{"tier":{"type":"string"}}}`,
		OutputSchemaJSON: `{"type":"object","properties":{"count":{"type":"integer"},"plugins":{"type":"array"}}}`,
	}, func(ctx context.Context, actor contracts.ActorContext, req kernel.InvokeRequest) (kernel.InvokeResponse, error) {
		var args struct {
			Tier string `json:"tier"`
		}
		if req.ArgumentsJSON != "" {
			if err := json.Unmarshal([]byte(req.ArgumentsJSON), &args); err != nil {
				return kernel.InvokeResponse{Status: "failed", ErrorCode: "INVALID_ARGUMENTS", ErrorMessage: err.Error()}, err
			}
		}
		items, err := svc.ListPlugins(ctx, actorOrReqWS(actor, req), domain.PluginTier(args.Tier))
		if err != nil {
			return kernel.InvokeResponse{Status: "failed", ErrorCode: "PLUGIN_LIST_FAILED", ErrorMessage: err.Error()}, err
		}
		raw, err := json.Marshal(map[string]any{"count": len(items), "plugins": items})
		if err != nil {
			return kernel.InvokeResponse{Status: "failed", ErrorCode: "SERIALIZATION_FAILED", ErrorMessage: err.Error()}, err
		}
		return kernel.InvokeResponse{Status: "ok", ResultJSON: string(raw)}, nil
	}); err != nil {
		return err
	}

	if err := registry.Register(contracts.CapabilityManifest{
		Capability:       HealthcheckCapability,
		Description:      "Executes a healthcheck against a registered L1 or L2 plugin.",
		Version:          "v1",
		RiskLevel:        contracts.RiskRead,
		RequiresHITL:     false,
		InputSchemaJSON:  `{"type":"object","required":["plugin_id"],"properties":{"plugin_id":{"type":"string"}}}`,
		OutputSchemaJSON: `{"type":"object","properties":{"health_status":{"type":"string"},"last_health_msg":{"type":"string"}}}`,
	}, func(ctx context.Context, actor contracts.ActorContext, req kernel.InvokeRequest) (kernel.InvokeResponse, error) {
		var args struct {
			PluginID string `json:"plugin_id"`
		}
		if err := json.Unmarshal([]byte(req.ArgumentsJSON), &args); err != nil {
			return kernel.InvokeResponse{Status: "failed", ErrorCode: "INVALID_ARGUMENTS", ErrorMessage: err.Error()}, err
		}
		reg, err := svc.CheckHealth(ctx, actorOrReqWS(actor, req), args.PluginID)
		if err != nil {
			return kernel.InvokeResponse{Status: "failed", ErrorCode: "PLUGIN_HEALTH_FAILED", ErrorMessage: err.Error()}, err
		}
		raw, err := json.Marshal(reg)
		if err != nil {
			return kernel.InvokeResponse{Status: "failed", ErrorCode: "SERIALIZATION_FAILED", ErrorMessage: err.Error()}, err
		}
		return kernel.InvokeResponse{Status: "ok", ResultJSON: string(raw)}, nil
	}); err != nil {
		return err
	}

	return registry.Register(contracts.CapabilityManifest{
		Capability:       ValidateManifestCapability,
		Description:      "Validates a dual-tier plugin manifest against schema, L1 sandbox, and L2 scope policies.",
		Version:          "v1",
		RiskLevel:        contracts.RiskRead,
		RequiresHITL:     false,
		InputSchemaJSON:  `{"type":"object","required":["apiVersion","id","name","version","tier","capabilities","runtime"]}`,
		OutputSchemaJSON: `{"type":"object","properties":{"valid":{"type":"boolean"},"tier":{"type":"string"}}}`,
	}, func(_ context.Context, _ contracts.ActorContext, req kernel.InvokeRequest) (kernel.InvokeResponse, error) {
		var manifest domain.PluginManifest
		if err := json.Unmarshal([]byte(req.ArgumentsJSON), &manifest); err != nil {
			return kernel.InvokeResponse{Status: "failed", ErrorCode: "INVALID_ARGUMENTS", ErrorMessage: err.Error()}, err
		}
		if err := domain.ValidateManifest(manifest); err != nil {
			return kernel.InvokeResponse{Status: "denied", ErrorCode: "PLUGIN_MANIFEST_INVALID", ErrorMessage: err.Error()}, err
		}
		raw, err := json.Marshal(map[string]any{"valid": true, "id": manifest.ID, "tier": string(manifest.Tier)})
		if err != nil {
			return kernel.InvokeResponse{Status: "failed", ErrorCode: "SERIALIZATION_FAILED", ErrorMessage: err.Error()}, err
		}
		return kernel.InvokeResponse{Status: "ok", ResultJSON: string(raw)}, nil
	})
}

func actorOrReqWS(actor contracts.ActorContext, req kernel.InvokeRequest) contracts.WorkspaceID {
	if actor.WorkspaceID != "" {
		return actor.WorkspaceID
	}
	return req.WorkspaceID
}
