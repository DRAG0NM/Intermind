package health

import (
	"context"
	"encoding/json"
	"time"

	"github.com/intermind-ai/intermind/v2/services/control-plane/kernel"
	"github.com/intermind-ai/intermind/v2/services/control-plane/modules/health/internal/app"
	"github.com/intermind-ai/intermind/v2/services/control-plane/pkg/contracts"
)

// SystemPingCapability is the canonical MCP capability name for liveness probes.
const SystemPingCapability = "system.ping"

// RegisterCapabilities registers the read-only system.ping capability with the MCP Hub.
func RegisterCapabilities(registry *kernel.CapabilityRegistry, svc *app.Service) error {
	manifest := contracts.CapabilityManifest{
		Capability:       SystemPingCapability,
		Description:      "Checks control-plane liveness and returns probe latency.",
		Version:          "v1",
		RiskLevel:        contracts.RiskRead,
		RequiresHITL:     false,
		InputSchemaJSON:  `{"type":"object","properties":{},"additionalProperties":false}`,
		OutputSchemaJSON: `{"type":"object","properties":{"status":{"type":"string"},"component":{"type":"string"},"latency_ms":{"type":"integer"},"checked_at":{"type":"string"}}}`,
	}

	return registry.Register(manifest, func(ctx context.Context, actor contracts.ActorContext, req kernel.InvokeRequest) (kernel.InvokeResponse, error) {
		ws := actor.WorkspaceID
		if ws == "" {
			ws = req.WorkspaceID
		}
		probe, err := svc.Ping(ctx, ws)
		if err != nil {
			return kernel.InvokeResponse{
				Status:       "failed",
				ErrorCode:    "HEALTH_PING_FAILED",
				ErrorMessage: err.Error(),
			}, err
		}
		payload, err := json.Marshal(map[string]any{
			"status":     probe.Status,
			"component":  probe.Component,
			"latency_ms": probe.LatencyMs,
			"checked_at": probe.CheckedAt.Format(time.RFC3339Nano),
		})
		if err != nil {
			return kernel.InvokeResponse{
				Status:       "failed",
				ErrorCode:    "SERIALIZATION_FAILED",
				ErrorMessage: err.Error(),
			}, err
		}
		return kernel.InvokeResponse{
			Status:     "ok",
			ResultJSON: string(payload),
			Tainted:    false,
		}, nil
	})
}
