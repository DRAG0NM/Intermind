package gateway

import (
	"context"
	"encoding/json"
	"time"

	"github.com/intermind-ai/intermind/v2/services/control-plane/kernel"
	"github.com/intermind-ai/intermind/v2/services/control-plane/modules/gateway/internal/app"
	"github.com/intermind-ai/intermind/v2/services/control-plane/pkg/contracts"
)

const ListTunnelsCapability = "gateway.list_tunnels"

func RegisterCapabilities(registry *kernel.CapabilityRegistry, svc *app.Service) error {
	manifest := contracts.CapabilityManifest{
		Capability:       ListTunnelsCapability,
		Description:      "Lists active and historical SPIFFE mTLS reverse tunnels for the workspace.",
		Version:          "v1",
		RiskLevel:        contracts.RiskRead,
		RequiresHITL:     false,
		InputSchemaJSON:  `{"type":"object","properties":{},"additionalProperties":false}`,
		OutputSchemaJSON: `{"type":"object","properties":{"count":{"type":"integer"},"tunnels":{"type":"array"}}}`,
	}
	return registry.Register(manifest, func(ctx context.Context, actor contracts.ActorContext, req kernel.InvokeRequest) (kernel.InvokeResponse, error) {
		ws := actor.WorkspaceID
		if ws == "" {
			ws = req.WorkspaceID
		}
		items, err := svc.ListTunnels(ctx, ws)
		if err != nil {
			return kernel.InvokeResponse{Status: "failed", ErrorCode: "GATEWAY_LIST_FAILED", ErrorMessage: err.Error()}, err
		}
		out := make([]map[string]any, 0, len(items))
		for _, t := range items {
			out = append(out, map[string]any{
				"id":              t.ID,
				"agent_id":        t.AgentID,
				"spiffe_uri":      t.SPIFFEURI,
				"protocol":        string(t.Protocol),
				"remote_addr":     t.RemoteAddr,
				"state":           string(t.State),
				"cert_expires_at": t.CertExpiresAt.Format(time.RFC3339Nano),
			})
		}
		raw, err := json.Marshal(map[string]any{"count": len(out), "tunnels": out})
		if err != nil {
			return kernel.InvokeResponse{Status: "failed", ErrorCode: "SERIALIZATION_FAILED", ErrorMessage: err.Error()}, err
		}
		return kernel.InvokeResponse{Status: "ok", ResultJSON: string(raw), Tainted: false}, nil
	})
}
