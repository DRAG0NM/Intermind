package compliance

import (
	"context"
	"encoding/json"
	"time"

	"github.com/intermind-ai/intermind/v2/services/control-plane/kernel"
	"github.com/intermind-ai/intermind/v2/services/control-plane/modules/compliance/internal/app"
	"github.com/intermind-ai/intermind/v2/services/control-plane/pkg/contracts"
)

const ListLegalHoldsCapability = "compliance.list_legal_holds"

func RegisterCapabilities(registry *kernel.CapabilityRegistry, svc *app.Service) error {
	manifest := contracts.CapabilityManifest{
		Capability:       ListLegalHoldsCapability,
		Description:      "Lists legal holds protecting partitions or entities from retention purge.",
		Version:          "v1",
		RiskLevel:        contracts.RiskRead,
		RequiresHITL:     false,
		InputSchemaJSON:  `{"type":"object","properties":{},"additionalProperties":false}`,
		OutputSchemaJSON: `{"type":"object","properties":{"count":{"type":"integer"},"legal_holds":{"type":"array"}}}`,
	}
	return registry.Register(manifest, func(ctx context.Context, actor contracts.ActorContext, req kernel.InvokeRequest) (kernel.InvokeResponse, error) {
		ws := actor.WorkspaceID
		if ws == "" {
			ws = req.WorkspaceID
		}
		holds, err := svc.ListLegalHolds(ctx, ws)
		if err != nil {
			return kernel.InvokeResponse{Status: "failed", ErrorCode: "COMPLIANCE_LIST_FAILED", ErrorMessage: err.Error()}, err
		}
		out := make([]map[string]any, 0, len(holds))
		for _, h := range holds {
			out = append(out, map[string]any{
				"id":         h.ID,
				"target_ref": h.TargetRef,
				"reason":     h.Reason,
				"active":     h.Active,
				"created_at": h.CreatedAt.Format(time.RFC3339Nano),
			})
		}
		raw, err := json.Marshal(map[string]any{"count": len(out), "legal_holds": out})
		if err != nil {
			return kernel.InvokeResponse{Status: "failed", ErrorCode: "SERIALIZATION_FAILED", ErrorMessage: err.Error()}, err
		}
		return kernel.InvokeResponse{Status: "ok", ResultJSON: string(raw), Tainted: false}, nil
	})
}
