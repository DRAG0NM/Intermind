package iam

import (
	"context"
	"encoding/json"
	"time"

	"github.com/intermind-ai/intermind/v2/services/control-plane/kernel"
	"github.com/intermind-ai/intermind/v2/services/control-plane/modules/iam/internal/app"
	"github.com/intermind-ai/intermind/v2/services/control-plane/pkg/contracts"
)

const ListWorkspacesCapability = "iam.list_workspaces"

func RegisterCapabilities(registry *kernel.CapabilityRegistry, svc *app.Service) error {
	manifest := contracts.CapabilityManifest{
		Capability:       ListWorkspacesCapability,
		Description:      "Lists workspaces visible to the authenticated actor.",
		Version:          "v1",
		RiskLevel:        contracts.RiskRead,
		RequiresHITL:     false,
		InputSchemaJSON:  `{"type":"object","properties":{},"additionalProperties":false}`,
		OutputSchemaJSON: `{"type":"object","properties":{"count":{"type":"integer"},"workspaces":{"type":"array"}}}`,
	}
	return registry.Register(manifest, func(ctx context.Context, actor contracts.ActorContext, req kernel.InvokeRequest) (kernel.InvokeResponse, error) {
		ws := actor.WorkspaceID
		if ws == "" {
			ws = req.WorkspaceID
		}
		items, err := svc.ListWorkspaces(ctx, ws)
		if err != nil {
			return kernel.InvokeResponse{
				Status:       "failed",
				ErrorCode:    "IAM_LIST_FAILED",
				ErrorMessage: err.Error(),
			}, err
		}
		out := make([]map[string]any, 0, len(items))
		for _, w := range items {
			out = append(out, map[string]any{
				"id":         w.ID.String(),
				"slug":       w.Slug,
				"name":       w.Name,
				"created_at": w.CreatedAt.Format(time.RFC3339Nano),
			})
		}
		raw, err := json.Marshal(map[string]any{"count": len(out), "workspaces": out})
		if err != nil {
			return kernel.InvokeResponse{Status: "failed", ErrorCode: "SERIALIZATION_FAILED", ErrorMessage: err.Error()}, err
		}
		return kernel.InvokeResponse{Status: "ok", ResultJSON: string(raw), Tainted: false}, nil
	})
}
