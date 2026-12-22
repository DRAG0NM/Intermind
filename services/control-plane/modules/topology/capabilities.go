package topology

import (
	"context"
	"encoding/json"

	"github.com/intermind-ai/intermind/v2/services/control-plane/kernel"
	"github.com/intermind-ai/intermind/v2/services/control-plane/modules/topology/internal/app"
	"github.com/intermind-ai/intermind/v2/services/control-plane/pkg/contracts"
)

const GetNeighborsCapability = "topology.get_neighbors"

func RegisterCapabilities(registry *kernel.CapabilityRegistry, svc *app.Service) error {
	manifest := contracts.CapabilityManifest{
		Capability:       GetNeighborsCapability,
		Description:      "Computes the k-hop blast-radius neighborhood around an entity URN.",
		Version:          "v1",
		RiskLevel:        contracts.RiskRead,
		RequiresHITL:     false,
		InputSchemaJSON:  `{"type":"object","required":["urn"],"properties":{"urn":{"type":"string"},"hops":{"type":"integer","minimum":1,"maximum":5}}}`,
		OutputSchemaJSON: `{"type":"object","properties":{"root_urn":{"type":"string"},"hops":{"type":"integer"},"nodes":{"type":"array"},"edges":{"type":"array"}}}`,
	}
	return registry.Register(manifest, func(ctx context.Context, actor contracts.ActorContext, req kernel.InvokeRequest) (kernel.InvokeResponse, error) {
		ws := actor.WorkspaceID
		if ws == "" {
			ws = req.WorkspaceID
		}
		var args struct {
			URN  string `json:"urn"`
			Hops int    `json:"hops"`
		}
		if err := json.Unmarshal([]byte(req.ArgumentsJSON), &args); err != nil {
			return kernel.InvokeResponse{Status: "failed", ErrorCode: "INVALID_ARGUMENTS", ErrorMessage: err.Error()}, err
		}
		res, err := svc.GetNeighbors(ctx, ws, args.URN, args.Hops)
		if err != nil {
			return kernel.InvokeResponse{Status: "failed", ErrorCode: "TOPOLOGY_QUERY_FAILED", ErrorMessage: err.Error()}, err
		}
		raw, err := json.Marshal(res)
		if err != nil {
			return kernel.InvokeResponse{Status: "failed", ErrorCode: "SERIALIZATION_FAILED", ErrorMessage: err.Error()}, err
		}
		return kernel.InvokeResponse{Status: "ok", ResultJSON: string(raw), Tainted: false}, nil
	})
}
