package asset

import (
	"context"
	"encoding/json"
	"time"

	"github.com/intermind-ai/intermind/v2/services/control-plane/kernel"
	"github.com/intermind-ai/intermind/v2/services/control-plane/modules/asset/internal/app"
	"github.com/intermind-ai/intermind/v2/services/control-plane/pkg/contracts"
)

const (
	ListHostsCapability = "asset.list_hosts"
	GetHostCapability   = "asset.get_host"
)

func RegisterCapabilities(registry *kernel.CapabilityRegistry, svc *app.Service) error {
	listManifest := contracts.CapabilityManifest{
		Capability:       ListHostsCapability,
		Description:      "Lists managed hosts within the caller workspace.",
		Version:          "v1",
		RiskLevel:        contracts.RiskRead,
		RequiresHITL:     false,
		InputSchemaJSON:  `{"type":"object","properties":{},"additionalProperties":false}`,
		OutputSchemaJSON: `{"type":"object","properties":{"count":{"type":"integer"},"hosts":{"type":"array"}}}`,
	}
	if err := registry.Register(listManifest, func(ctx context.Context, actor contracts.ActorContext, req kernel.InvokeRequest) (kernel.InvokeResponse, error) {
		ws := actor.WorkspaceID
		if ws == "" {
			ws = req.WorkspaceID
		}
		hosts, err := svc.ListHosts(ctx, ws)
		if err != nil {
			return kernel.InvokeResponse{Status: "failed", ErrorCode: "ASSET_LIST_FAILED", ErrorMessage: err.Error()}, err
		}
		out := make([]map[string]any, 0, len(hosts))
		for _, h := range hosts {
			out = append(out, map[string]any{
				"id":             h.ID,
				"urn":            h.URN,
				"hostname":       h.Hostname,
				"address":        h.Address,
				"credential_ref": h.CredentialRef,
				"status":         string(h.Status),
				"version":        h.Version,
				"updated_at":     h.UpdatedAt.Format(time.RFC3339Nano),
			})
		}
		raw, err := json.Marshal(map[string]any{"count": len(out), "hosts": out})
		if err != nil {
			return kernel.InvokeResponse{Status: "failed", ErrorCode: "SERIALIZATION_FAILED", ErrorMessage: err.Error()}, err
		}
		return kernel.InvokeResponse{Status: "ok", ResultJSON: string(raw), Tainted: false}, nil
	}); err != nil {
		return err
	}

	getManifest := contracts.CapabilityManifest{
		Capability:       GetHostCapability,
		Description:      "Fetches a single managed host by URN within the caller workspace.",
		Version:          "v1",
		RiskLevel:        contracts.RiskRead,
		RequiresHITL:     false,
		InputSchemaJSON:  `{"type":"object","required":["urn"],"properties":{"urn":{"type":"string"}}}`,
		OutputSchemaJSON: `{"type":"object","properties":{"urn":{"type":"string"},"hostname":{"type":"string"},"status":{"type":"string"}}}`,
	}
	return registry.Register(getManifest, func(ctx context.Context, actor contracts.ActorContext, req kernel.InvokeRequest) (kernel.InvokeResponse, error) {
		ws := actor.WorkspaceID
		if ws == "" {
			ws = req.WorkspaceID
		}
		var args struct {
			URN string `json:"urn"`
		}
		if err := json.Unmarshal([]byte(req.ArgumentsJSON), &args); err != nil {
			return kernel.InvokeResponse{Status: "failed", ErrorCode: "INVALID_ARGUMENTS", ErrorMessage: err.Error()}, err
		}
		h, err := svc.GetHost(ctx, ws, args.URN)
		if err != nil {
			return kernel.InvokeResponse{Status: "failed", ErrorCode: "ASSET_GET_FAILED", ErrorMessage: err.Error()}, err
		}
		raw, err := json.Marshal(map[string]any{
			"id":             h.ID,
			"urn":            h.URN,
			"hostname":       h.Hostname,
			"address":        h.Address,
			"os":             h.OS,
			"arch":           h.Arch,
			"credential_ref": h.CredentialRef,
			"labels":         h.Labels,
			"status":         string(h.Status),
			"version":        h.Version,
			"updated_at":     h.UpdatedAt.Format(time.RFC3339Nano),
		})
		if err != nil {
			return kernel.InvokeResponse{Status: "failed", ErrorCode: "SERIALIZATION_FAILED", ErrorMessage: err.Error()}, err
		}
		return kernel.InvokeResponse{Status: "ok", ResultJSON: string(raw), Tainted: false}, nil
	})
}
