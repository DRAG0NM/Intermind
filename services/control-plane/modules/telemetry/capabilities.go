package telemetry

import (
	"context"
	"encoding/json"
	"time"

	"github.com/intermind-ai/intermind/v2/services/control-plane/kernel"
	"github.com/intermind-ai/intermind/v2/services/control-plane/modules/telemetry/internal/app"
	"github.com/intermind-ai/intermind/v2/services/control-plane/modules/telemetry/internal/domain"
	"github.com/intermind-ai/intermind/v2/services/control-plane/pkg/contracts"
)

const QueryAlertsCapability = "telemetry.query_alerts"

func RegisterCapabilities(registry *kernel.CapabilityRegistry, svc *app.Service) error {
	manifest := contracts.CapabilityManifest{
		Capability:       QueryAlertsCapability,
		Description:      "Queries normalized alert observations within the caller workspace.",
		Version:          "v1",
		RiskLevel:        contracts.RiskRead,
		RequiresHITL:     false,
		InputSchemaJSON:  `{"type":"object","properties":{"target_urn":{"type":"string"},"severity":{"type":"string"},"limit":{"type":"integer"}}}`,
		OutputSchemaJSON: `{"type":"object","properties":{"count":{"type":"integer"},"alerts":{"type":"array"}}}`,
	}
	return registry.Register(manifest, func(ctx context.Context, actor contracts.ActorContext, req kernel.InvokeRequest) (kernel.InvokeResponse, error) {
		ws := actor.WorkspaceID
		if ws == "" {
			ws = req.WorkspaceID
		}
		var args struct {
			TargetURN string `json:"target_urn"`
			Severity  string `json:"severity"`
			Limit     int    `json:"limit"`
		}
		if req.ArgumentsJSON != "" {
			if err := json.Unmarshal([]byte(req.ArgumentsJSON), &args); err != nil {
				return kernel.InvokeResponse{Status: "failed", ErrorCode: "INVALID_ARGUMENTS", ErrorMessage: err.Error()}, err
			}
		}
		items, err := svc.QueryAlerts(ctx, app.AlertQuery{
			WorkspaceID: ws,
			TargetURN:   args.TargetURN,
			Severity:    domain.Severity(args.Severity),
			Limit:       args.Limit,
		})
		if err != nil {
			return kernel.InvokeResponse{Status: "failed", ErrorCode: "TELEMETRY_QUERY_FAILED", ErrorMessage: err.Error()}, err
		}
		out := make([]map[string]any, 0, len(items))
		for _, a := range items {
			out = append(out, map[string]any{
				"alert_id":      a.AlertID,
				"fingerprint":   a.Fingerprint,
				"severity":      string(a.Severity),
				"title":         a.Title,
				"target_urn":    a.TargetURN,
				"source_system": a.SourceSystem,
				"starts_at":     a.StartsAt.Format(time.RFC3339Nano),
			})
		}
		raw, err := json.Marshal(map[string]any{"count": len(out), "alerts": out})
		if err != nil {
			return kernel.InvokeResponse{Status: "failed", ErrorCode: "SERIALIZATION_FAILED", ErrorMessage: err.Error()}, err
		}
		return kernel.InvokeResponse{Status: "ok", ResultJSON: string(raw), Tainted: true}, nil
	})
}
