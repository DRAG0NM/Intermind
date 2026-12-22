package pki

import (
	"context"
	"encoding/json"

	"github.com/intermind-ai/intermind/v2/services/control-plane/kernel"
	"github.com/intermind-ai/intermind/v2/services/control-plane/modules/pki/internal/app"
	"github.com/intermind-ai/intermind/v2/services/control-plane/pkg/contracts"
)

const GetTrustBundleCapability = "pki.get_trust_bundle"

func RegisterCapabilities(registry *kernel.CapabilityRegistry, svc *app.Service) error {
	manifest := contracts.CapabilityManifest{
		Capability:       GetTrustBundleCapability,
		Description:      "Returns the SPIFFE trust domain and PEM root CA bundle.",
		Version:          "v1",
		RiskLevel:        contracts.RiskRead,
		RequiresHITL:     false,
		InputSchemaJSON:  `{"type":"object","properties":{},"additionalProperties":false}`,
		OutputSchemaJSON: `{"type":"object","properties":{"trust_domain":{"type":"string"},"ca_pem":{"type":"string"}}}`,
	}
	return registry.Register(manifest, func(_ context.Context, _ contracts.ActorContext, _ kernel.InvokeRequest) (kernel.InvokeResponse, error) {
		raw, err := json.Marshal(map[string]any{
			"trust_domain": svc.TrustDomain(),
			"ca_pem":       string(svc.CACertPEM()),
		})
		if err != nil {
			return kernel.InvokeResponse{Status: "failed", ErrorCode: "SERIALIZATION_FAILED", ErrorMessage: err.Error()}, err
		}
		return kernel.InvokeResponse{Status: "ok", ResultJSON: string(raw), Tainted: false}, nil
	})
}
