package domain_test

import (
	"errors"
	"testing"

	"github.com/intermind-ai/intermind/v2/services/control-plane/modules/iam/internal/domain"
	"github.com/intermind-ai/intermind/v2/services/control-plane/pkg/contracts"
)

func TestEvaluateActorPolicy(t *testing.T) {
	wsA := contracts.WorkspaceID("11111111-1111-1111-1111-111111111111")
	wsB := contracts.WorkspaceID("22222222-2222-2222-2222-222222222222")

	actor := contracts.ActorContext{
		ActorID:     "alice",
		WorkspaceID: wsA,
		Roles:       []string{string(domain.RoleOperator)},
	}
	if err := domain.EvaluateActorPolicy(actor, wsA, domain.PermTopologyWrite); err != nil {
		t.Fatalf("expected operator to have topology:write: %v", err)
	}
	if err := domain.EvaluateActorPolicy(actor, wsA, domain.PermComplianceHold); !errors.Is(err, domain.ErrAccessDenied) {
		t.Fatalf("expected operator to be denied compliance:hold, got %v", err)
	}
	if err := domain.EvaluateActorPolicy(actor, wsB, domain.PermAssetRead); !errors.Is(err, domain.ErrAccessDenied) {
		t.Fatalf("expected cross-workspace access to be denied, got %v", err)
	}
}
