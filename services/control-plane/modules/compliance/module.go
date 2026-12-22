// Package compliance is the vertical slice for audit trails, legal holds, and signed evidence bundles.
package compliance

import (
	"github.com/gin-gonic/gin"
	"github.com/intermind-ai/intermind/v2/services/control-plane/kernel"
	"github.com/intermind-ai/intermind/v2/services/control-plane/modules/compliance/internal/app"
	comphttp "github.com/intermind-ai/intermind/v2/services/control-plane/modules/compliance/internal/http"
	"github.com/intermind-ai/intermind/v2/services/control-plane/modules/compliance/internal/repo"
	"gorm.io/gorm"
)

type Module struct {
	svc      *app.Service
	handler  *comphttp.Handler
	registry *kernel.CapabilityRegistry
}

func New(db *gorm.DB, registry *kernel.CapabilityRegistry) (*Module, error) {
	var r app.ComplianceRepository
	if db != nil {
		r = repo.NewRepository(db)
	}
	svc, err := app.NewService(r)
	if err != nil {
		return nil, err
	}
	return &Module{
		svc:      svc,
		handler:  comphttp.NewHandler(svc),
		registry: registry,
	}, nil
}

func (m *Module) RegisterRoutes(router gin.IRoutes) {
	router.GET("/api/v1/compliance/audit-logs", m.handler.ListAuditLogs)
	router.POST("/api/v1/compliance/legal-holds", m.handler.CreateLegalHold)
	router.GET("/api/v1/compliance/legal-holds", m.handler.ListLegalHolds)
	router.POST("/api/v1/compliance/evidence-bundles", m.handler.CreateEvidenceBundle)
}

func (m *Module) RegisterCapabilities() error {
	return RegisterCapabilities(m.registry, m.svc)
}
