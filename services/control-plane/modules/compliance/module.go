// Package compliance is the vertical slice for audit trails, legal holds, and signed evidence bundles.
package compliance

import (
	"github.com/gin-gonic/gin"
	"github.com/DRAG0NM/Intermind/services/control-plane/kernel"
	"github.com/DRAG0NM/Intermind/services/control-plane/modules/compliance/internal/app"
	comphttp "github.com/DRAG0NM/Intermind/services/control-plane/modules/compliance/internal/http"
	"github.com/DRAG0NM/Intermind/services/control-plane/modules/compliance/internal/repo"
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
	readGuard := kernel.RequireRoles("viewer", "auditor", "operator", "admin")
	writeGuard := kernel.RequireRoles("operator", "admin")

	router.GET("/api/v1/compliance/audit-logs", readGuard, m.handler.ListAuditLogs)
	router.POST("/api/v1/compliance/legal-holds", writeGuard, m.handler.CreateLegalHold)
	router.GET("/api/v1/compliance/legal-holds", readGuard, m.handler.ListLegalHolds)
	router.POST("/api/v1/compliance/evidence-bundles", writeGuard, m.handler.CreateEvidenceBundle)
}

func (m *Module) RegisterCapabilities() error {
	return RegisterCapabilities(m.registry, m.svc)
}
