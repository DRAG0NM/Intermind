// Package telemetry is the vertical slice ingesting normalized alert observations.
package telemetry

import (
	"github.com/gin-gonic/gin"
	"github.com/DRAG0NM/Intermind/services/control-plane/kernel"
	"github.com/DRAG0NM/Intermind/services/control-plane/modules/telemetry/internal/app"
	telhttp "github.com/DRAG0NM/Intermind/services/control-plane/modules/telemetry/internal/http"
	"github.com/DRAG0NM/Intermind/services/control-plane/modules/telemetry/internal/repo"
	"gorm.io/gorm"
)

type Module struct {
	svc      *app.Service
	handler  *telhttp.Handler
	registry *kernel.CapabilityRegistry
}

func New(db *gorm.DB, publisher kernel.EventPublisher, registry *kernel.CapabilityRegistry) *Module {
	var r app.AlertRepository
	if db != nil {
		r = repo.NewRepository(db)
	}
	svc := app.NewService(r, publisher)
	return &Module{
		svc:      svc,
		handler:  telhttp.NewHandler(svc),
		registry: registry,
	}
}

// WithOutboxStore binds a kernel.OutboxWriter for outbox-backed telemetry alert delivery
// without direct double-publishing (H3-04).
func (m *Module) WithOutboxStore(store kernel.OutboxWriter) *Module {
	m.svc.WithOutboxStore(store)
	return m
}

// WithOutboxRelayActive suppresses direct publisher.Publish calls when OutboxRelay is active.
func (m *Module) WithOutboxRelayActive(active bool) *Module {
	m.svc.WithOutboxRelayActive(active)
	return m
}

func (m *Module) RegisterRoutes(router gin.IRoutes) {
	readGuard := kernel.RequireRoles("viewer", "auditor", "operator", "admin")
	writeGuard := kernel.RequireRoles("operator", "admin")

	router.POST("/api/v1/telemetry/alerts", writeGuard, m.handler.IngestAlert)
	router.GET("/api/v1/telemetry/alerts", readGuard, m.handler.QueryAlerts)
}

func (m *Module) RegisterCapabilities() error {
	return RegisterCapabilities(m.registry, m.svc)
}
