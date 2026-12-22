// Package telemetry is the vertical slice ingesting normalized alert observations.
package telemetry

import (
	"github.com/gin-gonic/gin"
	"github.com/intermind-ai/intermind/v2/services/control-plane/kernel"
	"github.com/intermind-ai/intermind/v2/services/control-plane/modules/telemetry/internal/app"
	telhttp "github.com/intermind-ai/intermind/v2/services/control-plane/modules/telemetry/internal/http"
	"github.com/intermind-ai/intermind/v2/services/control-plane/modules/telemetry/internal/repo"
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

func (m *Module) RegisterRoutes(router gin.IRoutes) {
	router.POST("/api/v1/telemetry/alerts", m.handler.IngestAlert)
	router.GET("/api/v1/telemetry/alerts", m.handler.QueryAlerts)
}

func (m *Module) RegisterCapabilities() error {
	return RegisterCapabilities(m.registry, m.svc)
}
