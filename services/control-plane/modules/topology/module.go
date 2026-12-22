// Package topology is the vertical slice owning the current-state objective graph SoT.
package topology

import (
	"github.com/gin-gonic/gin"
	"github.com/DRAG0NM/Intermind/services/control-plane/kernel"
	"github.com/DRAG0NM/Intermind/services/control-plane/modules/topology/internal/app"
	topohttp "github.com/DRAG0NM/Intermind/services/control-plane/modules/topology/internal/http"
	"github.com/DRAG0NM/Intermind/services/control-plane/modules/topology/internal/repo"
	"github.com/jackc/pgx/v5/pgxpool"
	"gorm.io/gorm"
)

type Module struct {
	svc      *app.Service
	handler  *topohttp.Handler
	registry *kernel.CapabilityRegistry
}

func New(db *gorm.DB, publisher kernel.EventPublisher, registry *kernel.CapabilityRegistry) *Module {
	var r app.TopologyRepository
	if db != nil {
		r = repo.NewRepository(db)
	}
	svc := app.NewService(r, publisher)
	return &Module{
		svc:      svc,
		handler:  topohttp.NewHandler(svc),
		registry: registry,
	}
}

// WithPGPool attaches a PostgreSQL pgxpool-backed topology repository enforcing FORCE RLS.
func (m *Module) WithPGPool(pool *pgxpool.Pool) *Module {
	if pool != nil {
		m.svc.WithRepository(repo.NewPGXRepository(pool))
	}
	return m
}

func (m *Module) RegisterRoutes(router gin.IRoutes) {
	router.POST("/api/v1/topology/nodes", m.handler.UpsertNode)
	router.POST("/api/v1/topology/edges", m.handler.UpsertEdge)
	router.GET("/api/v1/topology/neighbors", m.handler.GetNeighbors)
	router.GET("/api/v1/topology/clusters", m.handler.ListClusters)
	router.POST("/api/v1/topology/federated/blast-radius", m.handler.FederatedBlastRadius)
}

func (m *Module) RegisterCapabilities() error {
	return RegisterCapabilities(m.registry, m.svc)
}
