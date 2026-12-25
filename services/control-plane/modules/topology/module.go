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
	svc         *app.Service
	failoverSvc *app.FailoverService
	handler     *topohttp.Handler
	registry    *kernel.CapabilityRegistry
}

func New(db *gorm.DB, publisher kernel.EventPublisher, registry *kernel.CapabilityRegistry) *Module {
	var r app.TopologyRepository
	if db != nil {
		r = repo.NewRepository(db)
	}
	svc := app.NewService(r, publisher)
	failoverSvc := app.NewFailoverService(nil, svc, publisher)
	return &Module{
		svc:         svc,
		failoverSvc: failoverSvc,
		handler:     topohttp.NewHandler(svc).WithFailoverService(failoverSvc),
		registry:    registry,
	}
}

// WithOutboxRelayActive suppresses duplicate direct publisher.Publish calls when the
// control-plane OutboxRelay is draining cp.outbox_events asynchronously.
func (m *Module) WithOutboxRelayActive(active bool) *Module {
	m.svc.WithOutboxRelayActive(active)
	m.failoverSvc.WithOutboxRelayActive(active)
	return m
}

// WithOutboxStore binds a kernel.OutboxWriter for outbox-backed event delivery without double-publish.
func (m *Module) WithOutboxStore(store kernel.OutboxWriter) *Module {
	m.svc.WithOutboxStore(store)
	m.failoverSvc.WithOutboxStore(store)
	return m
}

// WithFailoverOutboxStore binds a kernel.OutboxWriter for regional failover events without
// duplicating topology node/edge writes that PGXRepository already records in-transaction (H3-04).
func (m *Module) WithFailoverOutboxStore(store kernel.OutboxWriter) *Module {
	m.failoverSvc.WithOutboxStore(store)
	return m
}

// WithPGPool attaches PostgreSQL pgxpool-backed topology and regional failover repositories enforcing FORCE RLS.
func (m *Module) WithPGPool(pool *pgxpool.Pool) *Module {
	if pool != nil {
		m.svc.WithRepository(repo.NewPGXRepository(pool))
		m.svc.WithOutboxRelayActive(true)
		m.failoverSvc.WithRepository(repo.NewPGXFailoverRepository(pool))
	}
	return m
}

func (m *Module) RegisterRoutes(router gin.IRoutes) {
	readGuard := kernel.RequireRoles("viewer", "auditor", "operator", "admin")
	writeGuard := kernel.RequireRoles("operator", "admin")
	adminGuard := kernel.RequireRoles("admin")

	router.POST("/api/v1/topology/nodes", writeGuard, m.handler.UpsertNode)
	router.POST("/api/v1/topology/edges", writeGuard, m.handler.UpsertEdge)
	router.GET("/api/v1/topology/neighbors", readGuard, m.handler.GetNeighbors)
	router.GET("/api/v1/topology/clusters", readGuard, m.handler.ListClusters)
	router.POST("/api/v1/topology/federated/blast-radius", writeGuard, m.handler.FederatedBlastRadius)
	router.GET("/api/v1/topology/regions/leases", readGuard, m.handler.ListRegionLeases)
	router.POST("/api/v1/topology/regions/leases/acquire", adminGuard, m.handler.AcquireRegionLease)
	router.POST("/api/v1/topology/regions/failover", adminGuard, m.handler.TriggerRegionFailover)
}

func (m *Module) RegisterCapabilities() error {
	return RegisterCapabilities(m.registry, m.svc)
}
