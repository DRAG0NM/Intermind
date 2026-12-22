// Package kubernetes is the vertical slice for cluster/deployment inventory and TNR-guarded rollouts.
package kubernetes

import (
	"github.com/gin-gonic/gin"
	"github.com/DRAG0NM/Intermind/services/control-plane/kernel"
	"github.com/DRAG0NM/Intermind/services/control-plane/modules/kubernetes/internal/app"
	k8shttp "github.com/DRAG0NM/Intermind/services/control-plane/modules/kubernetes/internal/http"
	"github.com/DRAG0NM/Intermind/services/control-plane/modules/kubernetes/internal/repo"
	"gorm.io/gorm"
)

type Module struct {
	svc      *app.Service
	handler  *k8shttp.Handler
	registry *kernel.CapabilityRegistry
}

func New(db *gorm.DB, registry *kernel.CapabilityRegistry) *Module {
	var r app.DeploymentRepository
	if db != nil {
		r = repo.NewRepository(db)
	}
	svc := app.NewService(r)
	return &Module{
		svc:      svc,
		handler:  k8shttp.NewHandler(svc),
		registry: registry,
	}
}

func (m *Module) RegisterRoutes(router gin.IRoutes) {
	router.GET("/api/v1/k8s/clusters", m.handler.ListClusters)
	router.GET("/api/v1/k8s/deployments", m.handler.ListDeployments)
	router.GET("/api/v1/k8s/deployments/lookup", m.handler.GetDeployment)
	router.POST("/api/v1/k8s/deployments", m.handler.UpsertDeployment)
	router.GET("/api/v1/k8s/deployments/rollout-history", m.handler.GetRolloutHistory)
	router.POST("/api/v1/k8s/deployments/snapshot", m.handler.CreateSnapshot)
	router.POST("/api/v1/k8s/deployments/scale", m.handler.ScaleDeployment)
	router.POST("/api/v1/k8s/deployments/rollback", m.handler.RollbackDeployment)
	router.GET("/api/v1/k8s/pods", m.handler.ListPods)
}

func (m *Module) RegisterCapabilities() error {
	return RegisterCapabilities(m.registry, m.svc)
}
