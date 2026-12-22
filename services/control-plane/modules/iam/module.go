// Package iam is the vertical slice for workspaces and RBAC policy evaluation.
package iam

import (
	"github.com/gin-gonic/gin"
	"github.com/intermind-ai/intermind/v2/services/control-plane/kernel"
	"github.com/intermind-ai/intermind/v2/services/control-plane/modules/iam/internal/app"
	iamhttp "github.com/intermind-ai/intermind/v2/services/control-plane/modules/iam/internal/http"
	"github.com/intermind-ai/intermind/v2/services/control-plane/modules/iam/internal/repo"
	"gorm.io/gorm"
)

type Module struct {
	svc      *app.Service
	handler  *iamhttp.Handler
	registry *kernel.CapabilityRegistry
}

func New(db *gorm.DB, registry *kernel.CapabilityRegistry) *Module {
	var r app.WorkspaceRepository
	if db != nil {
		r = repo.NewRepository(db)
	}
	svc := app.NewService(r)
	return &Module{
		svc:      svc,
		handler:  iamhttp.NewHandler(svc),
		registry: registry,
	}
}

func (m *Module) RegisterRoutes(router gin.IRoutes) {
	router.GET("/api/v1/workspaces", m.handler.ListWorkspaces)
	router.POST("/api/v1/workspaces", m.handler.CreateWorkspace)
	router.GET("/api/v1/iam/roles", m.handler.ListRoles)
}

func (m *Module) RegisterCapabilities() error {
	return RegisterCapabilities(m.registry, m.svc)
}
