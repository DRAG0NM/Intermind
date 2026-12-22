// Package nginx is the vertical slice for Nginx upstream, TLS cert inspection, and TNR-guarded reload.
package nginx

import (
	"github.com/gin-gonic/gin"
	"github.com/DRAG0NM/Intermind/services/control-plane/kernel"
	"github.com/DRAG0NM/Intermind/services/control-plane/modules/nginx/internal/adapter"
	"github.com/DRAG0NM/Intermind/services/control-plane/modules/nginx/internal/app"
	nginxhttp "github.com/DRAG0NM/Intermind/services/control-plane/modules/nginx/internal/http"
	"github.com/DRAG0NM/Intermind/services/control-plane/modules/nginx/internal/repo"
	"gorm.io/gorm"
)

type Module struct {
	svc      *app.Service
	handler  *nginxhttp.Handler
	registry *kernel.CapabilityRegistry
}

func New(db *gorm.DB, registry *kernel.CapabilityRegistry) *Module {
	var r app.UpstreamRepository
	if db != nil {
		r = repo.NewRepository(db)
	}
	svc := app.NewService(r)
	return &Module{
		svc:      svc,
		handler:  nginxhttp.NewHandler(svc),
		registry: registry,
	}
}

// WithConfigTester attaches an optional live nginx -t config tester.
func (m *Module) WithConfigTester(tester app.ConfigTester) *Module {
	m.svc.WithConfigTester(tester)
	return m
}

// WithTLSInspector attaches an optional live TLS certificate inspector.
func (m *Module) WithTLSInspector(inspector app.TLSInspector) *Module {
	m.svc.WithTLSInspector(inspector)
	return m
}

// ConfigureFromEnv attaches a live NginxConfigTester when NGINX_BIN is set.
// It returns (false, nil) when NGINX_BIN is unset (simulator mode).
func (m *Module) ConfigureFromEnv(getenv func(string) string) (bool, error) {
	tester, err := adapter.NewNginxConfigTesterFromEnv(getenv)
	if err != nil {
		return false, err
	}
	if tester == nil {
		return false, nil
	}
	m.svc.WithConfigTester(tester)
	return true, nil
}

func (m *Module) RegisterRoutes(router gin.IRoutes) {
	router.GET("/api/v1/nginx/upstreams", m.handler.ListUpstreams)
	router.GET("/api/v1/nginx/upstreams/lookup", m.handler.GetUpstream)
	router.POST("/api/v1/nginx/upstreams", m.handler.UpsertUpstream)
	router.GET("/api/v1/nginx/certificates", m.handler.InspectCertificates)
	router.POST("/api/v1/nginx/config/test", m.handler.TestConfig)
	router.POST("/api/v1/nginx/config/snapshot", m.handler.CreateSnapshot)
	router.POST("/api/v1/nginx/config/reload", m.handler.ReloadConfig)
}

func (m *Module) RegisterCapabilities() error {
	return RegisterCapabilities(m.registry, m.svc)
}
