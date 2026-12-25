// Package nginx is the vertical slice for Nginx upstream, TLS cert inspection, and TNR-guarded reload.
package nginx

import (
	"crypto/x509"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/DRAG0NM/Intermind/services/control-plane/kernel"
	"github.com/DRAG0NM/Intermind/services/control-plane/modules/nginx/internal/adapter"
	"github.com/DRAG0NM/Intermind/services/control-plane/modules/nginx/internal/app"
	nginxhttp "github.com/DRAG0NM/Intermind/services/control-plane/modules/nginx/internal/http"
	"github.com/DRAG0NM/Intermind/services/control-plane/modules/nginx/internal/repo"
	"gorm.io/gorm"
)

// EnvEnableLiveTLSInspector enables live TLS certificate inspection on nginx upstreams.
const EnvEnableLiveTLSInspector = "INTERMIND_ENABLE_LIVE_TLS_INSPECTOR"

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

// WithConfigReloader attaches an optional live nginx apply+reload driver.
func (m *Module) WithConfigReloader(reloader app.ConfigReloader) *Module {
	m.svc.WithConfigReloader(reloader)
	return m
}

// WithTLSInspector attaches an optional live TLS certificate inspector.
func (m *Module) WithTLSInspector(inspector app.TLSInspector) *Module {
	m.svc.WithTLSInspector(inspector)
	return m
}

// NewLiveTLSInspector builds a live TLS certificate inspector backed by crypto/tls.
func NewLiveTLSInspector(timeout time.Duration, rootCAs *x509.CertPool) app.TLSInspector {
	return adapter.NewLiveTLSInspector(timeout, rootCAs)
}

// ConfigureFromEnv attaches a live NginxConfigTester when NGINX_BIN is set
// and/or an AtomicFileNginxReloader when NGINX_CONFIG_DIR is set.
// It returns (false, nil) when neither is set (simulator mode).
func (m *Module) ConfigureFromEnv(getenv func(string) string) (bool, error) {
	configured := false
	tester, err := adapter.NewNginxConfigTesterFromEnv(getenv)
	if err != nil {
		return false, err
	}
	if tester != nil {
		m.svc.WithConfigTester(tester)
		configured = true
	}
	reloader, err := adapter.NewAtomicFileNginxReloaderFromEnv(getenv)
	if err != nil {
		return false, err
	}
	if reloader != nil {
		m.svc.WithConfigReloader(reloader)
		configured = true
	}
	return configured, nil
}

func (m *Module) RegisterRoutes(router gin.IRoutes) {
	readGuard := kernel.RequireRoles("viewer", "auditor", "operator", "admin")
	writeGuard := kernel.RequireRoles("operator", "admin")

	router.GET("/api/v1/nginx/upstreams", readGuard, m.handler.ListUpstreams)
	router.GET("/api/v1/nginx/upstreams/lookup", readGuard, m.handler.GetUpstream)
	router.POST("/api/v1/nginx/upstreams", writeGuard, m.handler.UpsertUpstream)
	router.GET("/api/v1/nginx/certificates", readGuard, m.handler.InspectCertificates)
	router.POST("/api/v1/nginx/config/test", writeGuard, m.handler.TestConfig)
	router.POST("/api/v1/nginx/config/snapshot", writeGuard, m.handler.CreateSnapshot)
	router.POST("/api/v1/nginx/config/reload", writeGuard, m.handler.ReloadConfig)
}

func (m *Module) RegisterCapabilities() error {
	return RegisterCapabilities(m.registry, m.svc)
}
