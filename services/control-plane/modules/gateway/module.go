// Package gateway is the vertical slice managing SPIFFE mTLS QUIC/Yamux reverse tunnels.
package gateway

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/intermind-ai/intermind/v2/services/control-plane/kernel"
	"github.com/intermind-ai/intermind/v2/services/control-plane/modules/gateway/internal/adapter"
	"github.com/intermind-ai/intermind/v2/services/control-plane/modules/gateway/internal/app"
	"github.com/intermind-ai/intermind/v2/services/control-plane/modules/gateway/internal/domain"
	gwhttp "github.com/intermind-ai/intermind/v2/services/control-plane/modules/gateway/internal/http"
	"github.com/intermind-ai/intermind/v2/services/control-plane/modules/gateway/internal/repo"
	"gorm.io/gorm"
)

type Module struct {
	svc                 *app.Service
	handler             *gwhttp.Handler
	registry            *kernel.CapabilityRegistry
	rootPool            *x509.CertPool
	expectedTrustDomain string
}

func New(db *gorm.DB, registry *kernel.CapabilityRegistry, rootPool *x509.CertPool, expectedTrustDomain string) *Module {
	var r app.TunnelRepository
	if db != nil {
		r = repo.NewRepository(db)
	}
	svc := app.NewService(r)
	return &Module{
		svc:                 svc,
		handler:             gwhttp.NewHandler(svc),
		registry:            registry,
		rootPool:            rootPool,
		expectedTrustDomain: expectedTrustDomain,
	}
}

func (m *Module) ListenQUIC(addr string, serverCert tls.Certificate) (*adapter.QUICTunnelServer, error) {
	return adapter.ListenQUIC(addr, serverCert, m.rootPool, m.expectedTrustDomain, func(peer domain.PeerIdentity, protocol domain.TunnelProtocol, remoteAddr string, certExpiresAt time.Time) {
		_, _ = m.svc.RegisterTunnel(context.Background(), app.RegisterTunnelInput{
			WorkspaceID:   peer.WorkspaceID,
			AgentID:       peer.AgentID,
			SPIFFEURI:     peer.URI,
			Protocol:      protocol,
			RemoteAddr:    remoteAddr,
			CertExpiresAt: certExpiresAt,
		})
	})
}

func (m *Module) ListenYamux(addr string, serverCert tls.Certificate) (*adapter.YamuxTunnelServer, error) {
	return adapter.ListenYamux(addr, serverCert, m.rootPool, m.expectedTrustDomain, func(peer domain.PeerIdentity, protocol domain.TunnelProtocol, remoteAddr string, certExpiresAt time.Time) {
		_, _ = m.svc.RegisterTunnel(context.Background(), app.RegisterTunnelInput{
			WorkspaceID:   peer.WorkspaceID,
			AgentID:       peer.AgentID,
			SPIFFEURI:     peer.URI,
			Protocol:      protocol,
			RemoteAddr:    remoteAddr,
			CertExpiresAt: certExpiresAt,
		})
	})
}

func (m *Module) RegisterRoutes(router gin.IRoutes) {
	router.GET("/api/v1/gateway/tunnels", m.handler.ListTunnels)
	router.POST("/api/v1/gateway/tunnels/:id/revoke", m.handler.RevokeTunnel)
}

func (m *Module) RegisterCapabilities() error {
	return RegisterCapabilities(m.registry, m.svc)
}
