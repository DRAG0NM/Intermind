// Package gateway is the vertical slice managing SPIFFE mTLS QUIC/Yamux reverse tunnels.
package gateway

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"sync/atomic"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/DRAG0NM/Intermind/services/control-plane/kernel"
	"github.com/DRAG0NM/Intermind/services/control-plane/modules/gateway/internal/adapter"
	"github.com/DRAG0NM/Intermind/services/control-plane/modules/gateway/internal/app"
	"github.com/DRAG0NM/Intermind/services/control-plane/modules/gateway/internal/domain"
	gwhttp "github.com/DRAG0NM/Intermind/services/control-plane/modules/gateway/internal/http"
	"github.com/DRAG0NM/Intermind/services/control-plane/modules/gateway/internal/repo"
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

// TunnelListener represents a running mTLS reverse tunnel listener managed by the gateway module.
type TunnelListener interface {
	Addr() net.Addr
	Close() error
}

type managedTunnelListener struct {
	inner   TunnelListener
	stopped atomic.Bool
}

func (l *managedTunnelListener) Addr() net.Addr { return l.inner.Addr() }
func (l *managedTunnelListener) Close() error {
	l.stopped.Store(true)
	return l.inner.Close()
}

// StartQUIC binds the QUIC mTLS listener and accepts verified peer connections in the
// background until ctx is canceled or Close is called.
func (m *Module) StartQUIC(ctx context.Context, addr string, serverCert tls.Certificate, onError func(error)) (TunnelListener, error) {
	srv, err := m.ListenQUIC(addr, serverCert)
	if err != nil {
		return nil, err
	}
	managed := &managedTunnelListener{inner: srv}
	go func() {
		<-ctx.Done()
		_ = managed.Close()
	}()
	go func() {
		for {
			conn, _, err := srv.AcceptOne(ctx)
			if err != nil {
				if managed.stopped.Load() || ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
					return
				}
				if onError != nil {
					onError(err)
				}
				continue
			}
			go func() {
				<-ctx.Done()
				_ = conn.CloseWithError(0, "server shutdown")
			}()
		}
	}()
	return managed, nil
}

// StartYamux binds the TCP/TLS 1.3 Yamux fallback listener and accepts verified peer
// connections in the background until ctx is canceled or Close is called.
func (m *Module) StartYamux(ctx context.Context, addr string, serverCert tls.Certificate, onError func(error)) (TunnelListener, error) {
	srv, err := m.ListenYamux(addr, serverCert)
	if err != nil {
		return nil, err
	}
	managed := &managedTunnelListener{inner: srv}
	go func() {
		<-ctx.Done()
		_ = managed.Close()
	}()
	go func() {
		for {
			sess, _, err := srv.AcceptOne()
			if err != nil {
				if managed.stopped.Load() || ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
					return
				}
				if onError != nil {
					onError(err)
				}
				continue
			}
			go func() {
				<-ctx.Done()
				_ = sess.Close()
			}()
		}
	}()
	return managed, nil
}

func (m *Module) RegisterRoutes(router gin.IRoutes) {
	readGuard := kernel.RequireRoles("viewer", "auditor", "operator", "admin")
	writeGuard := kernel.RequireRoles("operator", "admin")

	router.GET("/api/v1/gateway/tunnels", readGuard, m.handler.ListTunnels)
	router.POST("/api/v1/gateway/tunnels/:id/revoke", writeGuard, m.handler.RevokeTunnel)
}

func (m *Module) RegisterCapabilities() error {
	return RegisterCapabilities(m.registry, m.svc)
}
