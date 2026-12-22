// Command server is the thin explicit composition root for the Intermind v2.2 control plane.
package main

import (
	"context"
	"errors"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/DRAG0NM/Intermind/services/control-plane/kernel"
	"github.com/DRAG0NM/Intermind/services/control-plane/modules/asset"
	"github.com/DRAG0NM/Intermind/services/control-plane/modules/compliance"
	"github.com/DRAG0NM/Intermind/services/control-plane/modules/console"
	"github.com/DRAG0NM/Intermind/services/control-plane/modules/database"
	"github.com/DRAG0NM/Intermind/services/control-plane/modules/gateway"
	"github.com/DRAG0NM/Intermind/services/control-plane/modules/health"
	"github.com/DRAG0NM/Intermind/services/control-plane/modules/iam"
	"github.com/DRAG0NM/Intermind/services/control-plane/modules/kubernetes"
	"github.com/DRAG0NM/Intermind/services/control-plane/modules/nginx"
	"github.com/DRAG0NM/Intermind/services/control-plane/modules/pki"
	"github.com/DRAG0NM/Intermind/services/control-plane/modules/plugin"
	"github.com/DRAG0NM/Intermind/services/control-plane/modules/telemetry"
	"github.com/DRAG0NM/Intermind/services/control-plane/modules/topology"
	"github.com/gin-gonic/gin"
)

const maxRequestBodyBytes int64 = 1 << 20 // 1 MiB

type sliceModule interface {
	RegisterRoutes(gin.IRoutes)
	RegisterCapabilities() error
}

func main() {
	authSecret, ephemeral, err := kernel.ResolveAuthSecretFromEnv(os.Getenv)
	if err != nil {
		log.Fatalf("auth configuration failed: %v", err)
	}
	if ephemeral {
		log.Printf("WARNING: %s unset; generated ephemeral 32-byte signing key (%s=true)", kernel.AuthSecretEnvVar, kernel.DevEphemeralSecretEnvVar)
	}

	if rawGuardAddr := os.Getenv(kernel.GuardAddrEnvVar); rawGuardAddr != "" {
		addr, err := kernel.ParseGuardAddr(rawGuardAddr)
		if err != nil {
			log.Fatalf("invalid %s: %v", kernel.GuardAddrEnvVar, err)
		}
		log.Printf("intermind-guard endpoint configured: %s://%s", addr.Network, addr.Address)
	}

	host := os.Getenv("CONTROL_PLANE_HOST")
	if host == "" {
		host = "127.0.0.1"
	}
	port := os.Getenv("CONTROL_PLANE_PORT")
	if port == "" {
		port = "8080"
	}
	listenAddr := net.JoinHostPort(host, port)

	var publisher kernel.EventPublisher
	if natsURL := os.Getenv("NATS_URL"); natsURL != "" {
		jsPub, err := kernel.NewNATSJetStreamPublisher(natsURL)
		if err != nil {
			log.Fatalf("connect NATS JetStream: %v", err)
		}
		defer jsPub.Close()
		if err := jsPub.EnsureStream(kernel.DefaultJetStreamName); err != nil {
			log.Fatalf("ensure JetStream stream: %v", err)
		}
		publisher = jsPub
		log.Printf("NATS JetStream publisher connected: %s", natsURL)
	} else {
		publisher = kernel.NewInMemoryEventPublisher()
		log.Printf("NATS_URL unset; using in-memory event publisher")
	}

	trustDomain := os.Getenv("INTERMIND_TRUST_DOMAIN")
	registry := kernel.NewCapabilityRegistry(kernel.NewRoleWorkspaceAuthorizer())

	pkiMod, err := pki.New(trustDomain, registry)
	if err != nil {
		log.Fatalf("init pki module: %v", err)
	}
	compMod, err := compliance.New(nil, registry)
	if err != nil {
		log.Fatalf("init compliance module: %v", err)
	}

	modules := []sliceModule{
		health.New(nil, registry),
		iam.New(nil, registry),
		pkiMod,
		asset.New(nil, registry),
		gateway.New(nil, registry, pkiMod.RootPool(), pkiMod.TrustDomain()),
		topology.New(nil, publisher, registry),
		telemetry.New(nil, publisher, registry),
		compMod,
		kubernetes.New(nil, registry),
		database.New(nil, registry),
		nginx.New(nil, registry),
		console.New(nil, registry),
		plugin.New(nil, registry),
	}

	router := gin.New()
	router.Use(
		gin.Recovery(),
		kernel.MaxBodyBytesMiddleware(maxRequestBodyBytes),
		kernel.WorkspaceActorMiddleware(authSecret, true),
	)
	for _, mod := range modules {
		if err := mod.RegisterCapabilities(); err != nil {
			log.Fatalf("register capabilities: %v", err)
		}
		mod.RegisterRoutes(router)
	}

	srv := &http.Server{
		Addr:              listenAddr,
		Handler:           router,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    1 << 20,
	}

	go func() {
		log.Printf("control-plane listening on %s", listenAddr)
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Fatalf("http server failed: %v", err)
		}
	}()

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGINT, syscall.SIGTERM)
	<-stop

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := srv.Shutdown(ctx); err != nil {
		log.Printf("graceful shutdown error: %v", err)
	}
}
