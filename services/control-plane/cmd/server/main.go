// Command server is the thin explicit composition root for the Intermind v2.2 control plane.
package main

import (
	"context"
	"errors"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/intermind-ai/intermind/v2/services/control-plane/kernel"
	"github.com/intermind-ai/intermind/v2/services/control-plane/modules/health"
)

func main() {
	if rawGuardAddr := os.Getenv(kernel.GuardAddrEnvVar); rawGuardAddr != "" {
		addr, err := kernel.ParseGuardAddr(rawGuardAddr)
		if err != nil {
			log.Fatalf("invalid %s: %v", kernel.GuardAddrEnvVar, err)
		}
		log.Printf("intermind-guard endpoint configured: %s://%s", addr.Network, addr.Address)
	}

	port := os.Getenv("CONTROL_PLANE_PORT")
	if port == "" {
		port = "8080"
	}

	registry := kernel.NewCapabilityRegistry(nil)
	healthMod := health.New(nil, registry)
	if err := healthMod.RegisterCapabilities(); err != nil {
		log.Fatalf("register health capabilities: %v", err)
	}

	router := gin.New()
	router.Use(gin.Recovery(), kernel.WorkspaceActorMiddleware(false))
	healthMod.RegisterRoutes(router)

	srv := &http.Server{
		Addr:              ":" + port,
		Handler:           router,
		ReadHeaderTimeout: 5 * time.Second,
	}

	go func() {
		log.Printf("control-plane listening on :%s", port)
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
