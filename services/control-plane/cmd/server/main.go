// Command server is the thin explicit composition root for the Intermind v2.2 control plane.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/DRAG0NM/Intermind/services/control-plane/kernel"
	"github.com/DRAG0NM/Intermind/services/control-plane/migrations"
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
	"github.com/DRAG0NM/Intermind/services/control-plane/pkg/contracts"
	"github.com/gin-gonic/gin"
)

const (
	maxRequestBodyBytes int64 = 1 << 20 // 1 MiB
	systemWorkspaceID         = "00000000-0000-0000-0000-000000000000"
	gatewayServerTTL          = 24 * time.Hour

	envOutboxPollInterval   = "OUTBOX_POLL_INTERVAL"
	envGatewayListenAddr    = "GATEWAY_LISTEN_ADDR"
	envGatewayProtocol      = "GATEWAY_PROTOCOL"
	envGatewayYamuxAddr     = "GATEWAY_YAMUX_LISTEN_ADDR"
	envGinMode              = "GIN_MODE"

	serviceName    = "intermind-control-plane"
	serviceVersion = "1.37.0"

	minProductionSecretBytes       = 32
	minProductionSecretUniqueBytes = 8
)

type sliceModule interface {
	RegisterRoutes(gin.IRoutes)
	RegisterCapabilities() error
}

// configureGinMode switches Gin to ReleaseMode when INTERMIND_ENV is "production"
// or "prod" (case-insensitive) and GIN_MODE is not explicitly set.
func configureGinMode(intermindEnv, ginMode string) string {
	if explicit := strings.TrimSpace(ginMode); explicit != "" {
		gin.SetMode(explicit)
		return gin.Mode()
	}
	if kernel.IsProductionEnv(intermindEnv) {
		gin.SetMode(gin.ReleaseMode)
	}
	return gin.Mode()
}

func buildRouter(authSecret []byte, pgOutboxStore *kernel.PgOutboxStore, modules []sliceModule) (*gin.Engine, error) {
	metrics := kernel.NewHTTPMetrics(kernel.DefaultMaxMetricSeries)
	router := gin.New()
	router.Use(
		gin.Recovery(),
		kernel.RequestIDMiddleware(),
		metrics.Middleware(),
		kernel.MaxBodyBytesMiddleware(maxRequestBodyBytes),
	)
	// Unauthenticated liveness and metrics probes registered BEFORE WorkspaceActorMiddleware.
	// /healthz and all /api/v1/* routes remain behind auth + RBAC middleware below.
	router.GET("/livez", func(c *gin.Context) {
		c.JSON(http.StatusOK, gin.H{
			"status":  "ok",
			"service": serviceName,
			"version": serviceVersion,
		})
	})
	router.GET("/metrics", metrics.Handler())

	router.Use(
		kernel.WorkspaceActorMiddleware(authSecret, true),
		kernel.HTTPRBACMiddleware(),
	)
	if pgOutboxStore != nil {
		router.Use(func(c *gin.Context) {
			if actor, ok := kernel.ActorFromGin(c); ok {
				pgOutboxStore.RegisterWorkspace(actor.WorkspaceID)
			}
			c.Next()
		})
	}
	for _, mod := range modules {
		if err := mod.RegisterCapabilities(); err != nil {
			return nil, fmt.Errorf("register capabilities: %w", err)
		}
		mod.RegisterRoutes(router)
	}
	return router, nil
}

func parseOutboxPollInterval(raw string) (time.Duration, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return kernel.DefaultOutboxPollInterval, nil
	}
	d, err := time.ParseDuration(trimmed)
	if err != nil {
		return 0, fmt.Errorf("parse %s %q: %w", envOutboxPollInterval, trimmed, err)
	}
	if d <= 0 {
		return 0, fmt.Errorf("%s must be positive, got %s", envOutboxPollInterval, d)
	}
	return d, nil
}

func gatewaySANIPs(listenAddr string) []net.IP {
	ips := []net.IP{net.ParseIP("127.0.0.1")}
	host, _, err := net.SplitHostPort(listenAddr)
	if err != nil || host == "" {
		return ips
	}
	parsed := net.ParseIP(host)
	if parsed != nil && !parsed.IsUnspecified() && !parsed.Equal(ips[0]) {
		ips = append(ips, parsed)
	}
	return ips
}

func buildGuardClientFromEnv(getenv func(string) string) (kernel.GuardClient, error) {
	raw := strings.TrimSpace(getenv(kernel.GuardAddrEnvVar))
	if raw == "" {
		return nil, nil
	}
	addr, err := kernel.ParseGuardAddr(raw)
	if err != nil {
		return nil, fmt.Errorf("invalid %s: %w", kernel.GuardAddrEnvVar, err)
	}
	var opts []kernel.GuardClientOption
	if token := strings.TrimSpace(getenv(kernel.GuardAPITokenEnvVar)); token != "" {
		opts = append(opts, kernel.WithAPIToken(token))
	}
	return kernel.NewRemoteGuardClient(addr, opts...), nil
}

func validateProductionSecret(envName, value string) error {
	if len(value) < minProductionSecretBytes {
		return fmt.Errorf("production boot refused: %s must be at least %d bytes", envName, minProductionSecretBytes)
	}
	unique := make(map[byte]struct{}, len(value))
	for i := 0; i < len(value); i++ {
		unique[value[i]] = struct{}{}
	}
	if len(unique) < minProductionSecretUniqueBytes {
		return fmt.Errorf(
			"production boot refused: %s has insufficient entropy (%d unique bytes, require at least %d)",
			envName,
			len(unique),
			minProductionSecretUniqueBytes,
		)
	}
	lower := strings.ToLower(value)
	for _, forbidden := range []string{
		"dev_only_local",
		"dev_only",
		"override_me",
		"replace_with",
		"changeme",
		"example",
		"default_",
		"placeholder",
	} {
		if strings.Contains(lower, forbidden) {
			return fmt.Errorf("production boot refused: %s contains a forbidden dev/placeholder secret value", envName)
		}
	}
	return nil
}

// ValidateProductionConfig enforces fail-closed production boot requirements (M2-09, H3-03).
// When INTERMIND_ENV=production, DATABASE_URL, auth signing secret (INTERMIND_AUTH_SECRET or
// CONTROL_PLANE_AUTH_SECRET), INTERMIND_COMPLIANCE_HMAC_KEY, INTERMIND_EVENT_SIGNING_SECRET,
// and INTERMIND_CONSOLE_CHAIN_KEY MUST all be configured and strong (>= 32 bytes, non-trivial entropy, non-placeholder).
func ValidateProductionConfig(getenv func(string) string) error {
	if getenv == nil {
		getenv = func(string) string { return "" }
	}
	if !kernel.IsProductionEnv(getenv(kernel.IntermindEnvVar)) {
		return nil
	}
	var missing []string
	dsn := strings.TrimSpace(getenv(kernel.DatabaseURLEnvVar))
	if dsn == "" {
		missing = append(missing, kernel.DatabaseURLEnvVar)
	} else if err := kernel.ValidateDatabaseURL(dsn); err != nil {
		return fmt.Errorf("production config invalid %s: %w", kernel.DatabaseURLEnvVar, err)
	}

	authEnvName := kernel.IntermindAuthSecretEnvVar
	authSecret := strings.TrimSpace(getenv(kernel.IntermindAuthSecretEnvVar))
	if authSecret == "" {
		authSecret = strings.TrimSpace(getenv(kernel.AuthSecretEnvVar))
		if authSecret != "" {
			authEnvName = kernel.AuthSecretEnvVar
		}
	}
	if authSecret == "" {
		missing = append(missing, kernel.IntermindAuthSecretEnvVar)
	}

	complianceKey := strings.TrimSpace(getenv(compliance.ComplianceHMACKeyEnvVar))
	if complianceKey == "" {
		missing = append(missing, compliance.ComplianceHMACKeyEnvVar)
	}

	eventSigningSecret := strings.TrimSpace(getenv(kernel.EventSigningSecretEnvVar))
	if eventSigningSecret == "" {
		missing = append(missing, kernel.EventSigningSecretEnvVar)
	}

	consoleChainKey := strings.TrimSpace(getenv(console.ConsoleChainKeyEnvVar))
	if consoleChainKey == "" {
		missing = append(missing, console.ConsoleChainKeyEnvVar)
	}

	if len(missing) > 0 {
		return fmt.Errorf("production boot refused: missing required environment variables: %s", strings.Join(missing, ", "))
	}

	for _, sec := range []struct {
		name string
		val  string
	}{
		{authEnvName, authSecret},
		{compliance.ComplianceHMACKeyEnvVar, complianceKey},
		{kernel.EventSigningSecretEnvVar, eventSigningSecret},
		{console.ConsoleChainKeyEnvVar, consoleChainKey},
	} {
		if err := validateProductionSecret(sec.name, sec.val); err != nil {
			return err
		}
	}
	if guardToken := strings.TrimSpace(getenv(kernel.GuardAPITokenEnvVar)); guardToken != "" {
		if err := validateProductionSecret(kernel.GuardAPITokenEnvVar, guardToken); err != nil {
			return err
		}
	}
	return nil
}

func runMigrateOnly(ctx context.Context, getenv func(string) string) error {
	if getenv == nil {
		getenv = func(string) string { return "" }
	}
	dsn := strings.TrimSpace(getenv(kernel.DatabaseURLEnvVar))
	if dsn == "" {
		return fmt.Errorf("--migrate-only requires %s to be set", kernel.DatabaseURLEnvVar)
	}
	pgPool, err := kernel.OpenPGPool(ctx, dsn)
	if err != nil {
		return fmt.Errorf("connect postgresql for migrations (%s): %w", kernel.DatabaseURLEnvVar, err)
	}
	defer pgPool.Close()

	applied, err := kernel.RunMigrationsFromFS(ctx, pgPool, migrations.Files)
	if err != nil {
		return fmt.Errorf("apply embedded migrations: %w", err)
	}
	log.Printf("migrations completed cleanly (%d newly applied)", applied)
	return nil
}

func isLiveTLSInspectorEnabled(getenv func(string) string) bool {
	if getenv == nil {
		return false
	}
	raw := strings.ToLower(strings.TrimSpace(getenv(nginx.EnvEnableLiveTLSInspector)))
	switch raw {
	case "", "false", "0", "no", "off":
		return false
	default:
		return true
	}
}

func startGatewayListeners(
	ctx context.Context,
	pkiMod *pki.Module,
	gwMod *gateway.Module,
	getenv func(string) string,
) ([]gateway.TunnelListener, error) {
	primaryAddr := strings.TrimSpace(getenv(envGatewayListenAddr))
	yamuxAddr := strings.TrimSpace(getenv(envGatewayYamuxAddr))
	if primaryAddr == "" && yamuxAddr == "" {
		return nil, nil
	}

	proto := strings.ToLower(strings.TrimSpace(getenv(envGatewayProtocol)))
	if proto == "" {
		proto = "quic"
	}

	sanAddr := primaryAddr
	if sanAddr == "" {
		sanAddr = yamuxAddr
	}
	serverCert, _, err := pkiMod.IssueSVID(
		systemWorkspaceID,
		"gateway-server",
		gatewayServerTTL,
		[]string{"localhost", "gateway"},
		gatewaySANIPs(sanAddr),
	)
	if err != nil {
		return nil, fmt.Errorf("mint gateway server SVID: %w", err)
	}

	onErr := func(err error) {
		log.Printf("gateway listener error: %v", err)
	}

	var listeners []gateway.TunnelListener
	closeAll := func() {
		for _, ln := range listeners {
			_ = ln.Close()
		}
	}

	if primaryAddr != "" {
		var ln gateway.TunnelListener
		switch proto {
		case "quic":
			ln, err = gwMod.StartQUIC(ctx, primaryAddr, serverCert, onErr)
		case "yamux":
			ln, err = gwMod.StartYamux(ctx, primaryAddr, serverCert, onErr)
		default:
			return nil, fmt.Errorf("unsupported %s %q (expected quic or yamux)", envGatewayProtocol, proto)
		}
		if err != nil {
			closeAll()
			return nil, fmt.Errorf("start %s gateway listener on %s: %w", proto, primaryAddr, err)
		}
		listeners = append(listeners, ln)
		log.Printf("gateway %s mTLS listener started on %s", proto, ln.Addr())
	}

	if yamuxAddr != "" && !(primaryAddr != "" && proto == "yamux" && yamuxAddr == primaryAddr) {
		ln, err := gwMod.StartYamux(ctx, yamuxAddr, serverCert, onErr)
		if err != nil {
			closeAll()
			return nil, fmt.Errorf("start yamux gateway listener on %s: %w", yamuxAddr, err)
		}
		listeners = append(listeners, ln)
		log.Printf("gateway yamux mTLS listener started on %s", ln.Addr())
	}

	return listeners, nil
}

func main() {
	migrateOnly := flag.Bool("migrate-only", false, "apply embedded PostgreSQL SQL migrations against DATABASE_URL and exit")
	flag.Parse()

	if *migrateOnly {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		defer cancel()
		if err := runMigrateOnly(ctx, os.Getenv); err != nil {
			log.Fatalf("migration failed: %v", err)
		}
		return
	}

	if err := ValidateProductionConfig(os.Getenv); err != nil {
		log.Fatalf("%v", err)
	}
	ginMode := configureGinMode(os.Getenv(kernel.IntermindEnvVar), os.Getenv(envGinMode))
	log.Printf("gin mode configured: %s", ginMode)

	authSecret, ephemeral, err := kernel.ResolveAuthSecretFromEnv(os.Getenv)
	if err != nil {
		log.Fatalf("auth configuration failed: %v", err)
	}
	if ephemeral {
		log.Printf("WARNING: %s unset; generated ephemeral 32-byte signing key (%s=true)", kernel.AuthSecretEnvVar, kernel.DevEphemeralSecretEnvVar)
	}

	guardClient, err := buildGuardClientFromEnv(os.Getenv)
	if err != nil {
		log.Fatalf("%v", err)
	}
	if guardClient != nil {
		log.Printf("intermind-guard client configured: %s", os.Getenv(kernel.GuardAddrEnvVar))
	}

	pollInterval, err := parseOutboxPollInterval(os.Getenv(envOutboxPollInterval))
	if err != nil {
		log.Fatalf("%v", err)
	}

	bgCtx, bgCancel := context.WithCancel(context.Background())
	defer bgCancel()

	var eventSigningSecret []byte
	if rawSig := strings.TrimSpace(os.Getenv(kernel.EventSigningSecretEnvVar)); rawSig != "" {
		eventSigningSecret = []byte(rawSig)
		log.Printf("CloudEvent HMAC-SHA256 envelope signing enabled (%s)", kernel.EventSigningSecretEnvVar)
	}

	var publisher kernel.EventPublisher
	if natsURL := os.Getenv("NATS_URL"); natsURL != "" {
		jsPub, err := kernel.NewNATSJetStreamPublisher(natsURL)
		if err != nil {
			log.Fatalf("connect NATS JetStream: %v", err)
		}
		defer jsPub.Close()
		if len(eventSigningSecret) > 0 {
			jsPub.WithSigningSecret(eventSigningSecret)
		}
		if err := jsPub.EnsureStream(kernel.DefaultJetStreamName); err != nil {
			log.Fatalf("ensure JetStream stream: %v", err)
		}
		publisher = jsPub
		log.Printf("NATS JetStream publisher connected: %s", kernel.RedactDSN(natsURL))
	} else {
		memPub := kernel.NewInMemoryEventPublisher()
		if len(eventSigningSecret) > 0 {
			memPub.WithSigningSecret(eventSigningSecret)
		}
		publisher = memPub
		log.Printf("NATS_URL unset; using in-memory event publisher")
	}

	var (
		dbPinger      func(context.Context) error
		outboxStore   kernel.OutboxStore = kernel.NewInMemoryOutboxStore()
		pgOutboxStore *kernel.PgOutboxStore
	)
	trustDomain := os.Getenv("INTERMIND_TRUST_DOMAIN")
	registry := kernel.NewCapabilityRegistry(kernel.NewRoleWorkspaceAuthorizer())
	pkiMod, err := pki.New(trustDomain, registry)
	if err != nil {
		log.Fatalf("init pki module: %v", err)
	}
	assetMod := asset.New(nil, registry)
	topologyMod := topology.New(nil, publisher, registry)
	telemetryMod := telemetry.New(nil, publisher, registry)
	dbMod := database.New(nil, registry)
	k8sMod := kubernetes.New(nil, registry)
	nginxMod := nginx.New(nil, registry)
	compMod, err := compliance.New(nil, registry)
	if err != nil {
		log.Fatalf("init compliance module: %v", err)
	}
	consoleMod := console.New(nil, registry)
	if err := consoleMod.ConfigureChainKeyFromEnv(os.Getenv); err != nil {
		log.Fatalf("configure console HMAC chain key: %v", err)
	}

	if dsn := strings.TrimSpace(os.Getenv(kernel.DatabaseURLEnvVar)); dsn != "" {
		pgPool, err := kernel.OpenPGPool(bgCtx, dsn)
		if err != nil {
			log.Fatalf("connect postgresql (%s): %v", kernel.DatabaseURLEnvVar, err)
		}
		defer pgPool.Close()
		dbPinger = pgPool.Ping
		pgOutboxStore = kernel.NewPgOutboxStore(pgPool)
		outboxStore = pgOutboxStore
		assetMod.WithPGPool(pgPool)
		topologyMod.WithPGPool(pgPool)
		topologyMod.WithFailoverOutboxStore(outboxStore)
		compMod.WithPGPool(pgPool)
		consoleMod.WithPGPool(pgPool)
		k8sMod.WithPGPool(pgPool)
		pkiMod.WithPGPool(pgPool)
		// Never wire control-plane's own cp.* primary pool into dbMod as a fake target inspector (C2-01).
		log.Printf("postgresql pool connected via %s (persistent outbox with RLS claim lease, asset/topology/compliance/console/k8s-snapshot/pki-revocation pgx repos enabled)", kernel.DatabaseURLEnvVar)
	} else {
		topologyMod.WithOutboxStore(outboxStore)
		log.Printf("%s unset; running with in-memory repositories, outbox, and db simulator", kernel.DatabaseURLEnvVar)
	}
	telemetryMod.WithOutboxStore(outboxStore)

	if liveK8s, err := k8sMod.ConfigureFromEnv(os.Getenv); err != nil {
		log.Fatalf("configure kubernetes live driver: %v", err)
	} else if liveK8s {
		log.Printf("kubernetes live REST driver enabled (KUBE_API_URL, scoped workspace tokens supported)")
	} else {
		log.Printf("KUBE_API_URL unset; kubernetes module running in simulator mode")
	}

	if liveNginx, err := nginxMod.ConfigureFromEnv(os.Getenv); err != nil {
		log.Fatalf("configure nginx live driver: %v", err)
	} else if liveNginx {
		log.Printf("nginx live driver enabled (NGINX_BIN / NGINX_CONFIG_DIR)")
	} else {
		log.Printf("NGINX_BIN and NGINX_CONFIG_DIR unset; nginx module running in simulator mode")
	}

	if isLiveTLSInspectorEnabled(os.Getenv) {
		nginxMod.WithTLSInspector(nginx.NewLiveTLSInspector(5*time.Second, nil))
		log.Printf("nginx live TLS certificate inspector enabled (%s)", nginx.EnvEnableLiveTLSInspector)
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

	outboxRelay := kernel.NewOutboxRelay(outboxStore, publisher, 100, 500*time.Millisecond, 30*time.Second)
	if len(eventSigningSecret) > 0 {
		outboxRelay.WithSigningSecret(eventSigningSecret)
	}

	healthMod := health.New(nil, registry)
	if dbPinger != nil {
		healthMod.WithDBPinger(dbPinger)
	}
	gwMod := gateway.New(nil, registry, pkiMod.RootPool(), pkiMod.TrustDomain()).
		WithPeerCertVerifier(pkiMod.VerifyPeerCert)
	pkiMod.SetOnRevoked(func(ws contracts.WorkspaceID, _ string, agentID string) {
		if agentID != "" {
			_, _ = gwMod.RevokeAgent(context.Background(), ws, agentID)
		}
	})
	if guardClient != nil {
		dbMod.WithGuard(guardClient)
		consoleMod.WithGuard(guardClient)
	}
	pluginMod := plugin.New(nil, registry).WithHTTPHealthChecker(5 * time.Second)

	modules := []sliceModule{
		healthMod,
		iam.New(nil, registry),
		pkiMod,
		assetMod,
		gwMod,
		topologyMod,
		telemetryMod,
		compMod,
		k8sMod,
		dbMod,
		nginxMod,
		consoleMod,
		pluginMod,
	}

	router, err := buildRouter(authSecret, pgOutboxStore, modules)
	if err != nil {
		log.Fatalf("build router: %v", err)
	}

	var bgWG sync.WaitGroup
	bgWG.Add(1)
	go func() {
		defer bgWG.Done()
		log.Printf("outbox relay started (interval=%s)", pollInterval)
		if err := outboxRelay.Run(bgCtx, pollInterval, func(err error) {
			log.Printf("outbox relay dispatch error: %v", err)
		}); err != nil {
			log.Printf("outbox relay exited with error: %v", err)
		}
	}()

	gwListeners, err := startGatewayListeners(bgCtx, pkiMod, gwMod, os.Getenv)
	if err != nil {
		bgCancel()
		bgWG.Wait()
		log.Fatalf("start gateway listeners: %v", err)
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
		log.Printf("graceful http shutdown error: %v", err)
	}

	bgCancel()
	for _, ln := range gwListeners {
		if err := ln.Close(); err != nil {
			log.Printf("gateway listener close error: %v", err)
		}
	}
	bgWG.Wait()
}
