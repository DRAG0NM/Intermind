package adapter

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestLiveTLSInspectorAgainstTLSServer(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())

	insp := NewLiveTLSInspector(3*time.Second, pool)
	now := time.Now().UTC()
	insp.nowFn = func() time.Time { return now }

	addr := srv.Listener.Addr().String()
	detail, err := insp.InspectCertificate(context.Background(), addr, "127.0.0.1")
	if err != nil {
		t.Fatalf("InspectCertificate failed: %v", err)
	}
	if detail.Subject == "" || detail.Issuer == "" {
		t.Fatalf("expected non-empty subject and issuer, got %+v", detail)
	}
	if !detail.NotAfter.Equal(srv.Certificate().NotAfter.UTC()) {
		t.Fatalf("NotAfter mismatch: got %s want %s", detail.NotAfter, srv.Certificate().NotAfter.UTC())
	}
	if detail.DaysRemaining <= 0 || detail.State != "ok" {
		t.Fatalf("expected valid cert with positive days remaining, got %+v", detail)
	}
	if detail.SerialNumber == "" {
		t.Fatalf("expected serial number, got %+v", detail)
	}

	// Verify domain CertExpiryInfo projection.
	info, err := insp.InspectCertExpiry(context.Background(), "urn:nginx:prod/upstream/edge", addr, "127.0.0.1")
	if err != nil {
		t.Fatalf("InspectCertExpiry failed: %v", err)
	}
	if info.UpstreamURN != "urn:nginx:prod/upstream/edge" || info.DaysRemaining != detail.DaysRemaining {
		t.Fatalf("unexpected CertExpiryInfo: %+v", info)
	}

	// Reject malformed address.
	if _, err := insp.InspectCertificate(context.Background(), "no-port-here", "localhost"); err == nil {
		t.Fatal("expected error for address without port")
	}
}

func TestNginxConfigTesterValidationAndExecution(t *testing.T) {
	// Reject invalid binary paths.
	badBins := []string{"", "nginx;id", "nginx && rm", "-t", "/path/with spaces/nginx"}
	for _, bin := range badBins {
		if _, err := NewNginxConfigTester(bin, time.Second); err == nil {
			t.Errorf("expected binary path %q to be rejected", bin)
		}
	}

	// Unset env returns (nil, nil).
	tstr, err := NewNginxConfigTesterFromEnv(func(string) string { return "" })
	if err != nil || tstr != nil {
		t.Fatalf("expected (nil, nil) when NGINX_BIN unset, got (%v, %v)", tstr, err)
	}

	if runtime.GOOS == "windows" {
		t.Skip("shell mock script test runs on POSIX/Linux")
	}

	dir := t.TempDir()
	mockBin := filepath.Join(dir, "mock-nginx")
	script := `#!/bin/sh
if [ "$1" != "-t" ] || [ "$2" != "-c" ] || [ -z "$3" ]; then
  echo "invalid args: $*" >&2
  exit 2
fi
if grep -q "BAD_SYNTAX" "$3"; then
  echo "nginx: [emerg] syntax error in $3" >&2
  exit 1
fi
echo "nginx: configuration file $3 test is successful" >&2
exit 0
`
	if err := os.WriteFile(mockBin, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}

	tester, err := NewNginxConfigTester(mockBin, 3*time.Second)
	if err != nil {
		t.Fatalf("NewNginxConfigTester failed: %v", err)
	}

	// Reject traversal and flag injection config paths.
	for _, cfg := range []string{"", "relative/nginx.conf", "/etc/nginx/../nginx.conf", "-e/etc/passwd", "/etc/nginx.conf;id"} {
		if _, err := tester.TestConfigFile(context.Background(), cfg); err == nil {
			t.Errorf("expected config path %q to be rejected", cfg)
		}
	}

	// Valid snippet passes.
	passed, msg, err := tester.TestConfigSnippet(context.Background(), "upstream api { server 127.0.0.1:8080; }\n")
	if err != nil || !passed || !strings.Contains(msg, "test is successful") {
		t.Fatalf("expected passing config test, got passed=%v msg=%q err=%v", passed, msg, err)
	}

	// Invalid snippet returns Passed=false without transport error.
	passed, msg, err = tester.TestConfigSnippet(context.Background(), "BAD_SYNTAX\n")
	if err != nil || passed || !strings.Contains(msg, "syntax error") {
		t.Fatalf("expected failing config test, got passed=%v msg=%q err=%v", passed, msg, err)
	}
}

func TestAtomicFileNginxReloaderLifecycleRollbackAndSecurity(t *testing.T) {
	// Unset env returns (nil, nil).
	r, err := NewAtomicFileNginxReloaderFromEnv(func(string) string { return "" })
	if err != nil || r != nil {
		t.Fatalf("expected (nil, nil) when NGINX_CONFIG_DIR unset, got (%v, %v)", r, err)
	}

	dir := t.TempDir()

	// Reject invalid config directories and reload modes.
	if _, err := NewAtomicFileNginxReloader(NginxReloaderConfig{ConfigDir: "relative/dir"}); err == nil {
		t.Fatal("expected relative config dir to be rejected")
	}
	if _, err := NewAtomicFileNginxReloader(NginxReloaderConfig{ConfigDir: filepath.Join(dir, "..", "escape")}); err == nil {
		t.Fatal("expected traversal config dir to be rejected")
	}
	if _, err := NewAtomicFileNginxReloader(NginxReloaderConfig{ConfigDir: dir, ReloadMode: "bogus"}); err == nil {
		t.Fatal("expected invalid reload mode to be rejected")
	}

	if runtime.GOOS == "windows" {
		t.Skip("shell mock script and symlink tests run on POSIX/Linux")
	}

	// Reject symlink config dir.
	realDir := filepath.Join(dir, "real-conf-d")
	if err := os.Mkdir(realDir, 0o755); err != nil {
		t.Fatal(err)
	}
	linkDir := filepath.Join(dir, "link-conf-d")
	if err := os.Symlink(realDir, linkDir); err != nil {
		t.Fatal(err)
	}
	if _, err := NewAtomicFileNginxReloader(NginxReloaderConfig{ConfigDir: linkDir}); err == nil {
		t.Fatal("expected symlink config dir to be rejected")
	}

	// Mock nginx script logging argv calls, rejecting BAD_SYNTAX on -t, and failing -s reload on sentinel file.
	logFile := filepath.Join(dir, "nginx-calls.log")
	failReloadFlag := filepath.Join(dir, "fail-reload")
	mockBin := filepath.Join(dir, "mock-nginx")
	script := `#!/bin/sh
echo "$*" >> "` + logFile + `"
if [ "$1" = "-t" ] && [ "$2" = "-c" ] && [ -n "$3" ]; then
  if grep -q "BAD_SYNTAX" "$3"; then
    echo "nginx: [emerg] syntax error in $3" >&2
    exit 1
  fi
  echo "nginx: configuration file $3 test is successful" >&2
  exit 0
fi
if [ "$1" = "-s" ] && [ "$2" = "reload" ]; then
  if [ -f "` + failReloadFlag + `" ]; then
    echo "nginx: [emerg] reload rejected" >&2
    exit 1
  fi
  echo "signal process started" >&2
  exit 0
fi
echo "unexpected args: $*" >&2
exit 2
`
	if err := os.WriteFile(mockBin, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}

	reloader, err := NewAtomicFileNginxReloader(NginxReloaderConfig{
		ConfigDir:  realDir,
		BinPath:    mockBin,
		ReloadMode: NginxReloadModeSignal,
		Timeout:    3 * time.Second,
	})
	if err != nil {
		t.Fatalf("NewAtomicFileNginxReloader failed: %v", err)
	}

	ctx := context.Background()
	urn := "urn:nginx:prod/upstream/edge-api"
	targetPath, err := reloader.ConfigPathForUpstream(urn)
	if err != nil {
		t.Fatalf("ConfigPathForUpstream failed: %v", err)
	}
	rel, err := filepath.Rel(realDir, targetPath)
	if err != nil || strings.HasPrefix(rel, "..") || filepath.IsAbs(rel) {
		t.Fatalf("expected target inside %q, got %q (rel=%q, err=%v)", realDir, targetPath, rel, err)
	}

	// Even a URN containing traversal segments stays strictly inside configDir.
	traversalTarget, err := reloader.ConfigPathForUpstream("../../etc/passwd")
	if err != nil {
		t.Fatalf("ConfigPathForUpstream traversal URN failed: %v", err)
	}
	if travRel, err := filepath.Rel(realDir, traversalTarget); err != nil || strings.HasPrefix(travRel, "..") || strings.ContainsRune(travRel, filepath.Separator) {
		t.Fatalf("expected traversal URN confined to %q, got %q", realDir, traversalTarget)
	}

	// 1. Apply valid v1 config -> executes -t then -s reload and returns path + sha256.
	v1 := "upstream edge_api { server 10.0.0.1:8080; }\n"
	msg, err := reloader.ApplyAndReload(ctx, urn, v1)
	if err != nil {
		t.Fatalf("ApplyAndReload v1 failed: %v", err)
	}
	sumV1 := sha256.Sum256([]byte(v1))
	wantHashV1 := hex.EncodeToString(sumV1[:])
	if !strings.Contains(msg, targetPath) || !strings.Contains(msg, wantHashV1) {
		t.Fatalf("expected message to contain path %q and hash %q, got %q", targetPath, wantHashV1, msg)
	}
	gotBytes, err := os.ReadFile(targetPath)
	if err != nil || string(gotBytes) != v1 {
		t.Fatalf("active config mismatch: got=%q err=%v", string(gotBytes), err)
	}
	callsRaw, err := os.ReadFile(logFile)
	if err != nil || !strings.Contains(string(callsRaw), "-t -c ") || !strings.Contains(string(callsRaw), "-s reload") {
		t.Fatalf("expected -t -c and -s reload calls, got %q err=%v", string(callsRaw), err)
	}

	// 2. Pre-validation failure leaves v1 untouched on disk.
	if _, err := reloader.ApplyAndReload(ctx, urn, "BAD_SYNTAX\n"); err == nil || !strings.Contains(err.Error(), "syntax error") {
		t.Fatalf("expected syntax error on BAD_SYNTAX, got %v", err)
	}
	gotBytes, _ = os.ReadFile(targetPath)
	if string(gotBytes) != v1 {
		t.Fatalf("active config mutated after failed -t: got=%q want=%q", string(gotBytes), v1)
	}

	// 3. Reload failure atomically restores exact v1 bytes on disk.
	if err := os.WriteFile(failReloadFlag, []byte("1"), 0o600); err != nil {
		t.Fatal(err)
	}
	v2 := "upstream edge_api { server 10.0.0.2:8080; }\n"
	if _, err := reloader.ApplyAndReload(ctx, urn, v2); err == nil || !strings.Contains(err.Error(), "reload") {
		t.Fatalf("expected reload failure error, got %v", err)
	}
	gotBytes, _ = os.ReadFile(targetPath)
	if string(gotBytes) != v1 {
		t.Fatalf("expected byte-for-byte restore of v1 on reload failure, got=%q want=%q", string(gotBytes), v1)
	}
	_ = os.Remove(failReloadFlag)

	// 4. Reload failure on a brand-new upstream removes the staged file cleanly.
	if err := os.WriteFile(failReloadFlag, []byte("1"), 0o600); err != nil {
		t.Fatal(err)
	}
	newURN := "urn:nginx:prod/upstream/brand-new"
	newPath, err := reloader.ConfigPathForUpstream(newURN)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := reloader.ApplyAndReload(ctx, newURN, v2); err == nil {
		t.Fatal("expected reload failure on new upstream")
	}
	if _, err := os.Stat(newPath); !os.IsNotExist(err) {
		t.Fatalf("expected failed new upstream file %q to be removed, stat err=%v", newPath, err)
	}
	_ = os.Remove(failReloadFlag)

	// 5. Reject symlink planted at target path.
	victimPath := filepath.Join(dir, "victim.conf")
	if err := os.WriteFile(victimPath, []byte("DO_NOT_OVERWRITE"), 0o600); err != nil {
		t.Fatal(err)
	}
	symURN := "urn:nginx:prod/upstream/sym-attack"
	symPath, err := reloader.ConfigPathForUpstream(symURN)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(victimPath, symPath); err != nil {
		t.Fatal(err)
	}
	if _, err := reloader.ApplyAndReload(ctx, symURN, v1); err == nil || !strings.Contains(err.Error(), "symlink") {
		t.Fatalf("expected symlink target rejection, got %v", err)
	}
	victimBytes, _ := os.ReadFile(victimPath)
	if string(victimBytes) != "DO_NOT_OVERWRITE" {
		t.Fatalf("symlink victim was modified: %q", string(victimBytes))
	}

	// 6. validate_only mode writes file and validates without calling -s reload.
	_ = os.Remove(logFile)
	valOnly, err := NewAtomicFileNginxReloader(NginxReloaderConfig{
		ConfigDir:  realDir,
		BinPath:    mockBin,
		ReloadMode: NginxReloadModeValidateOnly,
		Timeout:    3 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := valOnly.ApplyAndReload(ctx, urn, v2); err != nil {
		t.Fatalf("validate_only ApplyAndReload failed: %v", err)
	}
	callsRaw, _ = os.ReadFile(logFile)
	if strings.Contains(string(callsRaw), "-s reload") {
		t.Fatalf("expected validate_only mode to skip -s reload, got calls=%q", string(callsRaw))
	}
	gotBytes, _ = os.ReadFile(targetPath)
	if string(gotBytes) != v2 {
		t.Fatalf("expected validate_only to write v2, got %q", string(gotBytes))
	}

	// 7. mainConfig post-staging test restores previous bytes when main config fails -t.
	mainCfg := filepath.Join(dir, "nginx.conf")
	if err := os.WriteFile(mainCfg, []byte("include "+realDir+"/*.conf;\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	mainMock := filepath.Join(dir, "mock-nginx-main")
	mainScript := `#!/bin/sh
if [ "$1" = "-t" ] && [ "$2" = "-c" ]; then
  if grep -q "MAIN_FAIL" "` + targetPath + `"; then
    echo "nginx: [emerg] main config failed" >&2
    exit 1
  fi
  echo "nginx: configuration file $3 test is successful" >&2
  exit 0
fi
exit 0
`
	if err := os.WriteFile(mainMock, []byte(mainScript), 0o755); err != nil {
		t.Fatal(err)
	}
	mainReloader, err := NewAtomicFileNginxReloader(NginxReloaderConfig{
		ConfigDir:  realDir,
		MainConfig: mainCfg,
		BinPath:    mainMock,
		ReloadMode: NginxReloadModeSignal,
		Timeout:    3 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := mainReloader.ApplyAndReload(ctx, urn, "MAIN_FAIL\n"); err == nil || !strings.Contains(err.Error(), "main config") {
		t.Fatalf("expected main config validation error, got %v", err)
	}
	gotBytes, _ = os.ReadFile(targetPath)
	if string(gotBytes) != v2 {
		t.Fatalf("expected v2 restored after main config failure, got %q", string(gotBytes))
	}
}

func TestAtomicFileNginxReloaderConcurrentApplyAndReload(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell mock script test runs on POSIX/Linux")
	}

	dir := t.TempDir()
	confDir := filepath.Join(dir, "conf.d")
	if err := os.Mkdir(confDir, 0o755); err != nil {
		t.Fatal(err)
	}
	mainCfg := filepath.Join(dir, "nginx.conf")
	if err := os.WriteFile(mainCfg, []byte("include "+confDir+"/*.conf;\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	urn := "urn:nginx:prod/upstream/concurrent-edge"
	mockBin := filepath.Join(dir, "mock-nginx-concurrent")
	script := `#!/bin/sh
if [ "$1" = "-t" ] && [ "$2" = "-c" ]; then
  if grep -q "MAIN_FAIL" "` + confDir + `"/*.conf 2>/dev/null; then
    echo "nginx: [emerg] invalid concurrent config" >&2
    exit 1
  fi
  echo "nginx: test is successful" >&2
  exit 0
fi
if [ "$1" = "-s" ] && [ "$2" = "reload" ]; then
  sleep 0.01
  echo "signal process started" >&2
  exit 0
fi
exit 2
`
	if err := os.WriteFile(mockBin, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}

	reloader, err := NewAtomicFileNginxReloader(NginxReloaderConfig{
		ConfigDir:  confDir,
		MainConfig: mainCfg,
		BinPath:    mockBin,
		ReloadMode: NginxReloadModeSignal,
		Timeout:    5 * time.Second,
	})
	if err != nil {
		t.Fatalf("NewAtomicFileNginxReloader failed: %v", err)
	}

	targetPath, err := reloader.ConfigPathForUpstream(urn)
	if err != nil {
		t.Fatal(err)
	}

	validConfigs := []string{
		"upstream concurrent_edge { server 10.0.0.1:8080; }\n",
		"upstream concurrent_edge { server 10.0.0.2:8080; }\n",
		"upstream concurrent_edge { server 10.0.0.3:8080; }\n",
		"upstream concurrent_edge { server 10.0.0.4:8080; }\n",
	}
	if _, err := reloader.ApplyAndReload(context.Background(), urn, validConfigs[0]); err != nil {
		t.Fatalf("seed ApplyAndReload failed: %v", err)
	}

	const workers = 8
	const iters = 4
	errCh := make(chan error, workers*iters)
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; i < iters; i++ {
				if (id+i)%3 == 0 {
					if _, err := reloader.ApplyAndReload(context.Background(), urn, "MAIN_FAIL\n"); err == nil {
						errCh <- os.ErrInvalid
					}
					continue
				}
				cfg := validConfigs[(id+i)%len(validConfigs)]
				if _, err := reloader.ApplyAndReload(context.Background(), urn, cfg); err != nil {
					errCh <- err
				}
			}
		}(w)
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatalf("concurrent ApplyAndReload invariant violation: %v", err)
	}

	// Final active config must exactly match one of the complete valid configs.
	finalBytes, err := os.ReadFile(targetPath)
	if err != nil {
		t.Fatalf("read final active config: %v", err)
	}
	matched := false
	for _, cfg := range validConfigs {
		if string(finalBytes) == cfg {
			matched = true
			break
		}
	}
	if !matched {
		t.Fatalf("final active config corrupted or left at failed content: %q", string(finalBytes))
	}

	// No stray temp files should remain in confDir.
	entries, err := os.ReadDir(confDir)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), ".intermind-nginx-") {
			t.Fatalf("stray temp file left in config dir: %s", entry.Name())
		}
	}
}

func TestAtomicFileNginxReloaderSignalModeFailsClosedWithoutNginxBin(t *testing.T) {
	dir := t.TempDir()
	urn := "urn:nginx:prod/upstream/no-bin"

	// 1. Default signal mode with NGINX_CONFIG_DIR set and empty NGINX_BIN MUST fail closed
	// and never write a config file to disk.
	env := map[string]string{
		EnvNginxConfigDir: dir,
	}
	reloader, err := NewAtomicFileNginxReloaderFromEnv(func(k string) string { return env[k] })
	if err != nil {
		t.Fatalf("NewAtomicFileNginxReloaderFromEnv failed unexpectedly: %v", err)
	}
	if reloader.HasSyntaxValidator() {
		t.Fatal("expected HasSyntaxValidator()=false when NGINX_BIN is empty")
	}

	targetPath, err := reloader.ConfigPathForUpstream(urn)
	if err != nil {
		t.Fatalf("ConfigPathForUpstream failed: %v", err)
	}

	_, err = reloader.ApplyAndReload(context.Background(), urn, "upstream broken { BAD_SYNTAX\n")
	if err == nil || !strings.Contains(err.Error(), "nginx binary is required") {
		t.Fatalf("expected signal mode without NGINX_BIN to fail closed with explicit error, got %v", err)
	}
	if _, statErr := os.Stat(targetPath); !os.IsNotExist(statErr) {
		t.Fatalf("expected broken config NOT to be written on disk, stat err=%v", statErr)
	}

	// 2. Existing valid config on disk MUST remain untouched when ApplyAndReload fails closed.
	existing := "upstream no_bin { server 10.0.0.1:8080; }\n"
	if err := os.WriteFile(targetPath, []byte(existing), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := reloader.ApplyAndReload(context.Background(), urn, "BAD_SYNTAX\n"); err == nil {
		t.Fatal("expected ApplyAndReload to fail closed without NGINX_BIN")
	}
	got, err := os.ReadFile(targetPath)
	if err != nil || string(got) != existing {
		t.Fatalf("expected existing config untouched, got=%q err=%v", string(got), err)
	}

	// 3. Explicit missing/non-existent NGINX_BIN fails closed on construction.
	if _, err := NewAtomicFileNginxReloaderFromEnv(func(k string) string {
		switch k {
		case EnvNginxConfigDir:
			return dir
		case EnvNginxBin:
			return "definitely-missing-nginx-binary-intermind-test"
		default:
			return ""
		}
	}); err == nil {
		t.Fatal("expected missing NGINX_BIN to fail closed")
	}

	// 4. validate_only mode without NGINX_BIN still writes atomically (preserving CI live-fullstack-tnr Path C)
	// while honestly reporting HasSyntaxValidator()=false and syntax_validated=false in the message.
	valOnly, err := NewAtomicFileNginxReloaderFromEnv(func(k string) string {
		switch k {
		case EnvNginxConfigDir:
			return dir
		case EnvNginxReloadMode:
			return NginxReloadModeValidateOnly
		default:
			return ""
		}
	})
	if err != nil {
		t.Fatalf("validate_only reloader init failed: %v", err)
	}
	if valOnly.HasSyntaxValidator() {
		t.Fatal("expected HasSyntaxValidator()=false in validate_only without NGINX_BIN")
	}
	msg, err := valOnly.ApplyAndReload(context.Background(), urn, existing)
	if err != nil {
		t.Fatalf("validate_only ApplyAndReload failed: %v", err)
	}
	if !strings.Contains(msg, "syntax_validated=false") {
		t.Fatalf("expected validate_only without NGINX_BIN message to include syntax_validated=false, got %q", msg)
	}
}
