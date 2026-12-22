package adapter

import (
	"context"
	"crypto/x509"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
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
