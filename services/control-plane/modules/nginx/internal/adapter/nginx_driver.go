// Package adapter provides live TLS inspection and nginx -t execution drivers.
package adapter

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/DRAG0NM/Intermind/services/control-plane/modules/nginx/internal/domain"
)

const (
	EnvNginxBin = "NGINX_BIN"

	defaultTLSDialTimeout   = 5 * time.Second
	defaultNginxTestTimeout = 5 * time.Second
	maxNginxOutputBytes     = 64 << 10 // 64 KiB
)

// TLSCertDetail contains metadata read from a peer leaf X.509 certificate over TLS.
type TLSCertDetail struct {
	Address       string    `json:"address"`
	ServerName    string    `json:"server_name"`
	Subject       string    `json:"subject"`
	Issuer        string    `json:"issuer"`
	NotBefore     time.Time `json:"not_before"`
	NotAfter      time.Time `json:"not_after"`
	DaysRemaining int       `json:"days_remaining"`
	State         string    `json:"state"`
	SerialNumber  string    `json:"serial_number"`
}

// LiveTLSInspector connects to TLS endpoints using crypto/tls.DialWithDialer
// and inspects the peer leaf certificate.
type LiveTLSInspector struct {
	timeout   time.Duration
	rootCAs   *x509.CertPool
	nowFn     func() time.Time
	tlsConfig *tls.Config
}

// NewLiveTLSInspector constructs a LiveTLSInspector.
// When rootCAs is nil, the system trust store is used.
func NewLiveTLSInspector(timeout time.Duration, rootCAs *x509.CertPool) *LiveTLSInspector {
	if timeout <= 0 {
		timeout = defaultTLSDialTimeout
	}
	return &LiveTLSInspector{
		timeout: timeout,
		rootCAs: rootCAs,
		nowFn:   func() time.Time { return time.Now().UTC() },
	}
}

// WithTLSConfig overrides the base TLS config (cloned per dial) for custom trust roots or testing.
func (i *LiveTLSInspector) WithTLSConfig(cfg *tls.Config) *LiveTLSInspector {
	if cfg != nil {
		i.tlsConfig = cfg.Clone()
	}
	return i
}

// InspectCertificate dials address with TLS and returns peer leaf certificate metadata.
func (i *LiveTLSInspector) InspectCertificate(ctx context.Context, address, serverName string) (TLSCertDetail, error) {
	addr := strings.TrimSpace(address)
	if addr == "" {
		return TLSCertDetail{}, errors.New("tls target address is required")
	}
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return TLSCertDetail{}, fmt.Errorf("invalid tls target address %q: %w", addr, err)
	}
	sni := strings.TrimSpace(serverName)
	if sni == "" {
		sni = host
	}

	var cfg *tls.Config
	if i.tlsConfig != nil {
		cfg = i.tlsConfig.Clone()
	} else {
		cfg = &tls.Config{
			MinVersion: tls.VersionTLS12,
			RootCAs:    i.rootCAs,
		}
	}
	cfg.ServerName = sni

	dialTimeout := i.timeout
	if dialTimeout <= 0 {
		dialTimeout = defaultTLSDialTimeout
	}
	dialCtx, cancel := context.WithTimeout(ctx, dialTimeout)
	defer cancel()

	dialer := &net.Dialer{Timeout: dialTimeout}
	var tlsDialer tls.Dialer
	tlsDialer.NetDialer = dialer
	tlsDialer.Config = cfg

	conn, err := tlsDialer.DialContext(dialCtx, "tcp", addr)
	if err != nil {
		return TLSCertDetail{}, fmt.Errorf("tls dial %s (sni=%s): %w", addr, sni, err)
	}
	defer conn.Close()

	tlsConn, ok := conn.(*tls.Conn)
	if !ok {
		return TLSCertDetail{}, errors.New("unexpected non-TLS connection returned by dialer")
	}
	state := tlsConn.ConnectionState()
	if len(state.PeerCertificates) == 0 {
		return TLSCertDetail{}, fmt.Errorf("peer %s presented no TLS certificates", addr)
	}
	leaf := state.PeerCertificates[0]
	now := i.nowFn().UTC()
	expiry, _ := domain.ComputeCertExpiry("", domain.VHost{
		ServerName:    sni,
		TLSEnabled:    true,
		CertSubject:   leaf.Subject.String(),
		CertExpiresAt: leaf.NotAfter.UTC(),
	}, now)

	return TLSCertDetail{
		Address:       addr,
		ServerName:    sni,
		Subject:       leaf.Subject.String(),
		Issuer:        leaf.Issuer.String(),
		NotBefore:     leaf.NotBefore.UTC(),
		NotAfter:      leaf.NotAfter.UTC(),
		DaysRemaining: expiry.DaysRemaining,
		State:         expiry.State,
		SerialNumber:  leaf.SerialNumber.String(),
	}, nil
}

// InspectCertExpiry returns the domain CertExpiryInfo projection for a live TLS endpoint.
func (i *LiveTLSInspector) InspectCertExpiry(ctx context.Context, upstreamURN, address, serverName string) (domain.CertExpiryInfo, error) {
	detail, err := i.InspectCertificate(ctx, address, serverName)
	if err != nil {
		return domain.CertExpiryInfo{}, err
	}
	return domain.CertExpiryInfo{
		UpstreamURN:   upstreamURN,
		ServerName:    detail.ServerName,
		CertSubject:   detail.Subject,
		ExpiresAt:     detail.NotAfter,
		DaysRemaining: detail.DaysRemaining,
		State:         detail.State,
	}, nil
}

// ConfigTestOutput captures the result of running `nginx -t -c <file>`.
type ConfigTestOutput struct {
	Passed   bool
	Message  string
	ExitCode int
}

// NginxConfigTester validates config files using a strictly validated nginx binary
// without shell interpolation and with a strict execution timeout.
type NginxConfigTester struct {
	binPath string
	timeout time.Duration
}

const forbiddenPathChars = ";|&$`<>\"'\\\x00\r\n"

// NewNginxConfigTester validates binPath and returns a ready NginxConfigTester.
func NewNginxConfigTester(binPath string, timeout time.Duration) (*NginxConfigTester, error) {
	resolved, err := validateNginxBinary(binPath)
	if err != nil {
		return nil, err
	}
	if timeout <= 0 {
		timeout = defaultNginxTestTimeout
	}
	return &NginxConfigTester{
		binPath: resolved,
		timeout: timeout,
	}, nil
}

// NewNginxConfigTesterFromEnv builds an NginxConfigTester when NGINX_BIN is set.
// It returns (nil, nil) when NGINX_BIN is unset so callers can fall back to simulation.
func NewNginxConfigTesterFromEnv(getenv func(string) string) (*NginxConfigTester, error) {
	raw := strings.TrimSpace(getenv(EnvNginxBin))
	if raw == "" {
		return nil, nil
	}
	return NewNginxConfigTester(raw, defaultNginxTestTimeout)
}

func validateNginxBinary(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", errors.New("nginx binary path is required")
	}
	if strings.ContainsAny(trimmed, forbiddenPathChars) || strings.ContainsAny(trimmed, " \t") {
		return "", fmt.Errorf("nginx binary path %q contains disallowed characters", raw)
	}
	if strings.HasPrefix(trimmed, "-") {
		return "", fmt.Errorf("nginx binary path %q must not start with '-'", raw)
	}

	resolved := trimmed
	if !filepath.IsAbs(trimmed) {
		found, err := exec.LookPath(trimmed)
		if err != nil {
			return "", fmt.Errorf("locate nginx binary %q: %w", trimmed, err)
		}
		resolved = found
	}
	resolved = filepath.Clean(resolved)
	info, err := os.Stat(resolved)
	if err != nil {
		return "", fmt.Errorf("stat nginx binary %q: %w", resolved, err)
	}
	if info.IsDir() || !info.Mode().IsRegular() {
		return "", fmt.Errorf("nginx binary %q is not a regular file", resolved)
	}
	return resolved, nil
}

func validateNginxConfigPath(configPath string) (string, error) {
	trimmed := strings.TrimSpace(configPath)
	if trimmed == "" {
		return "", errors.New("nginx config file path is required")
	}
	if strings.ContainsAny(trimmed, forbiddenPathChars) {
		return "", fmt.Errorf("nginx config path %q contains disallowed characters", configPath)
	}
	if strings.HasPrefix(trimmed, "-") {
		return "", fmt.Errorf("nginx config path %q must not start with '-'", configPath)
	}
	if !filepath.IsAbs(trimmed) {
		return "", fmt.Errorf("nginx config path %q must be absolute", configPath)
	}
	// Reject explicit traversal segments before cleaning.
	for _, seg := range strings.Split(filepath.ToSlash(trimmed), "/") {
		if seg == ".." {
			return "", fmt.Errorf("nginx config path %q must not contain '..' traversal", configPath)
		}
	}
	clean := filepath.Clean(trimmed)
	info, err := os.Stat(clean)
	if err != nil {
		return "", fmt.Errorf("stat nginx config file %q: %w", clean, err)
	}
	if info.IsDir() || !info.Mode().IsRegular() {
		return "", fmt.Errorf("nginx config path %q is not a regular file", clean)
	}
	return clean, nil
}

type limitedBuffer struct {
	buf bytes.Buffer
	max int
}

func (b *limitedBuffer) Write(p []byte) (int, error) {
	if b.buf.Len() >= b.max {
		return len(p), nil
	}
	rem := b.max - b.buf.Len()
	if len(p) > rem {
		b.buf.Write(p[:rem])
		return len(p), nil
	}
	return b.buf.Write(p)
}

// TestConfigFile executes `<nginx> -t -c <configPath>` directly (no shell) with a strict timeout.
func (t *NginxConfigTester) TestConfigFile(ctx context.Context, configPath string) (ConfigTestOutput, error) {
	cleanCfg, err := validateNginxConfigPath(configPath)
	if err != nil {
		return ConfigTestOutput{}, err
	}
	runCtx, cancel := context.WithTimeout(ctx, t.timeout)
	defer cancel()

	// #nosec G204 -- binPath and cleanCfg are strictly validated; executed directly with argv, no shell.
	cmd := exec.CommandContext(runCtx, t.binPath, "-t", "-c", cleanCfg)
	out := &limitedBuffer{max: maxNginxOutputBytes}
	cmd.Stdout = out
	cmd.Stderr = out

	err = cmd.Run()
	msg := strings.TrimSpace(out.buf.String())
	if err != nil {
		if errors.Is(runCtx.Err(), context.DeadlineExceeded) {
			return ConfigTestOutput{}, fmt.Errorf("nginx -t timed out after %s", t.timeout)
		}
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			return ConfigTestOutput{
				Passed:   false,
				Message:  msg,
				ExitCode: exitErr.ExitCode(),
			}, nil
		}
		return ConfigTestOutput{}, fmt.Errorf("execute nginx -t: %w", err)
	}
	return ConfigTestOutput{
		Passed:   true,
		Message:  msg,
		ExitCode: 0,
	}, nil
}

// TestConfigSnippet writes snippet to a private temp file and validates it with `nginx -t -c`.
func (t *NginxConfigTester) TestConfigSnippet(ctx context.Context, snippet string) (bool, string, error) {
	tmp, err := os.CreateTemp("", "intermind-nginx-*.conf")
	if err != nil {
		return false, "", fmt.Errorf("create temp nginx config: %w", err)
	}
	tmpPath := tmp.Name()
	defer os.Remove(tmpPath)

	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return false, "", fmt.Errorf("chmod temp nginx config: %w", err)
	}
	if _, err := tmp.WriteString(snippet); err != nil {
		_ = tmp.Close()
		return false, "", fmt.Errorf("write temp nginx config: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return false, "", fmt.Errorf("close temp nginx config: %w", err)
	}

	res, err := t.TestConfigFile(ctx, tmpPath)
	if err != nil {
		return false, "", err
	}
	return res.Passed, res.Message, nil
}
