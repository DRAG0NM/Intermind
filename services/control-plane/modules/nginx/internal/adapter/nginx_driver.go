// Package adapter provides live TLS inspection and nginx -t execution drivers.
package adapter

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/DRAG0NM/Intermind/services/control-plane/modules/nginx/internal/domain"
)

const (
	EnvNginxBin        = "NGINX_BIN"
	EnvNginxConfigDir  = "NGINX_CONFIG_DIR"
	EnvNginxMainConfig = "NGINX_MAIN_CONFIG"
	EnvNginxReloadMode = "NGINX_RELOAD_MODE"

	NginxReloadModeSignal       = "signal"
	NginxReloadModeValidateOnly = "validate_only"

	defaultTLSDialTimeout   = 5 * time.Second
	defaultNginxTestTimeout = 5 * time.Second
	maxNginxOutputBytes     = 64 << 10 // 64 KiB
	maxUpstreamSlugLen      = 48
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

// NginxReloaderConfig configures an AtomicFileNginxReloader.
type NginxReloaderConfig struct {
	ConfigDir  string
	MainConfig string
	BinPath    string
	ReloadMode string // "signal" (default) | "validate_only"
	Timeout    time.Duration
}

// AtomicFileNginxReloader atomically writes per-upstream nginx configuration files
// inside a managed config directory, validates them with nginx -t, executes optional
// nginx -s reload, and automatically restores previous bytes on any failure.
type AtomicFileNginxReloader struct {
	configDir  string
	mainConfig string
	binPath    string
	tester     *NginxConfigTester
	reloadMode string
	timeout    time.Duration
	mu         sync.Mutex
}

// NewAtomicFileNginxReloader validates cfg and returns a ready AtomicFileNginxReloader.
func NewAtomicFileNginxReloader(cfg NginxReloaderConfig) (*AtomicFileNginxReloader, error) {
	configDir, err := validateNginxConfigDir(cfg.ConfigDir)
	if err != nil {
		return nil, err
	}

	var mainConfig string
	if rawMain := strings.TrimSpace(cfg.MainConfig); rawMain != "" {
		validated, err := validateNginxConfigPath(rawMain)
		if err != nil {
			return nil, err
		}
		linfo, err := os.Lstat(validated)
		if err != nil {
			return nil, fmt.Errorf("lstat nginx main config %q: %w", validated, err)
		}
		if linfo.Mode()&os.ModeSymlink != 0 {
			return nil, fmt.Errorf("nginx main config %q must not be a symlink", validated)
		}
		mainConfig = validated
	}

	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = defaultNginxTestTimeout
	}

	var (
		binPath string
		tester  *NginxConfigTester
	)
	if rawBin := strings.TrimSpace(cfg.BinPath); rawBin != "" {
		t, err := NewNginxConfigTester(rawBin, timeout)
		if err != nil {
			return nil, err
		}
		tester = t
		binPath = t.binPath
	}

	reloadMode := strings.ToLower(strings.TrimSpace(cfg.ReloadMode))
	if reloadMode == "" {
		reloadMode = NginxReloadModeSignal
	}
	switch reloadMode {
	case NginxReloadModeSignal, NginxReloadModeValidateOnly:
	default:
		return nil, fmt.Errorf("unsupported %s %q (expected %q or %q)", EnvNginxReloadMode, cfg.ReloadMode, NginxReloadModeSignal, NginxReloadModeValidateOnly)
	}

	return &AtomicFileNginxReloader{
		configDir:  configDir,
		mainConfig: mainConfig,
		binPath:    binPath,
		tester:     tester,
		reloadMode: reloadMode,
		timeout:    timeout,
	}, nil
}

// NewAtomicFileNginxReloaderFromEnv builds an AtomicFileNginxReloader when NGINX_CONFIG_DIR is set.
// It returns (nil, nil) when NGINX_CONFIG_DIR is unset so callers can fall back to simulation.
func NewAtomicFileNginxReloaderFromEnv(getenv func(string) string) (*AtomicFileNginxReloader, error) {
	if getenv == nil {
		return nil, nil
	}
	configDir := strings.TrimSpace(getenv(EnvNginxConfigDir))
	if configDir == "" {
		return nil, nil
	}
	return NewAtomicFileNginxReloader(NginxReloaderConfig{
		ConfigDir:  configDir,
		MainConfig: getenv(EnvNginxMainConfig),
		BinPath:    getenv(EnvNginxBin),
		ReloadMode: getenv(EnvNginxReloadMode),
		Timeout:    defaultNginxTestTimeout,
	})
}

func validateNginxConfigDir(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", errors.New("nginx config directory is required")
	}
	if strings.ContainsAny(trimmed, forbiddenPathChars) {
		return "", fmt.Errorf("nginx config directory %q contains disallowed characters", raw)
	}
	if strings.HasPrefix(trimmed, "-") {
		return "", fmt.Errorf("nginx config directory %q must not start with '-'", raw)
	}
	if !filepath.IsAbs(trimmed) {
		return "", fmt.Errorf("nginx config directory %q must be absolute", raw)
	}
	for _, seg := range strings.Split(filepath.ToSlash(trimmed), "/") {
		if seg == ".." {
			return "", fmt.Errorf("nginx config directory %q must not contain '..' traversal", raw)
		}
	}
	clean := filepath.Clean(trimmed)
	info, err := os.Lstat(clean)
	if err != nil {
		return "", fmt.Errorf("lstat nginx config directory %q: %w", clean, err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return "", fmt.Errorf("nginx config directory %q must not be a symlink", clean)
	}
	if !info.IsDir() {
		return "", fmt.Errorf("nginx config directory %q is not a directory", clean)
	}
	return clean, nil
}

func upstreamConfigFilename(upstreamURN string) (string, error) {
	trimmed := strings.TrimSpace(upstreamURN)
	if trimmed == "" {
		return "", errors.New("upstream URN is required")
	}
	if strings.ContainsRune(trimmed, '\x00') {
		return "", errors.New("upstream URN must not contain NUL bytes")
	}
	sum := sha256.Sum256([]byte(trimmed))
	prefix := hex.EncodeToString(sum[:8])

	lower := strings.ToLower(trimmed)
	var b strings.Builder
	lastDash := false
	for i := 0; i < len(lower); i++ {
		ch := lower[i]
		if (ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') {
			b.WriteByte(ch)
			lastDash = false
		} else if !lastDash && b.Len() > 0 {
			b.WriteByte('-')
			lastDash = true
		}
	}
	slug := strings.Trim(b.String(), "-")
	if len(slug) > maxUpstreamSlugLen {
		slug = strings.TrimRight(slug[:maxUpstreamSlugLen], "-")
	}
	if slug == "" {
		slug = "upstream"
	}
	filename := fmt.Sprintf("%s_%s.conf", prefix, slug)
	if strings.Contains(filename, "..") || strings.ContainsAny(filename, `/\`) {
		return "", fmt.Errorf("computed unsafe nginx config filename %q", filename)
	}
	return filename, nil
}

func (r *AtomicFileNginxReloader) configFilePath(upstreamURN string) (string, error) {
	if _, err := validateNginxConfigDir(r.configDir); err != nil {
		return "", err
	}
	filename, err := upstreamConfigFilename(upstreamURN)
	if err != nil {
		return "", err
	}
	target := filepath.Join(r.configDir, filename)
	rel, err := filepath.Rel(r.configDir, target)
	if err != nil {
		return "", fmt.Errorf("compute relative nginx config path: %w", err)
	}
	if rel == "." || rel == ".." || filepath.IsAbs(rel) || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || strings.ContainsRune(rel, filepath.Separator) {
		return "", fmt.Errorf("nginx config path %q escapes config directory %q", target, r.configDir)
	}
	if info, err := os.Lstat(target); err == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return "", fmt.Errorf("refusing to write nginx config symlink %q", target)
		}
		if info.IsDir() || !info.Mode().IsRegular() {
			return "", fmt.Errorf("nginx config target %q is not a regular file", target)
		}
	} else if !os.IsNotExist(err) {
		return "", fmt.Errorf("lstat nginx config target %q: %w", target, err)
	}
	return target, nil
}

func readExistingConfig(target string) (data []byte, exists bool, mode os.FileMode, err error) {
	info, err := os.Lstat(target)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, false, 0o600, nil
		}
		return nil, false, 0, fmt.Errorf("lstat existing nginx config %q: %w", target, err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return nil, false, 0, fmt.Errorf("refusing to read nginx config symlink %q", target)
	}
	if info.IsDir() || !info.Mode().IsRegular() {
		return nil, false, 0, fmt.Errorf("existing nginx config %q is not a regular file", target)
	}
	raw, err := os.ReadFile(target)
	if err != nil {
		return nil, false, 0, fmt.Errorf("read existing nginx config %q: %w", target, err)
	}
	return raw, true, info.Mode().Perm(), nil
}

func atomicWriteFile(dir, target string, data []byte, mode os.FileMode) error {
	if mode == 0 {
		mode = 0o600
	}
	tmp, err := os.CreateTemp(dir, ".intermind-nginx-*.tmp")
	if err != nil {
		return fmt.Errorf("create temp nginx config in %q: %w", dir, err)
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	if err := tmp.Chmod(mode); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("chmod temp nginx config: %w", err)
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write temp nginx config: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("sync temp nginx config: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close temp nginx config: %w", err)
	}
	if err := os.Rename(tmpPath, target); err != nil {
		return fmt.Errorf("atomic rename nginx config to %q: %w", target, err)
	}
	cleanup = false
	return nil
}

func (r *AtomicFileNginxReloader) restoreConfig(target string, prevBytes []byte, hadPrev bool, prevMode os.FileMode) error {
	if !hadPrev {
		if err := os.Remove(target); err != nil && !os.IsNotExist(err) {
			return err
		}
		return nil
	}
	return atomicWriteFile(r.configDir, target, prevBytes, prevMode)
}

func (r *AtomicFileNginxReloader) signalReload(ctx context.Context) error {
	runCtx, cancel := context.WithTimeout(ctx, r.timeout)
	defer cancel()

	// #nosec G204 -- binPath is strictly validated; executed directly with argv, no shell.
	cmd := exec.CommandContext(runCtx, r.binPath, "-s", "reload")
	out := &limitedBuffer{max: maxNginxOutputBytes}
	cmd.Stdout = out
	cmd.Stderr = out

	if err := cmd.Run(); err != nil {
		if errors.Is(runCtx.Err(), context.DeadlineExceeded) {
			return fmt.Errorf("nginx -s reload timed out after %s", r.timeout)
		}
		msg := strings.TrimSpace(out.buf.String())
		if msg != "" {
			return fmt.Errorf("nginx -s reload failed: %w (%s)", err, msg)
		}
		return fmt.Errorf("nginx -s reload failed: %w", err)
	}
	return nil
}

// ConfigPathForUpstream returns the deterministic active config file path for upstreamURN.
func (r *AtomicFileNginxReloader) ConfigPathForUpstream(upstreamURN string) (string, error) {
	return r.configFilePath(upstreamURN)
}

// ReadActiveConfig reads the currently active on-disk nginx configuration snippet for upstreamURN.
// It returns ("", false, nil) when no active config file exists yet.
func (r *AtomicFileNginxReloader) ReadActiveConfig(upstreamURN string) (string, bool, error) {
	r.mu.Lock()
	defer r.mu.Unlock()

	target, err := r.configFilePath(upstreamURN)
	if err != nil {
		return "", false, err
	}
	raw, exists, _, err := readExistingConfig(target)
	if err != nil {
		return "", false, err
	}
	if !exists {
		return "", false, nil
	}
	return string(raw), true, nil
}

// HasSyntaxValidator reports whether this reloader runs live nginx -t syntax validation.
func (r *AtomicFileNginxReloader) HasSyntaxValidator() bool {
	return r != nil && r.tester != nil
}

// ApplyAndReload validates snippet, atomically writes it into the managed config directory,
// optionally executes `nginx -s reload`, and restores the exact previous bytes on failure.
func (r *AtomicFileNginxReloader) ApplyAndReload(ctx context.Context, upstreamURN, snippet string) (string, error) {
	r.mu.Lock()
	defer r.mu.Unlock()

	mode := r.reloadMode
	if mode == "" {
		mode = NginxReloadModeSignal
	}
	switch mode {
	case NginxReloadModeSignal, NginxReloadModeValidateOnly:
	default:
		return "", fmt.Errorf("unsupported %s %q (expected %q or %q)", EnvNginxReloadMode, r.reloadMode, NginxReloadModeSignal, NginxReloadModeValidateOnly)
	}
	if mode != NginxReloadModeValidateOnly && (r.binPath == "" || r.tester == nil) {
		return "", fmt.Errorf(
			"nginx binary is required in %s reload mode; set %s or %s=%s",
			mode,
			EnvNginxBin,
			EnvNginxReloadMode,
			NginxReloadModeValidateOnly,
		)
	}

	target, err := r.configFilePath(upstreamURN)
	if err != nil {
		return "", err
	}

	// 1. Validate snippet before touching the active file when no mainConfig is configured.
	if r.tester != nil && r.mainConfig == "" {
		passed, msg, err := r.tester.TestConfigSnippet(ctx, snippet)
		if err != nil {
			return "", fmt.Errorf("nginx -t pre-validation error: %w", err)
		}
		if !passed {
			return "", fmt.Errorf("nginx -t pre-validation failed: %s", msg)
		}
	}

	// 2. Backup existing active file bytes in memory for atomic rollback on failure.
	prevBytes, hadPrev, prevMode, err := readExistingConfig(target)
	if err != nil {
		return "", err
	}

	// 3. Atomically stage and replace the active config file.
	if err := atomicWriteFile(r.configDir, target, []byte(snippet), 0o600); err != nil {
		return "", err
	}

	// 3b. When mainConfig is configured, validate the full config after staging.
	if r.tester != nil && r.mainConfig != "" {
		res, testErr := r.tester.TestConfigFile(ctx, r.mainConfig)
		if testErr != nil || !res.Passed {
			restoreErr := r.restoreConfig(target, prevBytes, hadPrev, prevMode)
			var baseErr error
			if testErr != nil {
				baseErr = fmt.Errorf("nginx -t main config validation error: %w", testErr)
			} else {
				baseErr = fmt.Errorf("nginx -t main config validation failed: %s", res.Message)
			}
			if restoreErr != nil {
				return "", fmt.Errorf("%w (rollback restore failed: %v)", baseErr, restoreErr)
			}
			return "", baseErr
		}
	}

	// 4. Signal nginx reload when configured for signal mode.
	if mode == NginxReloadModeSignal {
		if err := r.signalReload(ctx); err != nil {
			if restoreErr := r.restoreConfig(target, prevBytes, hadPrev, prevMode); restoreErr != nil {
				return "", fmt.Errorf("%w (rollback restore failed: %v)", err, restoreErr)
			}
			return "", err
		}
	}

	// 5. Return concise message including active file path and SHA-256 hash.
	sum := sha256.Sum256([]byte(snippet))
	if r.tester == nil {
		return fmt.Sprintf("nginx config applied (%s, syntax_validated=false, path=%s, sha256=%s)", mode, target, hex.EncodeToString(sum[:])), nil
	}
	return fmt.Sprintf("nginx config applied (%s, path=%s, sha256=%s)", mode, target, hex.EncodeToString(sum[:])), nil
}
