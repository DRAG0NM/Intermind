package kernel

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

const (
	// DatabaseURLEnvVar configures the PostgreSQL connection DSN for the control plane.
	DatabaseURLEnvVar = "DATABASE_URL"

	defaultPGMaxConns        int32 = 16
	defaultPGMinConns        int32 = 1
	defaultPGMaxConnLifetime       = 30 * time.Minute
	defaultPGMaxConnIdleTime       = 5 * time.Minute
	defaultPGPingTimeout           = 5 * time.Second
)

var (
	// ErrInvalidDatabaseURL is returned when DATABASE_URL is empty or malformed.
	ErrInvalidDatabaseURL = errors.New("invalid DATABASE_URL")

	dsnURLPasswordRe = regexp.MustCompile(`(?i)((?:postgres(?:ql)?|nats(?:s)?)://[^:\s/@]+:)([^/\s"']+)(@)`)
	dsnKVPasswordRe  = regexp.MustCompile(`(?i)\b(password|passwd)(\s*=\s*)(?:'[^']*'|"[^"]*"|[^\s&;"']+)`)
)

// RedactDSN scrubs embedded credentials from PostgreSQL/NATS URLs and libpq-style
// password/passwd key-value pairs before error strings are returned or logged.
func RedactDSN(msg string) string {
	redacted := dsnURLPasswordRe.ReplaceAllString(msg, "${1}[REDACTED]${3}")
	redacted = dsnKVPasswordRe.ReplaceAllString(redacted, "${1}${2}[REDACTED]")
	return redacted
}

func hasASCIIControlChars(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] == 0x7f {
			return true
		}
	}
	return false
}

// ValidateDatabaseURL checks that dsn is a non-empty PostgreSQL URL without control characters.
func ValidateDatabaseURL(dsn string) error {
	if hasASCIIControlChars(dsn) {
		return fmt.Errorf("%w: connection string contains control characters", ErrInvalidDatabaseURL)
	}
	trimmed := strings.TrimSpace(dsn)
	if trimmed == "" {
		return fmt.Errorf("%w: empty connection string", ErrInvalidDatabaseURL)
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return fmt.Errorf("%w: %s", ErrInvalidDatabaseURL, RedactDSN(err.Error()))
	}
	switch strings.ToLower(u.Scheme) {
	case "postgres", "postgresql":
	default:
		return fmt.Errorf("%w: unsupported scheme %q (expected postgres:// or postgresql://)", ErrInvalidDatabaseURL, u.Scheme)
	}
	if u.Host == "" {
		return fmt.Errorf("%w: host is required", ErrInvalidDatabaseURL)
	}
	return nil
}

// OpenPGPool validates dsn, opens a configured pgxpool.Pool, and verifies connectivity via Ping.
// On ping failure the pool is closed before returning the error.
func OpenPGPool(ctx context.Context, dsn string) (*pgxpool.Pool, error) {
	if err := ValidateDatabaseURL(dsn); err != nil {
		return nil, err
	}
	cfg, err := pgxpool.ParseConfig(strings.TrimSpace(dsn))
	if err != nil {
		return nil, fmt.Errorf("%w: parse pgxpool config: %s", ErrInvalidDatabaseURL, RedactDSN(err.Error()))
	}
	if cfg.MaxConns <= 0 {
		cfg.MaxConns = defaultPGMaxConns
	}
	if cfg.MinConns <= 0 {
		cfg.MinConns = defaultPGMinConns
	}
	if cfg.MaxConnLifetime <= 0 {
		cfg.MaxConnLifetime = defaultPGMaxConnLifetime
	}
	if cfg.MaxConnIdleTime <= 0 {
		cfg.MaxConnIdleTime = defaultPGMaxConnIdleTime
	}

	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		return nil, fmt.Errorf("create pgx pool: %s", RedactDSN(err.Error()))
	}

	pingCtx := ctx
	var cancel context.CancelFunc
	if _, hasDeadline := ctx.Deadline(); !hasDeadline {
		pingCtx, cancel = context.WithTimeout(ctx, defaultPGPingTimeout)
		defer cancel()
	}
	if err := pool.Ping(pingCtx); err != nil {
		pool.Close()
		return nil, fmt.Errorf("ping postgresql: %s", RedactDSN(err.Error()))
	}
	return pool, nil
}
