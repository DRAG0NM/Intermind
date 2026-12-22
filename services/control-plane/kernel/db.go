package kernel

import (
	"context"
	"errors"
	"fmt"
	"net/url"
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

// ErrInvalidDatabaseURL is returned when DATABASE_URL is empty or malformed.
var ErrInvalidDatabaseURL = errors.New("invalid DATABASE_URL")

// ValidateDatabaseURL checks that dsn is a non-empty PostgreSQL URL.
func ValidateDatabaseURL(dsn string) error {
	trimmed := strings.TrimSpace(dsn)
	if trimmed == "" {
		return fmt.Errorf("%w: empty connection string", ErrInvalidDatabaseURL)
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidDatabaseURL, err)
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
		return nil, fmt.Errorf("%w: parse pgxpool config: %v", ErrInvalidDatabaseURL, err)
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
		return nil, fmt.Errorf("create pgx pool: %w", err)
	}

	pingCtx := ctx
	var cancel context.CancelFunc
	if _, hasDeadline := ctx.Deadline(); !hasDeadline {
		pingCtx, cancel = context.WithTimeout(ctx, defaultPGPingTimeout)
		defer cancel()
	}
	if err := pool.Ping(pingCtx); err != nil {
		pool.Close()
		return nil, fmt.Errorf("ping postgresql: %w", err)
	}
	return pool, nil
}
