package kernel

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"strings"
)

// GuardAddrEnvVar selects the intermind-guard transport endpoint across platforms:
// Linux/Docker uses unix:///tmp/intermind-guard.sock; Windows uses tcp://127.0.0.1:50051.
const GuardAddrEnvVar = "INTERMIND_GUARD_ADDR"

// GuardAddress holds the parsed network and address suitable for net.Dial / gRPC.
type GuardAddress struct {
	Raw     string
	Network string // "unix" | "tcp"
	Address string
}

// ParseGuardAddr parses a unix:// or tcp:// INTERMIND_GUARD_ADDR endpoint.
func ParseGuardAddr(raw string) (GuardAddress, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return GuardAddress{}, errors.New("INTERMIND_GUARD_ADDR is empty")
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return GuardAddress{}, fmt.Errorf("parse %s: %w", GuardAddrEnvVar, err)
	}

	switch u.Scheme {
	case "unix":
		path := u.Path
		if u.Host != "" {
			path = "/" + u.Host + u.Path
		}
		if path == "" {
			return GuardAddress{}, errors.New("unix guard address must include a socket path")
		}
		return GuardAddress{Raw: trimmed, Network: "unix", Address: path}, nil
	case "tcp":
		if u.Host == "" {
			return GuardAddress{}, errors.New("tcp guard address must include host:port")
		}
		if _, _, err := net.SplitHostPort(u.Host); err != nil {
			return GuardAddress{}, fmt.Errorf("tcp guard address %q must include valid host:port: %w", u.Host, err)
		}
		return GuardAddress{Raw: trimmed, Network: "tcp", Address: u.Host}, nil
	default:
		return GuardAddress{}, fmt.Errorf("unsupported guard address scheme %q (expected unix:// or tcp://)", u.Scheme)
	}
}

// LoadGuardAddrFromEnv reads and parses INTERMIND_GUARD_ADDR from the environment.
func LoadGuardAddrFromEnv() (GuardAddress, error) {
	return ParseGuardAddr(os.Getenv(GuardAddrEnvVar))
}

// GuardDecision represents an allow/deny decision returned by intermind-guard.
type GuardDecision struct {
	Allowed bool
	Reason  string
}

// GuardClient defines the port for invoking the out-of-process Rust intermind-guard daemon.
type GuardClient interface {
	CheckShell(ctx context.Context, command string) (GuardDecision, error)
	CheckSQL(ctx context.Context, query string) (GuardDecision, error)
	Redact(ctx context.Context, text string) (string, error)
}
