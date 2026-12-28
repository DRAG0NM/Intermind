package kernel

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
	"unicode"
)

// GuardAddrEnvVar selects the intermind-guard transport endpoint across platforms:
// Linux/Docker uses unix:///tmp/intermind-guard.sock; Windows uses tcp://127.0.0.1:50051.
const GuardAddrEnvVar = "INTERMIND_GUARD_ADDR"

// GuardAPITokenEnvVar configures the optional Bearer token sent to intermind-guard (M3-07).
const GuardAPITokenEnvVar = "INTERMIND_GUARD_API_TOKEN"

// MaxGuardResponseBytes caps the response body read from intermind-guard (1 MiB).
const MaxGuardResponseBytes = 1 << 20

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
	for _, r := range trimmed {
		if r < 0x20 || r == 0x7f || unicode.IsSpace(r) {
			return GuardAddress{}, fmt.Errorf("invalid %s: contains control character or embedded whitespace", GuardAddrEnvVar)
		}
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
		if u.User != nil {
			return GuardAddress{}, errors.New("tcp guard address must not contain embedded credentials")
		}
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

const defaultGuardTimeout = 3 * time.Second

// GuardClientOption customizes RemoteGuardClient construction.
type GuardClientOption func(*RemoteGuardClient)

// WithGuardTimeout overrides the per-request timeout for RemoteGuardClient.
func WithGuardTimeout(timeout time.Duration) GuardClientOption {
	return func(c *RemoteGuardClient) {
		if timeout > 0 {
			c.httpClient.Timeout = timeout
		}
	}
}

// WithGuardHTTPClient replaces the underlying HTTP client (useful for unit tests).
func WithGuardHTTPClient(client *http.Client) GuardClientOption {
	return func(c *RemoteGuardClient) {
		if client != nil {
			c.httpClient = client
		}
	}
}

// WithGuardWorkspaceID sets a default workspace_id attached to guard requests.
func WithGuardWorkspaceID(workspaceID string) GuardClientOption {
	return func(c *RemoteGuardClient) {
		c.workspaceID = strings.TrimSpace(workspaceID)
	}
}

// WithAPIToken configures the Authorization: Bearer <token> header sent to intermind-guard (M3-07).
func WithAPIToken(token string) GuardClientOption {
	return func(c *RemoteGuardClient) {
		c.apiToken = strings.TrimSpace(token)
	}
}

// RemoteGuardClient calls an intermind-guard HTTP/JSON endpoint over the configured
// unix:// or tcp:// transport address. It always fails closed on transport, HTTP,
// or decoding errors.
type RemoteGuardClient struct {
	addr        GuardAddress
	baseURL     string
	workspaceID string
	apiToken    string
	httpClient  *http.Client
}

// NewRemoteGuardClient constructs a fail-closed GuardClient targeting addr.
func NewRemoteGuardClient(addr GuardAddress, opts ...GuardClientOption) *RemoteGuardClient {
	dialer := &net.Dialer{Timeout: defaultGuardTimeout}
	transport := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return dialer.DialContext(ctx, addr.Network, addr.Address)
		},
	}
	client := &RemoteGuardClient{
		addr:     addr,
		baseURL:  "http://intermind-guard",
		apiToken: strings.TrimSpace(os.Getenv(GuardAPITokenEnvVar)),
		httpClient: &http.Client{
			Timeout:   defaultGuardTimeout,
			Transport: transport,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}
	if addr.Network == "tcp" && addr.Address != "" {
		client.baseURL = "http://" + addr.Address
	}
	for _, opt := range opts {
		if opt != nil {
			opt(client)
		}
	}
	return client
}

type guardShellRequest struct {
	Command     string `json:"command"`
	WorkspaceID string `json:"workspace_id,omitempty"`
}

type guardSQLRequest struct {
	SQL          string `json:"sql"`
	Dialect      string `json:"dialect"`
	WorkspaceID  string `json:"workspace_id,omitempty"`
	ReadOnlyOnly bool   `json:"readonly_only"`
}

type guardValidationResponse struct {
	Allowed    bool   `json:"allowed"`
	Reason     string `json:"reason,omitempty"`
	Violations []struct {
		RuleID  string `json:"rule_id"`
		Message string `json:"message"`
		Token   string `json:"token"`
	} `json:"violations,omitempty"`
}

type guardRedactRequest struct {
	Text        string `json:"text"`
	WorkspaceID string `json:"workspace_id,omitempty"`
}

type guardRedactResponse struct {
	RedactedText string `json:"redacted_text"`
}

func (c *RemoteGuardClient) postJSON(ctx context.Context, path string, payload any, out any) error {
	raw, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("marshal guard request: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+path, bytes.NewReader(raw))
	if err != nil {
		return fmt.Errorf("build guard request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	if c.apiToken != "" {
		req.Header.Set("Authorization", "Bearer "+c.apiToken)
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("intermind-guard request %s failed: %w", path, err)
	}
	defer func() { _ = resp.Body.Close() }()

	body, err := io.ReadAll(io.LimitReader(resp.Body, MaxGuardResponseBytes+1))
	if err != nil {
		return fmt.Errorf("read guard response %s: %w", path, err)
	}
	if len(body) > MaxGuardResponseBytes {
		return errors.New("intermind-guard response exceeded 1 MiB limit")
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		msg := strings.TrimSpace(string(body))
		if len(msg) > 512 {
			msg = msg[:512]
		}
		return fmt.Errorf("intermind-guard %s returned status %d: %s", path, resp.StatusCode, msg)
	}
	if err := json.Unmarshal(body, out); err != nil {
		return fmt.Errorf("decode guard response %s: %w", path, err)
	}
	return nil
}

func (v guardValidationResponse) toDecision(defaultDenyReason string) GuardDecision {
	if v.Allowed {
		return GuardDecision{Allowed: true, Reason: v.Reason}
	}
	reason := strings.TrimSpace(v.Reason)
	if reason == "" && len(v.Violations) > 0 {
		parts := make([]string, 0, len(v.Violations))
		for _, viol := range v.Violations {
			msg := strings.TrimSpace(viol.Message)
			if viol.RuleID != "" {
				msg = viol.RuleID + ": " + msg
			}
			parts = append(parts, msg)
		}
		reason = strings.Join(parts, "; ")
	}
	if reason == "" {
		reason = defaultDenyReason
	}
	return GuardDecision{Allowed: false, Reason: reason}
}

// CheckShell forwards a shell command to intermind-guard for policy validation.
func (c *RemoteGuardClient) CheckShell(ctx context.Context, command string) (GuardDecision, error) {
	var resp guardValidationResponse
	err := c.postJSON(ctx, "/v1/guard/shell", guardShellRequest{
		Command:     command,
		WorkspaceID: c.workspaceID,
	}, &resp)
	if err != nil {
		return GuardDecision{Allowed: false, Reason: err.Error()}, err
	}
	return resp.toDecision("blocked by intermind-guard shell policy"), nil
}

// CheckSQL forwards a SQL query to intermind-guard with readonly_only=true.
func (c *RemoteGuardClient) CheckSQL(ctx context.Context, query string) (GuardDecision, error) {
	var resp guardValidationResponse
	err := c.postJSON(ctx, "/v1/guard/sql", guardSQLRequest{
		SQL:          query,
		Dialect:      "generic",
		WorkspaceID:  c.workspaceID,
		ReadOnlyOnly: true,
	}, &resp)
	if err != nil {
		return GuardDecision{Allowed: false, Reason: err.Error()}, err
	}
	return resp.toDecision("blocked by intermind-guard sql policy"), nil
}

// Redact forwards text to intermind-guard for secret redaction.
func (c *RemoteGuardClient) Redact(ctx context.Context, text string) (string, error) {
	var resp guardRedactResponse
	err := c.postJSON(ctx, "/v1/guard/redact", guardRedactRequest{
		Text:        text,
		WorkspaceID: c.workspaceID,
	}, &resp)
	if err != nil {
		return "", err
	}
	return resp.RedactedText, nil
}
