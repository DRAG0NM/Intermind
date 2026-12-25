package domain_test

import (
	"strings"
	"testing"
	"time"

	"github.com/DRAG0NM/Intermind/services/control-plane/modules/asset/internal/domain"
	"github.com/DRAG0NM/Intermind/services/control-plane/pkg/contracts"
)

func TestHostStatusValid(t *testing.T) {
	valid := []domain.HostStatus{
		domain.HostOnline,
		domain.HostOffline,
		domain.HostDegraded,
		domain.HostDecommissioned,
	}
	for _, st := range valid {
		if !st.Valid() {
			t.Fatalf("expected status %q to be valid", st)
		}
	}
	invalid := []domain.HostStatus{"", "unknown", "ONLINE", "pending"}
	for _, st := range invalid {
		if st.Valid() {
			t.Fatalf("expected status %q to be invalid", st)
		}
	}
}

func TestValidateCredentialRef(t *testing.T) {
	validRefs := []string{
		"vault://secret/data/prod/host-ssh",
		"VAULT://kv/prod/db-01",
		"kms://us-east-1/alias/intermind-hosts",
		"spiffe://intermind.local/ns/ws_prod/sa/host-agent-01",
	}
	for _, ref := range validRefs {
		if err := domain.ValidateCredentialRef(ref); err != nil {
			t.Fatalf("expected valid credential_ref %q, got error: %v", ref, err)
		}
	}

	invalidCases := []struct {
		name string
		ref  string
		want string
	}{
		{name: "empty", ref: "", want: "required"},
		{name: "space", ref: "vault://secret/my key", want: "whitespace"},
		{name: "newline", ref: "vault://secret/key\n", want: "whitespace"},
		{name: "pem whitespace", ref: "vault://secret/-----BEGIN PRIVATE KEY-----", want: "whitespace"},
		{name: "ssh-rsa whitespace", ref: "vault://secret/ssh-rsa AAAA", want: "whitespace"},
		{name: "password hint", ref: "vault://secret/password=hunter2", want: "plaintext"},
		{name: "passwd hint", ref: "vault://secret/passwd=abc", want: "plaintext"},
		{name: "secret hint", ref: "kms://key/secret=xyz", want: "plaintext"},
		{name: "api_key hint", ref: "vault://secret/api_key=1234", want: "plaintext"},
		{name: "token hint", ref: "vault://secret/token=abcd", want: "plaintext"},
		{name: "embedded user pass", ref: "vault://admin:secret@vault.local/path/key", want: "user:pass@"},
		{name: "unsupported scheme http", ref: "http://vault.local/secret/key", want: "scheme"},
		{name: "unsupported scheme file", ref: "file:///etc/shadow", want: "scheme"},
		{name: "unsupported scheme env", ref: "env://HOST_KEY", want: "scheme"},
		{name: "missing double slash", ref: "vault:secret/prod/key", want: "://"},
		{name: "missing host", ref: "vault:///secret/key", want: "host and non-empty path"},
		{name: "missing path", ref: "vault://secret-host", want: "host and non-empty path"},
		{name: "slash only path", ref: "vault://secret-host///", want: "host and non-empty path"},
	}

	for _, tc := range invalidCases {
		t.Run(tc.name, func(t *testing.T) {
			err := domain.ValidateCredentialRef(tc.ref)
			if err == nil {
				t.Fatalf("expected error for %q, got nil", tc.ref)
			}
			if !strings.Contains(strings.ToLower(err.Error()), strings.ToLower(tc.want)) {
				t.Fatalf("expected error containing %q for %q, got %v", tc.want, tc.ref, err)
			}
		})
	}
}

func TestNormalizeClusterAndWithCluster(t *testing.T) {
	cid, reg := domain.NormalizeCluster("", "")
	if cid != domain.DefaultClusterID || reg != domain.DefaultRegion {
		t.Fatalf("expected defaults (%q, %q), got (%q, %q)", domain.DefaultClusterID, domain.DefaultRegion, cid, reg)
	}
	cid, reg = domain.NormalizeCluster("  prod-eu  ", "  eu-west-1 ")
	if cid != "prod-eu" || reg != "eu-west-1" {
		t.Fatalf("expected trimmed values, got (%q, %q)", cid, reg)
	}

	h, err := domain.NewManagedHost(
		"host-1",
		contracts.WorkspaceID("ws_prod_01"),
		"urn:host:prod/api-01",
		"api-01.internal",
		"10.0.0.10",
		"linux",
		"amd64",
		"vault://secret/prod/api-01",
		nil,
		"",
		0,
		time.Time{},
	)
	if err != nil {
		t.Fatalf("NewManagedHost failed: %v", err)
	}
	updated := h.WithCluster("eu-cluster", "eu-central-1")
	if updated.ClusterID != "eu-cluster" || updated.Region != "eu-central-1" {
		t.Fatalf("unexpected cluster fields after WithCluster: %+v", updated)
	}
	if h.ClusterID != domain.DefaultClusterID || h.Region != domain.DefaultRegion {
		t.Fatalf("WithCluster should not mutate original value receiver: %+v", h)
	}
}

func TestNewManagedHostInvariants(t *testing.T) {
	labels := map[string]string{"env": "prod"}
	now := time.Date(2026, 12, 25, 10, 0, 0, 0, time.FixedZone("CST", 8*3600))
	h, err := domain.NewManagedHost(
		"host-1",
		contracts.WorkspaceID("ws_prod_01"),
		"urn:host:prod/web-01",
		"web-01.internal",
		"10.0.1.5",
		"linux",
		"arm64",
		"spiffe://intermind.local/ns/ws_prod_01/sa/web-01",
		labels,
		"",
		0,
		now,
	)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if h.Status != domain.HostOnline {
		t.Fatalf("expected default status online, got %q", h.Status)
	}
	if h.Version != 1 {
		t.Fatalf("expected default version 1, got %d", h.Version)
	}
	if h.UpdatedAt.Location() != time.UTC {
		t.Fatalf("expected UTC UpdatedAt, got %v", h.UpdatedAt.Location())
	}
	// Mutating caller map must not affect entity labels.
	labels["env"] = "mutated"
	if h.Labels["env"] != "prod" {
		t.Fatalf("expected deep-copied labels, got %v", h.Labels)
	}

	if _, err := domain.NewManagedHost("", "ws_1", "urn:host:a", "h", "1.1.1.1", "", "", "vault://a/b", nil, domain.HostOnline, 1, now); err == nil {
		t.Fatal("expected error for empty id")
	}
	if _, err := domain.NewManagedHost("id", "bad ws!", "urn:host:a", "h", "1.1.1.1", "", "", "vault://a/b", nil, domain.HostOnline, 1, now); err == nil {
		t.Fatal("expected error for invalid workspace_id")
	}
	if _, err := domain.NewManagedHost("id", "ws_1", "host:a", "h", "1.1.1.1", "", "", "vault://a/b", nil, domain.HostOnline, 1, now); err == nil {
		t.Fatal("expected error for non-urn URN")
	}
	if _, err := domain.NewManagedHost("id", "ws_1", "urn:host:a", "  ", "1.1.1.1", "", "", "vault://a/b", nil, domain.HostOnline, 1, now); err == nil {
		t.Fatal("expected error for empty hostname")
	}
	if _, err := domain.NewManagedHost("id", "ws_1", "urn:host:a", "h", "  ", "", "", "vault://a/b", nil, domain.HostOnline, 1, now); err == nil {
		t.Fatal("expected error for empty address")
	}
	if _, err := domain.NewManagedHost("id", "ws_1", "urn:host:a", "h", "1.1.1.1", "", "", "http://bad/ref", nil, domain.HostOnline, 1, now); err == nil {
		t.Fatal("expected error for invalid credential_ref")
	}
	if _, err := domain.NewManagedHost("id", "ws_1", "urn:host:a", "h", "1.1.1.1", "", "", "vault://a/b", nil, "bogus", 1, now); err == nil {
		t.Fatal("expected error for invalid status")
	}
}
