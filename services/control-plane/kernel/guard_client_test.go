package kernel_test

import (
	"testing"

	"github.com/intermind-ai/intermind/v2/services/control-plane/kernel"
)

func TestParseGuardAddr(t *testing.T) {
	tests := []struct {
		name        string
		raw         string
		wantNetwork string
		wantAddr    string
		wantErr     bool
	}{
		{
			name:        "unix socket",
			raw:         "unix:///tmp/intermind-guard.sock",
			wantNetwork: "unix",
			wantAddr:    "/tmp/intermind-guard.sock",
		},
		{
			name:        "tcp endpoint",
			raw:         "tcp://127.0.0.1:50051",
			wantNetwork: "tcp",
			wantAddr:    "127.0.0.1:50051",
		},
		{
			name:    "empty",
			raw:     "",
			wantErr: true,
		},
		{
			name:    "unsupported scheme",
			raw:     "http://127.0.0.1:50051",
			wantErr: true,
		},
		{
			name:    "tcp missing port",
			raw:     "tcp://127.0.0.1",
			wantErr: true,
		},
		{
			name:    "unix missing path",
			raw:     "unix://",
			wantErr: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := kernel.ParseGuardAddr(tc.raw)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected error, got %+v", got)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if got.Network != tc.wantNetwork || got.Address != tc.wantAddr {
				t.Fatalf("got %s://%s, want %s://%s", got.Network, got.Address, tc.wantNetwork, tc.wantAddr)
			}
		})
	}
}
