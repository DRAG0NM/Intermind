package kernel_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/DRAG0NM/Intermind/services/control-plane/kernel"
	"github.com/DRAG0NM/Intermind/services/control-plane/pkg/contracts"
)

type goldenVectorFile struct {
	SchemaVersion string         `json:"schema_version"`
	Vectors       []goldenVector `json:"vectors"`
}

type goldenVector struct {
	Name                     string `json:"name"`
	Secret                   string `json:"secret"`
	Event                    struct {
		SpecVersion     string `json:"specversion"`
		ID              string `json:"id"`
		Source          string `json:"source"`
		Type            string `json:"type"`
		Subject         string `json:"subject"`
		DataContentType string `json:"datacontenttype"`
		Time            string `json:"time"`
		WorkspaceID     string `json:"workspaceid"`
		Data            any    `json:"data"`
	} `json:"event"`
	ExpectedTimeUTCUs        string `json:"expected_time_utc_us"`
	ExpectedDataSHA256       string `json:"expected_data_sha256"`
	ExpectedCanonicalPayload string `json:"expected_canonical_payload"`
	ExpectedHMACSHA256       string `json:"expected_hmac_sha256"`
}

func TestCloudEventSigningGoldenVectors(t *testing.T) {
	vectorPath := filepath.Join("..", "..", "..", "contracts", "cloudevents", "signing_golden_vectors.json")
	raw, err := os.ReadFile(vectorPath)
	if err != nil {
		t.Fatalf("read golden vectors %q: %v", vectorPath, err)
	}
	var file goldenVectorFile
	if err := json.Unmarshal(raw, &file); err != nil {
		t.Fatalf("decode golden vectors: %v", err)
	}
	if file.SchemaVersion != "v2" {
		t.Fatalf("expected schema_version=v2, got %q", file.SchemaVersion)
	}
	if len(file.Vectors) == 0 {
		t.Fatal("expected at least one golden vector")
	}

	for _, vec := range file.Vectors {
		t.Run(vec.Name, func(t *testing.T) {
			ts, err := time.Parse(time.RFC3339Nano, vec.Event.Time)
			if err != nil {
				t.Fatalf("parse vector time %q: %v", vec.Event.Time, err)
			}
			ev := kernel.CloudEvent{
				SpecVersion:     vec.Event.SpecVersion,
				ID:              vec.Event.ID,
				Source:          vec.Event.Source,
				Type:            vec.Event.Type,
				Subject:         vec.Event.Subject,
				DataContentType: vec.Event.DataContentType,
				Time:            ts,
				WorkspaceID:     contracts.WorkspaceID(vec.Event.WorkspaceID),
				Data:            vec.Event.Data,
			}

			canonicalPayload, dataSHA256, timeUTCUs, err := kernel.CanonicalCloudEventPayload(ev)
			if err != nil {
				t.Fatalf("CanonicalCloudEventPayload failed: %v", err)
			}
			if timeUTCUs != vec.ExpectedTimeUTCUs {
				t.Fatalf("time_utc_us mismatch:\n got: %q\nwant: %q", timeUTCUs, vec.ExpectedTimeUTCUs)
			}
			if dataSHA256 != vec.ExpectedDataSHA256 {
				t.Fatalf("data_sha256 mismatch:\n got: %q\nwant: %q", dataSHA256, vec.ExpectedDataSHA256)
			}
			if string(canonicalPayload) != vec.ExpectedCanonicalPayload {
				t.Fatalf("canonical_payload mismatch:\n got: %s\nwant: %s", string(canonicalPayload), vec.ExpectedCanonicalPayload)
			}

			secret := []byte(vec.Secret)
			kernel.SignCloudEvent(&ev, secret)
			gotSig := ev.Extensions[kernel.CloudEventSignatureExtension]
			if gotSig != vec.ExpectedHMACSHA256 {
				t.Fatalf("hmac_sha256 mismatch:\n got: %q\nwant: %q", gotSig, vec.ExpectedHMACSHA256)
			}
			if !kernel.VerifyCloudEventSignature(ev, secret) {
				t.Fatal("expected golden vector event to pass VerifyCloudEventSignature")
			}

			// Tampering Subject MUST fail VerifyCloudEventSignature (M3-01).
			tamperedSubject := ev
			tamperedSubject.Subject = ev.Subject + "/tampered"
			if kernel.VerifyCloudEventSignature(tamperedSubject, secret) {
				t.Fatal("expected tampered Subject to fail VerifyCloudEventSignature")
			}

			// Tampering SpecVersion MUST fail VerifyCloudEventSignature (M3-01).
			tamperedSpec := ev
			tamperedSpec.SpecVersion = "2.0"
			if kernel.VerifyCloudEventSignature(tamperedSpec, secret) {
				t.Fatal("expected tampered SpecVersion to fail VerifyCloudEventSignature")
			}

			// Tampering DataContentType MUST fail VerifyCloudEventSignature (M3-01).
			tamperedCT := ev
			tamperedCT.DataContentType = "text/plain"
			if kernel.VerifyCloudEventSignature(tamperedCT, secret) {
				t.Fatal("expected tampered DataContentType to fail VerifyCloudEventSignature")
			}
		})
	}
}

func TestCloudEventSigningDisablesHTMLEscaping(t *testing.T) {
	ev := kernel.CloudEvent{
		SpecVersion:     kernel.CloudEventSpecVersion,
		ID:              "evt_html_01",
		Source:          "urn:intermind:cp:test",
		Type:            "test.event.v1",
		Subject:         "a&b<c>d",
		DataContentType: kernel.CloudEventContentJSON,
		Time:            time.Date(2026, 12, 23, 4, 41, 32, 123456789, time.UTC),
		WorkspaceID:     contracts.WorkspaceID("01944000-0000-7000-8000-000000000001"),
		Data:            map[string]any{"expr": "a&b<c>d"},
	}
	payload, _, _, err := kernel.CanonicalCloudEventPayload(ev)
	if err != nil {
		t.Fatalf("CanonicalCloudEventPayload failed: %v", err)
	}
	if string(payload) == "" || string(payload)[0] != '[' {
		t.Fatalf("expected JSON array canonical payload, got %q", string(payload))
	}
	for _, escaped := range []string{`\u0026`, `\u003c`, `\u003e`} {
		if containsSubstr(string(payload), escaped) {
			t.Fatalf("canonical payload must not HTML-escape %s: %s", escaped, string(payload))
		}
	}
}

func containsSubstr(s, sub string) bool {
	return len(sub) == 0 || (len(s) >= len(sub) && indexOf(s, sub) >= 0)
}

func indexOf(s, sub string) int {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return i
		}
	}
	return -1
}
