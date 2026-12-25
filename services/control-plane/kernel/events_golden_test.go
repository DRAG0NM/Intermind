package kernel_test

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"math"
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
			gotSig := ev.IMEventSig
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

func TestRealTopologyWireCloudEventSigningRoundTrip(t *testing.T) {
	secret := []byte("intermind-real-wire-test-secret-32b")
	ws := contracts.WorkspaceID("01944000-0000-7000-8000-000000000001")
	observedAt := time.Date(2026, 12, 25, 2, 10, 11, 677989466, time.UTC)

	t.Run("topology_map_data_with_rfc3339nano_observed_at", func(t *testing.T) {
		ev := kernel.CloudEvent{
			SpecVersion:     kernel.CloudEventSpecVersion,
			ID:              "evt_topo_wire_01",
			Source:          "urn:intermind:control-plane:topology",
			Type:            "topology.entity.upserted.v1",
			Subject:         "intermind.v1.01944000-0000-7000-8000-000000000001.topology.entity_upserted",
			DataContentType: kernel.CloudEventContentJSON,
			Time:            observedAt,
			WorkspaceID:     ws,
			Data: map[string]any{
				"entity_urn":  "urn:k8s:prod/checkout/deployment/api",
				"entity_kind": "service",
				"name":        "api",
				"cluster_id":  "prod-us-east",
				"region":      "us-east-1",
				"version":     int64(3),
				"observed_at": observedAt.Format(time.RFC3339Nano),
				"labels":      map[string]string{"tier": "edge", "app": "checkout"},
			},
		}

		kernel.SignCloudEvent(&ev, secret)
		if ev.IMEventSig == "" {
			t.Fatal("expected top-level IMEventSig to be populated")
		}
		if ev.Extensions != nil {
			t.Fatalf("expected Extensions to remain nil for standard wire CloudEvent, got %+v", ev.Extensions)
		}

		wireBytes, err := json.Marshal(ev)
		if err != nil {
			t.Fatalf("marshal wire CloudEvent: %v", err)
		}

		var rawMap map[string]any
		if err := json.Unmarshal(wireBytes, &rawMap); err != nil {
			t.Fatalf("unmarshal wire JSON map: %v", err)
		}
		wireSig, ok := rawMap["im_event_sig"].(string)
		if !ok || wireSig == "" || wireSig != ev.IMEventSig {
			t.Fatalf("expected top-level JSON im_event_sig=%q, got %v", ev.IMEventSig, rawMap["im_event_sig"])
		}
		if _, hasNestedExt := rawMap["extensions"]; hasNestedExt {
			t.Fatalf("expected no nested extensions object on standard wire CloudEvent: %s", string(wireBytes))
		}
		dataMap, ok := rawMap["data"].(map[string]any)
		if !ok || dataMap["observed_at"] != "2026-12-25T02:10:11.677989466Z" {
			t.Fatalf("expected exact nanosecond observed_at on wire, got %v", rawMap["data"])
		}

		var roundTripped kernel.CloudEvent
		if err := json.Unmarshal(wireBytes, &roundTripped); err != nil {
			t.Fatalf("unmarshal round-tripped CloudEvent: %v", err)
		}
		if roundTripped.IMEventSig != ev.IMEventSig {
			t.Fatalf("round-tripped IMEventSig mismatch: got %q want %q", roundTripped.IMEventSig, ev.IMEventSig)
		}
		if !kernel.VerifyCloudEventSignature(roundTripped, secret) {
			t.Fatal("expected VerifyCloudEventSignature to return true after JSON wire round-trip")
		}

		origPayload, origSHA, _, err := kernel.CanonicalCloudEventPayload(ev)
		if err != nil {
			t.Fatalf("CanonicalCloudEventPayload(orig): %v", err)
		}
		rtPayload, rtSHA, _, err := kernel.CanonicalCloudEventPayload(roundTripped)
		if err != nil {
			t.Fatalf("CanonicalCloudEventPayload(roundTripped): %v", err)
		}
		if origSHA != rtSHA || string(origPayload) != string(rtPayload) {
			t.Fatalf("canonical payload drifted across wire round-trip:\n orig=%s\n   rt=%s", string(origPayload), string(rtPayload))
		}
	})

	t.Run("struct_data_with_time_Time_nanoseconds_and_raw_message", func(t *testing.T) {
		type topologyPayload struct {
			EntityURN  string    `json:"entity_urn"`
			ObservedAt time.Time `json:"observed_at"`
			Replicas   int       `json:"replicas"`
		}
		ev := kernel.CloudEvent{
			SpecVersion:     kernel.CloudEventSpecVersion,
			ID:              "evt_topo_wire_02",
			Source:          "urn:intermind:control-plane:topology",
			Type:            "topology.entity.upserted.v1",
			Subject:         "intermind.v1.01944000-0000-7000-8000-000000000001.topology.entity_upserted",
			DataContentType: kernel.CloudEventContentJSON,
			Time:            observedAt,
			WorkspaceID:     ws,
			Data: topologyPayload{
				EntityURN:  "urn:k8s:prod/checkout/deployment/worker",
				ObservedAt: observedAt,
				Replicas:   4,
			},
		}

		kernel.SignCloudEvent(&ev, secret)
		wireBytes, err := json.Marshal(ev)
		if err != nil {
			t.Fatalf("marshal struct CloudEvent: %v", err)
		}

		var roundTripped kernel.CloudEvent
		if err := json.Unmarshal(wireBytes, &roundTripped); err != nil {
			t.Fatalf("unmarshal struct CloudEvent: %v", err)
		}
		if !kernel.VerifyCloudEventSignature(roundTripped, secret) {
			t.Fatal("expected struct-data CloudEvent with nanosecond time.Time to verify after JSON round-trip")
		}

		// Also verify json.RawMessage data produces identical canonical hash.
		rawDataBytes, err := json.Marshal(ev.Data)
		if err != nil {
			t.Fatal(err)
		}
		rawEv := roundTripped
		rawEv.Data = json.RawMessage(rawDataBytes)
		if !kernel.VerifyCloudEventSignature(rawEv, secret) {
			t.Fatal("expected json.RawMessage data to produce identical canonical signature")
		}
	})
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

func TestCloudEventRFC8785UnicodeAndFloatEdgeCases(t *testing.T) {
	secret := []byte("intermind-v19-rfc8785-edge-secret-32b")
	ws := contracts.WorkspaceID("01944000-0000-7000-8000-000000000001")
	ts := time.Date(2026, 12, 25, 3, 53, 41, 987654321, time.UTC)

	ev := kernel.CloudEvent{
		SpecVersion:     kernel.CloudEventSpecVersion,
		ID:              "evt_rfc8785_edges_01",
		Source:          "urn:intermind:control-plane:topology",
		Type:            "intermind.topology.entity.updated",
		Subject:         "urn:k8s:prod/line\u2028sep\u2029<ok>&1",
		DataContentType: kernel.CloudEventContentJSON,
		Time:            ts,
		WorkspaceID:     ws,
		Data: map[string]any{
			"observed_at":   ts.Format(time.RFC3339Nano),
			"line_sep":      "a\u2028b\u2029c",
			"cjk_emoji":     "中文拓扑🔥🚀",
			"html_chars":    "<tag>&\"quoted\"\\slash\t\n\x01",
			"e20":           1e20,
			"e21":           1e21,
			"em6":           1e-6,
			"em7":           1e-7,
			"neg_zero":      math.Copysign(0, -1),
			"one_float":     1.0,
			"tenth":         0.1,
			"pi":            3.141592653589793,
			"neg_em6":       -1e-6,
			"safe_int_max":  int64(9007199254740991),
			"safe_int_min":  int64(-9007199254740991),
		},
	}

	wantCanonicalData := `{"cjk_emoji":"中文拓扑🔥🚀","e20":100000000000000000000,"e21":1e+21,"em6":0.000001,"em7":1e-7,"html_chars":"<tag>&\"quoted\"\\slash\t\n\u0001","line_sep":"a` + "\u2028" + `b` + "\u2029" + `c","neg_em6":-0.000001,"neg_zero":0,"observed_at":"2026-12-25T03:53:41.987654321Z","one_float":1,"pi":3.141592653589793,"safe_int_max":9007199254740991,"safe_int_min":-9007199254740991,"tenth":0.1}`
	wantDigestBytes := sha256.Sum256([]byte(wantCanonicalData))
	wantDataSHA := hex.EncodeToString(wantDigestBytes[:])

	payload, gotDataSHA, gotTime, err := kernel.CanonicalCloudEventPayload(ev)
	if err != nil {
		t.Fatalf("CanonicalCloudEventPayload failed: %v", err)
	}
	if gotTime != "2026-12-25T03:53:41.987654Z" {
		t.Fatalf("unexpected time_utc_us: got %q", gotTime)
	}
	if gotDataSHA != wantDataSHA {
		t.Fatalf("RFC 8785 data_sha256 mismatch:\n got: %s\nwant: %s", gotDataSHA, wantDataSHA)
	}
	for _, forbiddenEscape := range []string{`\u2028`, `\u2029`, `\u003c`, `\u003e`, `\u0026`} {
		if containsSubstr(string(payload), forbiddenEscape) {
			t.Fatalf("canonical payload must emit raw UTF-8 and not %s: %s", forbiddenEscape, string(payload))
		}
	}

	// Sign, marshal to wire JSON, unmarshal back, and verify signature + identical hash.
	kernel.SignCloudEvent(&ev, secret)
	if !kernel.VerifyCloudEventSignature(ev, secret) {
		t.Fatal("expected signed RFC 8785 edge-case event to verify")
	}

	wireBytes, err := json.Marshal(ev)
	if err != nil {
		t.Fatalf("json.Marshal: %v", err)
	}
	var roundTripped kernel.CloudEvent
	if err := json.Unmarshal(wireBytes, &roundTripped); err != nil {
		t.Fatalf("json.Unmarshal: %v", err)
	}
	if !kernel.VerifyCloudEventSignature(roundTripped, secret) {
		t.Fatal("expected round-tripped RFC 8785 edge-case event to verify")
	}

	// Raw JSON with literal -0.0, 1.0, 1e+05, \u2028, \u2029 must canonicalize identically.
	rawEv := roundTripped
	rawEv.Data = json.RawMessage(`{"tenth":0.1,"safe_int_min":-9007199254740991,"safe_int_max":9007199254740991,"pi":3.141592653589793,"one_float":1.0,"observed_at":"2026-12-25T03:53:41.987654321Z","neg_zero":-0.0,"neg_em6":-1e-06,"line_sep":"a\u2028b\u2029c","html_chars":"\u003ctag\u003e\u0026\"quoted\"\\slash\t\n\u0001","em7":1e-07,"em6":1e-6,"e21":1e+21,"e20":1e20,"cjk_emoji":"中文拓扑🔥🚀"}`)
	if !kernel.VerifyCloudEventSignature(rawEv, secret) {
		t.Fatal("expected json.RawMessage with unnormalized floats/escapes to produce identical RFC 8785 signature")
	}

	// NaN and +Inf MUST fail canonicalization cleanly.
	for _, bad := range []float64{math.NaN(), math.Inf(1), math.Inf(-1)} {
		badEv := ev
		badEv.Data = map[string]any{"bad": bad}
		if _, _, _, err := kernel.CanonicalCloudEventPayload(badEv); err == nil {
			t.Fatalf("expected error for non-finite float %v", bad)
		}
	}
}
