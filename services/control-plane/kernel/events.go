package kernel

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

const (
	// EventSigningSecretEnvVar configures the HMAC-SHA256 secret used to sign
	// outbound CloudEvents envelopes (H2-14).
	EventSigningSecretEnvVar = "INTERMIND_EVENT_SIGNING_SECRET"

	// CloudEventSignatureExtension is the CloudEvents extension attribute carrying
	// the canonical HMAC-SHA256 envelope signature.
	CloudEventSignatureExtension = "im_event_sig"
)

// SignCloudEvent computes the canonical HMAC-SHA256 signature over
// (id, workspace_id, source, type, time, data_sha256) and writes it to
// ev.Extensions["im_event_sig"].
func SignCloudEvent(ev *CloudEvent, secret []byte) {
	if ev == nil || len(secret) == 0 {
		return
	}
	sig, ok := computeCloudEventSignature(*ev, secret)
	if !ok {
		return
	}
	if ev.Extensions == nil {
		ev.Extensions = make(map[string]string, 1)
	}
	ev.Extensions[CloudEventSignatureExtension] = sig
}

// VerifyCloudEventSignature validates ev.Extensions["im_event_sig"] in constant time
// against the canonical (id, workspace_id, source, type, time, data_sha256) HMAC-SHA256.
func VerifyCloudEventSignature(ev CloudEvent, secret []byte) bool {
	if len(secret) == 0 || len(ev.Extensions) == 0 {
		return false
	}
	provided := strings.TrimSpace(ev.Extensions[CloudEventSignatureExtension])
	if provided == "" {
		return false
	}
	expected, ok := computeCloudEventSignature(ev, secret)
	if !ok {
		return false
	}
	return hmac.Equal([]byte(provided), []byte(expected))
}

func computeCloudEventSignature(ev CloudEvent, secret []byte) (string, bool) {
	dataBytes, err := canonicalJSONBytes(ev.Data)
	if err != nil {
		return "", false
	}
	dataDigest := sha256.Sum256(dataBytes)
	dataSHA256 := hex.EncodeToString(dataDigest[:])

	ts := ""
	if !ev.Time.IsZero() {
		ts = ev.Time.UTC().Format(time.RFC3339Nano)
	}
	canonical := fmt.Sprintf(
		"%s|%s|%s|%s|%s|%s",
		ev.ID,
		ev.WorkspaceID.String(),
		ev.Source,
		ev.Type,
		ts,
		dataSHA256,
	)
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte(canonical))
	return hex.EncodeToString(mac.Sum(nil)), true
}

// canonicalJSONBytes serializes v as deterministic compact JSON with sorted object keys
// and HTML escaping disabled so Go and Python produce identical SHA-256 digests.
func canonicalJSONBytes(v any) ([]byte, error) {
	raw, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	var normalized any
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := dec.Decode(&normalized); err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(normalized); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n")), nil
}
