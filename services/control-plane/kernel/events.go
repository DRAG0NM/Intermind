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

// SignCloudEvent computes the canonical v2 HMAC-SHA256 signature over
// ["v2", id, workspace_id, source, type, subject, specversion, datacontenttype, time_utc_us, data_sha256]
// and writes it to the canonical top-level CloudEvents extension attribute ev.IMEventSig ("im_event_sig").
// If ev.Extensions is already non-nil, it also keeps ev.Extensions["im_event_sig"] synchronized.
func SignCloudEvent(ev *CloudEvent, secret []byte) {
	if ev == nil || len(secret) == 0 {
		return
	}
	sig, ok := computeCloudEventSignature(*ev, secret)
	if !ok {
		return
	}
	ev.IMEventSig = sig
	if ev.Extensions != nil {
		ev.Extensions[CloudEventSignatureExtension] = sig
	}
}

// VerifyCloudEventSignature validates the CloudEvent HMAC-SHA256 signature in constant time
// against the canonical v2 payload. It checks top-level ev.IMEventSig first and falls back
// to legacy ev.Extensions["im_event_sig"] for backward compatibility.
func VerifyCloudEventSignature(ev CloudEvent, secret []byte) bool {
	if len(secret) == 0 {
		return false
	}
	provided := strings.TrimSpace(ev.IMEventSig)
	if provided == "" && len(ev.Extensions) > 0 {
		provided = strings.TrimSpace(ev.Extensions[CloudEventSignatureExtension])
	}
	if provided == "" {
		return false
	}
	expected, ok := computeCloudEventSignature(ev, secret)
	if !ok {
		return false
	}
	return hmac.Equal([]byte(provided), []byte(expected))
}

// CanonicalCloudEventPayload returns the canonical v2 JSON array bytes, the compact
// sorted-key UTF-8 data SHA-256 hex digest, and the UTC microsecond timestamp string.
func CanonicalCloudEventPayload(ev CloudEvent) (payload []byte, dataSHA256 string, timeUTCUs string, err error) {
	dataBytes, err := canonicalizeData(ev.Data)
	if err != nil {
		return nil, "", "", fmt.Errorf("canonicalize cloudevent data: %w", err)
	}
	dataDigest := sha256.Sum256(dataBytes)
	dataSHA256 = hex.EncodeToString(dataDigest[:])

	if !ev.Time.IsZero() {
		timeUTCUs = ev.Time.UTC().Truncate(time.Microsecond).Format("2006-01-02T15:04:05.000000Z")
	}

	canonicalFields := []string{
		"v2",
		ev.ID,
		ev.WorkspaceID.String(),
		ev.Source,
		ev.Type,
		ev.Subject,
		ev.SpecVersion,
		ev.DataContentType,
		timeUTCUs,
		dataSHA256,
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(canonicalFields); err != nil {
		return nil, "", "", fmt.Errorf("encode canonical cloudevent payload: %w", err)
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n")), dataSHA256, timeUTCUs, nil
}

func computeCloudEventSignature(ev CloudEvent, secret []byte) (string, bool) {
	canonical, _, _, err := CanonicalCloudEventPayload(ev)
	if err != nil {
		return "", false
	}
	mac := hmac.New(sha256.New, secret)
	mac.Write(canonical)
	return hex.EncodeToString(mac.Sum(nil)), true
}

// canonicalizeData serializes v (map[string]any, struct, or json.RawMessage) through
// json.Marshal -> json.Unmarshal into any (preserving exact wire strings such as nested
// RFC3339Nano timestamps like observed_at and exact JSON numbers) -> sorted-key json.Encoder
// with HTML escaping disabled so Go and Python produce identical SHA-256 digests over the
// exact wire JSON representation (C3-01).
func canonicalizeData(v any) ([]byte, error) {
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
