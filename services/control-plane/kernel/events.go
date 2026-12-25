package kernel

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf16"
)

const (
	// EventSigningSecretEnvVar configures the HMAC-SHA256 secret used to sign
	// outbound CloudEvents envelopes (H2-14).
	EventSigningSecretEnvVar = "INTERMIND_EVENT_SIGNING_SECRET"

	// EventSigningKeysEnvVar configures a comma-separated keyring ("kid1:secret1,kid2:secret2")
	// for zero-downtime HMAC-SHA256 CloudEvents key rotation (M4-02).
	EventSigningKeysEnvVar = "INTERMIND_EVENT_SIGNING_KEYS"

	// CloudEventSignatureExtension is the CloudEvents extension attribute carrying
	// the canonical HMAC-SHA256 envelope signature.
	CloudEventSignatureExtension = "im_event_sig"

	// CloudEventKeyIDExtension is the CloudEvents extension attribute carrying
	// the signing key ID used to select a keyring entry during rotation.
	CloudEventKeyIDExtension = "im_event_kid"

	// maxSafeIEEE754Int is 2^53 - 1, the upper bound of exact IEEE-754 integers (RFC 8785).
	maxSafeIEEE754Int = int64(9007199254740991)
	minSafeIEEE754Int = -maxSafeIEEE754Int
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

// ParseSigningKeyring parses a comma-separated "kid:secret" list into a keyring map.
// Whitespace around entries, key IDs, and secrets is trimmed; empty or malformed entries are skipped.
func ParseSigningKeyring(raw string) map[string][]byte {
	keyring := make(map[string][]byte)
	for _, entry := range strings.Split(raw, ",") {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		kid, secret, ok := strings.Cut(entry, ":")
		if !ok {
			continue
		}
		kid = strings.TrimSpace(kid)
		secret = strings.TrimSpace(secret)
		if kid == "" || secret == "" {
			continue
		}
		keyring[kid] = []byte(secret)
	}
	return keyring
}

// VerifyCloudEventSignatureWithKeyring validates the CloudEvent HMAC-SHA256 signature in
// constant time against the keyring entry matching the event's key ID extension ("im_event_kid"
// or "kid"), or against any key in keyring / fallbackSecret when no matching key ID is provided (M4-02).
func VerifyCloudEventSignatureWithKeyring(ev CloudEvent, keyring map[string][]byte, fallbackSecret []byte) bool {
	provided := strings.TrimSpace(ev.IMEventSig)
	if provided == "" && len(ev.Extensions) > 0 {
		provided = strings.TrimSpace(ev.Extensions[CloudEventSignatureExtension])
	}
	if provided == "" {
		return false
	}
	canonical, _, _, err := CanonicalCloudEventPayload(ev)
	if err != nil {
		return false
	}
	verifyWith := func(secret []byte) bool {
		if len(secret) == 0 {
			return false
		}
		mac := hmac.New(sha256.New, secret)
		mac.Write(canonical)
		expected := hex.EncodeToString(mac.Sum(nil))
		return hmac.Equal([]byte(provided), []byte(expected))
	}

	if len(ev.Extensions) > 0 {
		kid := strings.TrimSpace(ev.Extensions[CloudEventKeyIDExtension])
		if kid == "" {
			kid = strings.TrimSpace(ev.Extensions["kid"])
		}
		if kid != "" {
			if secret, ok := keyring[kid]; ok {
				return verifyWith(secret)
			}
		}
	}

	kids := make([]string, 0, len(keyring))
	for kid := range keyring {
		kids = append(kids, kid)
	}
	sort.Strings(kids)
	for _, kid := range kids {
		if verifyWith(keyring[kid]) {
			return true
		}
	}

	return verifyWith(fallbackSecret)
}

// CanonicalCloudEventPayload returns the canonical v2 JSON array bytes, the compact
// RFC 8785 (JCS) UTF-8 data SHA-256 hex digest, and the UTC microsecond timestamp string.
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

	canonicalFields := []any{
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
	if err := canonicalizeJSONValue(&buf, canonicalFields); err != nil {
		return nil, "", "", fmt.Errorf("encode canonical cloudevent payload: %w", err)
	}
	return buf.Bytes(), dataSHA256, timeUTCUs, nil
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
// json.Marshal -> json.NewDecoder (with UseNumber) -> dedicated RFC 8785 (JCS) canonical
// JSON encoder so Go and Python produce byte-identical SHA-256 digests across U+2028/U+2029,
// non-ASCII UTF-8, HTML characters (<>&), nested RFC3339Nano timestamps, and IEEE-754 floats
// (1e20, 1e21, 1e-6, 1e-7, -0.0, 1.0) (C3-01).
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
	if err := canonicalizeJSONValue(&buf, normalized); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// canonicalizeJSONValue encodes v into buf using RFC 8785 (JCS) canonical JSON rules:
//   - Object keys sorted by RFC 8785 §3.2.3 UTF-16 code-unit order with no whitespace.
//   - Strings emitted as raw UTF-8 (no escaping of <, >, &, U+2028, U+2029; only
//     \", \\, \b, \f, \n, \r, \t and control bytes < 0x20 as lowercase \u00xx).
//   - Numbers formatted per RFC 8785 §3.2.2.3 / ECMAScript Number.toString().
func canonicalizeJSONValue(buf *bytes.Buffer, v any) error {
	switch val := v.(type) {
	case nil:
		buf.WriteString("null")
		return nil
	case bool:
		if val {
			buf.WriteString("true")
		} else {
			buf.WriteString("false")
		}
		return nil
	case string:
		canonicalizeJSONString(buf, val)
		return nil
	case json.Number:
		return canonicalizeJSONNumber(buf, val.String())
	case float64:
		return canonicalizeFloat64(buf, val)
	case float32:
		return canonicalizeFloat64(buf, float64(val))
	case int:
		return canonicalizeInt64(buf, int64(val))
	case int8:
		return canonicalizeInt64(buf, int64(val))
	case int16:
		return canonicalizeInt64(buf, int64(val))
	case int32:
		return canonicalizeInt64(buf, int64(val))
	case int64:
		return canonicalizeInt64(buf, val)
	case uint:
		return canonicalizeUint64(buf, uint64(val))
	case uint8:
		return canonicalizeUint64(buf, uint64(val))
	case uint16:
		return canonicalizeUint64(buf, uint64(val))
	case uint32:
		return canonicalizeUint64(buf, uint64(val))
	case uint64:
		return canonicalizeUint64(buf, val)
	case []any:
		buf.WriteByte('[')
		for i, elem := range val {
			if i > 0 {
				buf.WriteByte(',')
			}
			if err := canonicalizeJSONValue(buf, elem); err != nil {
				return err
			}
		}
		buf.WriteByte(']')
		return nil
	case map[string]any:
		keys := make([]string, 0, len(val))
		for k := range val {
			keys = append(keys, k)
		}
		sort.Slice(keys, func(i, j int) bool {
			return compareUTF16(keys[i], keys[j]) < 0
		})
		buf.WriteByte('{')
		for i, k := range keys {
			if i > 0 {
				buf.WriteByte(',')
			}
			canonicalizeJSONString(buf, k)
			buf.WriteByte(':')
			if err := canonicalizeJSONValue(buf, val[k]); err != nil {
				return err
			}
		}
		buf.WriteByte('}')
		return nil
	default:
		return fmt.Errorf("unsupported canonical JSON type %T", v)
	}
}

const lowerHexDigits = "0123456789abcdef"

// compareUTF16 compares strings a and b by UTF-16 code units as required by RFC 8785 §3.2.3.
// Supplementary-plane characters (surrogate pairs starting with 0xD800-0xDBFF) sort before
// BMP Private Use / high code points in 0xE000-0xFFFF.
func compareUTF16(a, b string) int {
	ua := utf16.Encode([]rune(a))
	ub := utf16.Encode([]rune(b))
	n := len(ua)
	if len(ub) < n {
		n = len(ub)
	}
	for i := 0; i < n; i++ {
		if ua[i] < ub[i] {
			return -1
		}
		if ua[i] > ub[i] {
			return 1
		}
	}
	switch {
	case len(ua) < len(ub):
		return -1
	case len(ua) > len(ub):
		return 1
	default:
		return 0
	}
}

func canonicalizeJSONString(buf *bytes.Buffer, s string) {
	buf.WriteByte('"')
	for i := 0; i < len(s); i++ {
		b := s[i]
		switch b {
		case '"':
			buf.WriteString(`\"`)
		case '\\':
			buf.WriteString(`\\`)
		case '\b':
			buf.WriteString(`\b`)
		case '\f':
			buf.WriteString(`\f`)
		case '\n':
			buf.WriteString(`\n`)
		case '\r':
			buf.WriteString(`\r`)
		case '\t':
			buf.WriteString(`\t`)
		default:
			if b < 0x20 {
				buf.WriteString(`\u00`)
				buf.WriteByte(lowerHexDigits[b>>4])
				buf.WriteByte(lowerHexDigits[b&0x0f])
			} else {
				buf.WriteByte(b)
			}
		}
	}
	buf.WriteByte('"')
}

func canonicalizeInt64(buf *bytes.Buffer, n int64) error {
	if n >= minSafeIEEE754Int && n <= maxSafeIEEE754Int {
		buf.WriteString(strconv.FormatInt(n, 10))
		return nil
	}
	return canonicalizeFloat64(buf, float64(n))
}

func canonicalizeUint64(buf *bytes.Buffer, n uint64) error {
	if n <= uint64(maxSafeIEEE754Int) {
		buf.WriteString(strconv.FormatUint(n, 10))
		return nil
	}
	return canonicalizeFloat64(buf, float64(n))
}

func canonicalizeJSONNumber(buf *bytes.Buffer, raw string) error {
	if i, err := strconv.ParseInt(raw, 10, 64); err == nil && i >= minSafeIEEE754Int && i <= maxSafeIEEE754Int {
		buf.WriteString(strconv.FormatInt(i, 10))
		return nil
	}
	f, err := strconv.ParseFloat(raw, 64)
	if err != nil {
		return fmt.Errorf("parse json number %q: %w", raw, err)
	}
	return canonicalizeFloat64(buf, f)
}

func canonicalizeFloat64(buf *bytes.Buffer, f float64) error {
	if math.IsNaN(f) || math.IsInf(f, 0) {
		return fmt.Errorf("non-finite float %v is not valid in canonical JSON", f)
	}
	if f == 0 {
		buf.WriteByte('0')
		return nil
	}
	if f < 0 {
		buf.WriteByte('-')
		f = -f
	}
	sci := strconv.FormatFloat(f, 'e', -1, 64)
	eIdx := strings.IndexByte(sci, 'e')
	if eIdx < 0 {
		return fmt.Errorf("unexpected scientific float format %q", sci)
	}
	mantissa := sci[:eIdx]
	exp, err := strconv.Atoi(sci[eIdx+1:])
	if err != nil {
		return fmt.Errorf("parse float exponent %q: %w", sci, err)
	}
	digits := strings.TrimRight(strings.ReplaceAll(mantissa, ".", ""), "0")
	if digits == "" {
		buf.WriteByte('0')
		return nil
	}
	n := len(digits)
	k := exp + 1

	if exp >= -6 && exp < 21 {
		switch {
		case k >= n:
			buf.WriteString(digits)
			for i := 0; i < k-n; i++ {
				buf.WriteByte('0')
			}
		case k > 0:
			buf.WriteString(digits[:k])
			buf.WriteByte('.')
			buf.WriteString(digits[k:])
		default:
			buf.WriteString("0.")
			for i := 0; i < -k; i++ {
				buf.WriteByte('0')
			}
			buf.WriteString(digits)
		}
		return nil
	}

	if n == 1 {
		buf.WriteString(digits)
	} else {
		buf.WriteString(digits[:1])
		buf.WriteByte('.')
		buf.WriteString(digits[1:])
	}
	if exp >= 0 {
		buf.WriteString("e+")
		buf.WriteString(strconv.Itoa(exp))
	} else {
		buf.WriteString("e-")
		buf.WriteString(strconv.Itoa(-exp))
	}
	return nil
}
