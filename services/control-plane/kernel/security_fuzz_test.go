package kernel

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/DRAG0NM/Intermind/services/control-plane/pkg/contracts"
)

func canonicalizeJSONCorpus() [][]byte {
	var allCtrl strings.Builder
	allCtrl.WriteByte('"')
	for b := 0; b < 0x20; b++ {
		fmt.Fprintf(&allCtrl, `\u%04x`, b)
	}
	allCtrl.WriteByte('"')

	deepObj := `"leaf"`
	deepArr := `1`
	for i := 0; i < 128; i++ {
		deepObj = `{"k":` + deepObj + `}`
		deepArr = `[` + deepArr + `]`
	}

	return [][]byte{
		[]byte(`null`),
		[]byte(`true`),
		[]byte(`false`),
		[]byte(`{}`),
		[]byte(`[]`),
		[]byte(`""`),
		[]byte(`"a` + "\u2028" + `b` + "\u2029" + `c"`),
		[]byte(`"a\u2028b\u2029c"`),
		[]byte(`"<>&&\"\\\b\f\n\r\t"`),
		[]byte(`"\u003c\u003e\u0026"`),
		[]byte(allCtrl.String()),
		[]byte(`1e20`),
		[]byte(`1e21`),
		[]byte(`1e-6`),
		[]byte(`1e-7`),
		[]byte(`-0.0`),
		[]byte(`-0`),
		[]byte(`1.0`),
		[]byte(`0.1`),
		[]byte(`-1e-6`),
		[]byte(`-1e-7`),
		[]byte(`9007199254740991`),
		[]byte(`-9007199254740991`),
		[]byte(`9007199254740992`),
		[]byte(`18446744073709551615`),
		[]byte(`1e-324`),
		[]byte(`1.7976931348623157e+308`),
		[]byte(`1e400`),
		[]byte(`-1e400`),
		[]byte(`{"z":1.0,"a":-0.0,"m":[1e20,1e21,1e-6,1e-7,0.1,{},[]]}`),
		[]byte(`{"\uD7FF":"before-surrogate","\uE000":"after-surrogate","\uFFFF":"bmp-max","\U00010000":"smp-min"}`),
		[]byte(`"surrogate-adj-\uD7FF-\uE000-\uFFFF-🔥"`),
		[]byte(`"\ud800"`),
		[]byte(`"\udfff"`),
		[]byte(`{"bad_escape_lone_high":"\ud800x","bad_escape_lone_low":"y\udc00"}`),
		[]byte(deepObj),
		[]byte(deepArr),
		[]byte(`{"dup":1,"dup":2,"html":"<script>&</script>","line":"x\u2028y\u2029z"}`),
		// Raw malformed UTF-8 and non-JSON adversarial inputs.
		{'"', 0xff, 0xfe, '"'},
		[]byte(`{invalid`),
		[]byte(`{} trailing`),
		[]byte(`NaN`),
		[]byte(`Infinity`),
		[]byte(`-Infinity`),
		[]byte{},
	}
}

func decodeSingleJSONValue(raw []byte) (any, bool) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var val any
	if err := dec.Decode(&val); err != nil {
		return nil, false
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return nil, false
	}
	return val, true
}

func checkCanonicalizeInvariants(t *testing.T, input []byte) {
	t.Helper()

	val, isSingleJSON := decodeSingleJSONValue(input)
	if isSingleJSON {
		var buf bytes.Buffer
		err := canonicalizeJSONValue(&buf, val)
		if err != nil {
			// Overflowing JSON numbers (e.g. 1e400) become non-finite float64 and must fail cleanly.
			return
		}
		out := buf.Bytes()
		if !json.Valid(out) {
			t.Fatalf("canonicalizeJSONValue produced invalid JSON for input %q: %q", input, out)
		}

		// Idempotence: canonicalize(canonicalize(x)) == canonicalize(x).
		val2, ok := decodeSingleJSONValue(out)
		if !ok {
			t.Fatalf("canonicalized output failed to re-decode for input %q: %q", input, out)
		}
		var buf2 bytes.Buffer
		if err := canonicalizeJSONValue(&buf2, val2); err != nil {
			t.Fatalf("second canonicalizeJSONValue failed for %q (first=%q): %v", input, out, err)
		}
		if !bytes.Equal(out, buf2.Bytes()) {
			t.Fatalf("canonicalizeJSONValue not idempotent:\n input: %q\n first: %q\nsecond: %q", input, out, buf2.Bytes())
		}

		// canonicalizeData on json.RawMessage must agree byte-for-byte.
		if json.Valid(input) {
			viaData, err := canonicalizeData(json.RawMessage(input))
			if err != nil {
				t.Fatalf("canonicalizeData failed on valid finite JSON %q: %v", input, err)
			}
			if !bytes.Equal(out, viaData) {
				t.Fatalf("canonicalizeData diverged from canonicalizeJSONValue:\n input: %q\n direct: %q\n   data: %q", input, out, viaData)
			}
		}
		return
	}

	// Non-JSON inputs: ensure string & number encoders never panic on arbitrary bytes.
	var sbuf bytes.Buffer
	canonicalizeJSONString(&sbuf, string(input))
	if utf8.Valid(input) && !json.Valid(sbuf.Bytes()) {
		t.Fatalf("canonicalizeJSONString emitted invalid JSON for valid UTF-8 %q: %q", input, sbuf.Bytes())
	}
	var nbuf bytes.Buffer
	_ = canonicalizeJSONNumber(&nbuf, string(input))
}

func FuzzCanonicalizeJSONValue(f *testing.F) {
	for _, seed := range canonicalizeJSONCorpus() {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, input []byte) {
		checkCanonicalizeInvariants(t, input)
	})
}

func fuzzTokenFixtures() (secret []byte, now time.Time, validToken string, corpus []string) {
	secret = []byte("intermind-fuzz-auth-secret-32-bytes!!")
	now = time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)

	validToken, err := MintSignedToken(secret, SignedTokenClaims{
		WorkspaceID: "01944000-0000-7000-8000-000000000001",
		ActorID:     "fuzz-operator",
		Roles:       []string{"operator"},
		Exp:         now.Add(15 * time.Minute).Unix(),
	})
	if err != nil {
		panic(err)
	}
	expiredToken, err := MintSignedToken(secret, SignedTokenClaims{
		WorkspaceID: "01944000-0000-7000-8000-000000000001",
		ActorID:     "fuzz-operator",
		Roles:       []string{"operator"},
		Exp:         now.Add(-1 * time.Second).Unix(),
	})
	if err != nil {
		panic(err)
	}
	wrongSigToken, err := MintSignedToken([]byte("different-secret-key-for-fuzz-32b"), SignedTokenClaims{
		WorkspaceID: "01944000-0000-7000-8000-000000000001",
		ActorID:     "fuzz-operator",
		Roles:       []string{"admin"},
		Exp:         now.Add(15 * time.Minute).Unix(),
	})
	if err != nil {
		panic(err)
	}

	parts := strings.SplitN(validToken, ".", 2)
	tamperedPayload := base64.RawURLEncoding.EncodeToString([]byte(`{"workspace_id":"01944000-0000-7000-8000-000000000001","actor_id":"admin","roles":["admin"],"exp":4102444800}`))
	// Flip non-canonical trailing base64url bits on the final character of the signature.
	malleableSig := parts[1]
	const b64Alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
	lastIdx := strings.IndexByte(b64Alphabet, malleableSig[len(malleableSig)-1])
	if lastIdx >= 0 {
		malleableSig = malleableSig[:len(malleableSig)-1] + string(b64Alphabet[lastIdx^1])
	}

	corpus = []string{
		validToken,
		expiredToken,
		wrongSigToken,
		"",
		"   ",
		".",
		"..",
		"a.b.c",
		parts[0],
		parts[0] + ".",
		"." + parts[1],
		parts[0] + "." + parts[1][:len(parts[1])/2],
		parts[0][:len(parts[0])/2] + "." + parts[1],
		parts[0] + "." + malleableSig,
		tamperedPayload + "." + parts[1],
		parts[0] + "." + parts[1] + ".extra",
		parts[0] + ".===" + parts[1],
		string([]byte{0xff, 0xfe, '.', 0xfd, 0x80}),
		"eyJmb28iOiJiYXIifQ.invalid",
		"null.null",
		strings.Repeat("a", 4096) + "." + strings.Repeat("b", 4096),
	}
	return secret, now, validToken, corpus
}

func checkTokenInvariant(t *testing.T, secret []byte, now time.Time, validToken, candidate string) {
	t.Helper()
	claims, err := VerifySignedToken(secret, candidate, now)
	if strings.TrimSpace(candidate) == validToken {
		if err != nil {
			t.Fatalf("expected validToken to verify, got err=%v", err)
		}
		if claims.ActorID != "fuzz-operator" {
			t.Fatalf("unexpected actor_id from validToken: %q", claims.ActorID)
		}
		return
	}
	if err == nil {
		t.Fatalf("VerifySignedToken accepted tampered/malformed token %q (claims=%+v)", candidate, claims)
	}
	if _, wrongErr := VerifySignedToken([]byte("other-secret-0123456789abcdef0123"), candidate, now); wrongErr == nil {
		t.Fatalf("VerifySignedToken accepted token %q under wrong secret", candidate)
	}
}

func FuzzVerifySignedToken(f *testing.F) {
	secret, now, validToken, corpus := fuzzTokenFixtures()
	for _, seed := range corpus {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, candidate string) {
		checkTokenInvariant(t, secret, now, validToken, candidate)
	})
}

func fuzzSignedCloudEventFixture() (secret []byte, base CloudEvent) {
	secret = []byte("intermind-fuzz-event-secret-32-bytes!")
	base = CloudEvent{
		SpecVersion:     CloudEventSpecVersion,
		ID:              "evt_fuzz_01",
		Source:          "urn:intermind:control-plane:topology",
		Type:            "topology.entity.upserted.v1",
		Subject:         "urn:k8s:prod/api",
		DataContentType: CloudEventContentJSON,
		Time:            time.Date(2026, 12, 25, 12, 0, 0, 123456789, time.UTC),
		WorkspaceID:     contracts.WorkspaceID("01944000-0000-7000-8000-000000000001"),
		Data:            map[string]any{"name": "api", "replicas": float64(3), "expr": "a&b<c>d"},
	}
	SignCloudEvent(&base, secret)
	return secret, base
}

func checkCloudEventInvariant(t *testing.T, secret []byte, base CloudEvent, mutation, sigOverride string, rawJSON []byte) {
	t.Helper()

	if !VerifyCloudEventSignature(base, secret) {
		t.Fatal("baseline signed CloudEvent failed verification")
	}
	if VerifyCloudEventSignature(base, nil) || VerifyCloudEventSignature(base, []byte("wrong-event-secret-32-bytes-0000")) {
		t.Fatal("baseline CloudEvent must fail with empty or wrong secret")
	}

	// Mutated signature must be rejected unless identical after TrimSpace.
	sigEv := base
	sigEv.IMEventSig = sigOverride
	sigEv.Extensions = nil
	if strings.TrimSpace(sigOverride) != base.IMEventSig {
		if VerifyCloudEventSignature(sigEv, secret) {
			t.Fatalf("VerifyCloudEventSignature accepted mutated signature %q", sigOverride)
		}
	}

	// Mutating any canonical envelope field must invalidate the signature.
	if mutation != "" {
		mutators := []func(*CloudEvent){
			func(e *CloudEvent) { e.ID += mutation },
			func(e *CloudEvent) { e.WorkspaceID = contracts.WorkspaceID(string(e.WorkspaceID) + mutation) },
			func(e *CloudEvent) { e.Source += mutation },
			func(e *CloudEvent) { e.Type += mutation },
			func(e *CloudEvent) { e.Subject += mutation },
			func(e *CloudEvent) { e.SpecVersion += mutation },
			func(e *CloudEvent) { e.DataContentType += mutation },
		}
		for i, mutate := range mutators {
			ev := base
			mutate(&ev)
			if VerifyCloudEventSignature(ev, secret) {
				t.Fatalf("mutator %d with %q bypassed VerifyCloudEventSignature", i, mutation)
			}
		}
	}

	// Mutated data must only verify if its canonical SHA-256 matches base exactly.
	_, baseDataSHA, _, err := CanonicalCloudEventPayload(base)
	if err != nil {
		t.Fatalf("CanonicalCloudEventPayload(base): %v", err)
	}
	dataEv := base
	dataEv.Data = json.RawMessage(rawJSON)
	if VerifyCloudEventSignature(dataEv, secret) {
		_, gotDataSHA, _, err := CanonicalCloudEventPayload(dataEv)
		if err != nil || gotDataSHA != baseDataSHA {
			t.Fatalf("mutated data passed signature check with mismatched hash: got=%q want=%q err=%v", gotDataSHA, baseDataSHA, err)
		}
	}

	// Arbitrary wire JSON unmarshal must never panic and any accepted event must match HMAC.
	var parsed CloudEvent
	if err := json.Unmarshal(rawJSON, &parsed); err == nil {
		if VerifyCloudEventSignature(parsed, secret) {
			sig := strings.TrimSpace(parsed.IMEventSig)
			if sig == "" && len(parsed.Extensions) > 0 {
				sig = strings.TrimSpace(parsed.Extensions[CloudEventSignatureExtension])
			}
			expected, ok := computeCloudEventSignature(parsed, secret)
			if !ok || sig == "" || sig != expected {
				t.Fatalf("parsed CloudEvent passed verification inconsistently: sig=%q expected=%q ok=%v", sig, expected, ok)
			}
		}
	}
}

func FuzzVerifyCloudEventSignature(f *testing.F) {
	secret, base := fuzzSignedCloudEventFixture()
	wire, _ := json.Marshal(base)

	f.Add("x", "deadbeef", wire)
	f.Add("/tampered", base.IMEventSig+"0", []byte(`{"name":"api","replicas":4,"expr":"a&b<c>d"}`))
	f.Add("\u2028", "", []byte(`{"expr":"a\u0026b\u003cc\u003ed","replicas":3.0,"name":"api"}`))
	f.Add(string([]byte{0xff, 0x00}), strings.ToUpper(base.IMEventSig), []byte(`{invalid`))
	f.Add(" ", " "+base.IMEventSig[:len(base.IMEventSig)-1], []byte(`{"bad":1e400}`))
	f.Add("v2", strings.Repeat("a", 64), []byte(`null`))

	f.Fuzz(func(t *testing.T, mutation, sigOverride string, rawJSON []byte) {
		checkCloudEventInvariant(t, secret, base, mutation, sigOverride, rawJSON)
	})
}

func TestCanonicalizeAndTokenFuzzCorpus(t *testing.T) {
	t.Run("canonicalize_json_corpus", func(t *testing.T) {
		for i, seed := range canonicalizeJSONCorpus() {
			t.Run(fmt.Sprintf("case_%02d", i), func(t *testing.T) {
				checkCanonicalizeInvariants(t, seed)
			})
		}
	})

	t.Run("signed_token_corpus", func(t *testing.T) {
		secret, now, validToken, corpus := fuzzTokenFixtures()
		for i, candidate := range corpus {
			t.Run(fmt.Sprintf("case_%02d", i), func(t *testing.T) {
				checkTokenInvariant(t, secret, now, validToken, candidate)
			})
		}
	})

	t.Run("cloudevent_signature_corpus", func(t *testing.T) {
		secret, base := fuzzSignedCloudEventFixture()
		wire, _ := json.Marshal(base)
		cases := []struct {
			mutation    string
			sigOverride string
			rawJSON     []byte
		}{
			{"x", "deadbeef", wire},
			{"/tampered", base.IMEventSig + "0", []byte(`{"name":"api","replicas":4,"expr":"a&b<c>d"}`)},
			{"\u2028", "", []byte(`{"expr":"a\u0026b\u003cc\u003ed","replicas":3.0,"name":"api"}`)},
			{string([]byte{0xff, 0x00}), strings.ToUpper(base.IMEventSig), []byte(`{invalid`)},
			{" ", base.IMEventSig[:len(base.IMEventSig)-1], []byte(`{"bad":1e400}`)},
			{"-alt", strings.Repeat("0", 64), []byte(`{}`)},
		}
		for i, tc := range cases {
			t.Run(fmt.Sprintf("case_%02d", i), func(t *testing.T) {
				checkCloudEventInvariant(t, secret, base, tc.mutation, tc.sigOverride, tc.rawJSON)
			})
		}
	})
}
