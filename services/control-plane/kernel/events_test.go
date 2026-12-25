package kernel_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"testing"
	"time"

	"github.com/DRAG0NM/Intermind/services/control-plane/kernel"
	"github.com/DRAG0NM/Intermind/services/control-plane/pkg/contracts"
)

func TestCloudEventHMACSignAndVerify(t *testing.T) {
	secret := []byte("event-signing-secret-32-bytes!!!")
	ws := contracts.WorkspaceID("ws_prod_01")
	subj, err := kernel.BuildSubject(ws, "topology", "entity_upserted")
	if err != nil {
		t.Fatal(err)
	}
	evt, err := kernel.NewCloudEvent(ws, "urn:intermind:control-plane:topology", "topology.entity.upserted.v1", subj, map[string]any{
		"z_key": 2,
		"a_key": "hello",
	})
	if err != nil {
		t.Fatal(err)
	}

	// Unsigned event fails verification.
	if kernel.VerifyCloudEventSignature(evt, secret) {
		t.Fatal("expected unsigned event to fail verification")
	}

	kernel.SignCloudEvent(&evt, secret)
	if evt.IMEventSig == "" {
		t.Fatalf("expected top-level %q signature to be set", kernel.CloudEventSignatureExtension)
	}
	if !kernel.VerifyCloudEventSignature(evt, secret) {
		t.Fatal("expected signed CloudEvent to verify")
	}

	// Legacy fallback: event carrying signature only in Extensions["im_event_sig"] still verifies.
	legacyEvt := evt
	legacyEvt.IMEventSig = ""
	legacyEvt.Extensions = map[string]string{kernel.CloudEventSignatureExtension: evt.IMEventSig}
	if !kernel.VerifyCloudEventSignature(legacyEvt, secret) {
		t.Fatal("expected legacy extensions im_event_sig fallback to verify")
	}

	// Wrong secret rejected.
	if kernel.VerifyCloudEventSignature(evt, []byte("wrong-secret")) {
		t.Fatal("expected wrong secret to fail verification")
	}

	// Tampered workspace_id rejected.
	tamperedWS := evt
	tamperedWS.WorkspaceID = "ws_evil_99"
	if kernel.VerifyCloudEventSignature(tamperedWS, secret) {
		t.Fatal("expected tampered workspace_id to fail verification")
	}

	// Tampered data rejected.
	tamperedData := evt
	tamperedData.Data = map[string]any{"z_key": 999, "a_key": "hello"}
	if kernel.VerifyCloudEventSignature(tamperedData, secret) {
		t.Fatal("expected tampered data payload to fail verification")
	}

	// JSON round-trip preserves signature verification.
	raw, err := json.Marshal(evt)
	if err != nil {
		t.Fatal(err)
	}
	var decoded kernel.CloudEvent
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatal(err)
	}
	if !kernel.VerifyCloudEventSignature(decoded, secret) {
		t.Fatal("expected JSON round-tripped CloudEvent to verify")
	}
}

func TestOutboxRelayAutoSignsWhenSecretConfigured(t *testing.T) {
	ctx := context.Background()
	secret := []byte("relay-hmac-signing-secret-key")
	store := kernel.NewInMemoryOutboxStore()
	pub := kernel.NewInMemoryEventPublisher()

	evt, err := kernel.NewCloudEvent(
		"ws_prod_01",
		"urn:intermind:cp:telemetry",
		"telemetry.alert.observed.v1",
		"intermind.v1.ws_prod_01.telemetry.alert_observed",
		map[string]any{"severity": "critical"},
	)
	if err != nil {
		t.Fatal(err)
	}
	payload, err := json.Marshal(evt)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Append(ctx, kernel.OutboxRecord{
		ID:           evt.ID,
		WorkspaceID:  evt.WorkspaceID,
		EventType:    evt.Type,
		Subject:      evt.Subject,
		AggregateURN: "urn:host:prod/node/web-1",
		Payload:      payload,
		CreatedAt:    evt.Time,
	}); err != nil {
		t.Fatal(err)
	}

	relay := kernel.NewOutboxRelay(store, pub, 10, time.Second, 5*time.Second).WithSigningSecret(secret)
	stats, err := relay.DispatchBatch(ctx)
	if err != nil || stats.Published != 1 {
		t.Fatalf("DispatchBatch failed: stats=%+v err=%v", stats, err)
	}

	published := pub.Events()
	if len(published) != 1 {
		t.Fatalf("expected 1 published event, got %d", len(published))
	}
	if !kernel.VerifyCloudEventSignature(published[0], secret) {
		t.Fatalf("expected relayed event to carry valid im_event_sig, got extensions=%+v", published[0].Extensions)
	}
}

func TestInMemoryEventPublisherBoundedEviction(t *testing.T) {
	pub := kernel.NewBoundedInMemoryEventPublisher(3)
	ws := contracts.WorkspaceID("ws_bound_01")
	subj, _ := kernel.BuildSubject(ws, "telemetry", "alert_observed")

	ids := make([]string, 0, 5)
	for i := 0; i < 5; i++ {
		evt, err := kernel.NewCloudEvent(ws, "urn:intermind:cp:telemetry", "telemetry.alert.observed.v1", subj, map[string]any{"idx": i})
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, evt.ID)
		if err := pub.Publish(context.Background(), evt); err != nil {
			t.Fatal(err)
		}
	}

	got := pub.Events()
	if len(got) != 3 {
		t.Fatalf("expected bounded buffer size 3, got %d", len(got))
	}
	if got[0].ID != ids[2] || got[1].ID != ids[3] || got[2].ID != ids[4] {
		t.Fatalf("expected oldest 2 events to be evicted, got IDs [%s, %s, %s]", got[0].ID, got[1].ID, got[2].ID)
	}
}

func TestCanonicalCloudEventPayloadRFC8785UTF16KeySorting(t *testing.T) {
	ws := contracts.WorkspaceID("ws_jcs_utf16")
	subj, err := kernel.BuildSubject(ws, "topology", "entity_upserted")
	if err != nil {
		t.Fatal(err)
	}
	// U+1F600 (😀) encodes in UTF-16 as 0xD83D 0xDE00, which MUST sort before U+E000 (0xE000)
	// per RFC 8785 §3.2.3 (unlike raw UTF-8 byte / rune sorting where U+E000 < U+1F600).
	ev, err := kernel.NewCloudEvent(ws, "urn:intermind:cp:topology", "topology.entity.upserted.v1", subj, map[string]any{
		"\uE000":     1,
		"\U0001F600": 2,
	})
	if err != nil {
		t.Fatal(err)
	}

	_, gotDigest, _, err := kernel.CanonicalCloudEventPayload(ev)
	if err != nil {
		t.Fatalf("CanonicalCloudEventPayload failed: %v", err)
	}

	wantCanonical := "{\"😀\":2,\"\uE000\":1}"
	sum := sha256.Sum256([]byte(wantCanonical))
	wantDigest := hex.EncodeToString(sum[:])
	if gotDigest != wantDigest {
		t.Fatalf("RFC 8785 UTF-16 key order digest mismatch: got %s want %s (canonical=%s)", gotDigest, wantDigest, wantCanonical)
	}

	// Ensure wrong UTF-8/rune order digest does NOT match.
	wrongCanonical := "{\"\uE000\":1,\"😀\":2}"
	wrongSum := sha256.Sum256([]byte(wrongCanonical))
	if gotDigest == hex.EncodeToString(wrongSum[:]) {
		t.Fatal("canonicalization used UTF-8/rune order instead of RFC 8785 §3.2.3 UTF-16 code-unit order")
	}

	// Broader RFC 8785 §3.2.3 ordering vector: \r (0x000D) < "1" (0x0031) < U+0080 < U+00F6 < U+20AC < U+1F600 (0xD83D 0xDE00) < U+E000 < U+FB33.
	evVec, err := kernel.NewCloudEvent(ws, "urn:intermind:cp:topology", "topology.entity.upserted.v1", subj, map[string]any{
		"\uFB33":     8,
		"\uE000":     7,
		"\U0001F600": 6,
		"\u20AC":     5,
		"\u00F6":     4,
		"\u0080":     3,
		"1":          2,
		"\r":         1,
	})
	if err != nil {
		t.Fatal(err)
	}
	_, gotVecDigest, _, err := kernel.CanonicalCloudEventPayload(evVec)
	if err != nil {
		t.Fatalf("CanonicalCloudEventPayload vector failed: %v", err)
	}
	wantVec := "{\"\\r\":1,\"1\":2,\"\u0080\":3,\"\u00F6\":4,\"\u20AC\":5,\"😀\":6,\"\uE000\":7,\"\uFB33\":8}"
	vecSum := sha256.Sum256([]byte(wantVec))
	if gotVecDigest != hex.EncodeToString(vecSum[:]) {
		t.Fatalf("RFC 8785 vector digest mismatch: got %s want %s (canonical=%s)", gotVecDigest, hex.EncodeToString(vecSum[:]), wantVec)
	}
}

func TestVerifyCloudEventSignatureWithKeyring(t *testing.T) {
	if kernel.EventSigningKeysEnvVar != "INTERMIND_EVENT_SIGNING_KEYS" {
		t.Fatalf("unexpected env var name: %q", kernel.EventSigningKeysEnvVar)
	}

	keyring := kernel.ParseSigningKeyring("k1:old-secret-value, k2:new-secret:with-colon , invalid, :emptykid, emptysec:")
	if len(keyring) != 2 {
		t.Fatalf("expected 2 valid keyring entries, got %d: %+v", len(keyring), keyring)
	}
	if string(keyring["k1"]) != "old-secret-value" || string(keyring["k2"]) != "new-secret:with-colon" {
		t.Fatalf("unexpected parsed keyring contents: %+v", keyring)
	}

	ws := contracts.WorkspaceID("ws_keyring_01")
	subj, err := kernel.BuildSubject(ws, "topology", "entity_upserted")
	if err != nil {
		t.Fatal(err)
	}
	baseEvt, err := kernel.NewCloudEvent(ws, "urn:intermind:cp:topology", "topology.entity.upserted.v1", subj, map[string]any{
		"entity": "svc-api",
	})
	if err != nil {
		t.Fatal(err)
	}
	fallback := []byte("legacy-fallback-secret")

	// Event signed with k1 (with im_event_kid) verifies during rotation window.
	evK1 := baseEvt
	evK1.Extensions = map[string]string{kernel.CloudEventKeyIDExtension: "k1"}
	kernel.SignCloudEvent(&evK1, keyring["k1"])
	if !kernel.VerifyCloudEventSignatureWithKeyring(evK1, keyring, fallback) {
		t.Fatal("expected k1-signed event to verify against keyring")
	}

	// Event signed with k2 (with "kid" extension) verifies after rotating signer to k2.
	evK2 := baseEvt
	evK2.Extensions = map[string]string{"kid": "k2"}
	kernel.SignCloudEvent(&evK2, keyring["k2"])
	if !kernel.VerifyCloudEventSignatureWithKeyring(evK2, keyring, fallback) {
		t.Fatal("expected k2-signed event to verify against keyring")
	}

	// Event signed with k2 without kid still verifies by scanning keyring.
	evK2NoKid := baseEvt
	kernel.SignCloudEvent(&evK2NoKid, keyring["k2"])
	if !kernel.VerifyCloudEventSignatureWithKeyring(evK2NoKid, keyring, fallback) {
		t.Fatal("expected k2-signed event without kid to verify against keyring")
	}

	// Event signed with legacy fallback secret verifies.
	evFallback := baseEvt
	kernel.SignCloudEvent(&evFallback, fallback)
	if !kernel.VerifyCloudEventSignatureWithKeyring(evFallback, keyring, fallback) {
		t.Fatal("expected fallback-signed event to verify")
	}

	// Event with mismatched kid (claims k1, signed with k2) is rejected.
	evMismatch := baseEvt
	evMismatch.Extensions = map[string]string{kernel.CloudEventKeyIDExtension: "k1"}
	kernel.SignCloudEvent(&evMismatch, keyring["k2"])
	if kernel.VerifyCloudEventSignatureWithKeyring(evMismatch, keyring, fallback) {
		t.Fatal("expected mismatched kid to fail verification")
	}

	// Tampered payload is rejected.
	evTampered := evK2
	evTampered.Data = map[string]any{"entity": "svc-evil"}
	if kernel.VerifyCloudEventSignatureWithKeyring(evTampered, keyring, fallback) {
		t.Fatal("expected tampered payload to fail verification")
	}

	// Unknown secret is rejected.
	evUnknown := baseEvt
	kernel.SignCloudEvent(&evUnknown, []byte("unknown-secret"))
	if kernel.VerifyCloudEventSignatureWithKeyring(evUnknown, keyring, fallback) {
		t.Fatal("expected unknown secret to fail verification")
	}

	// After retiring k1 from keyring, k1-signed event is rejected.
	rotatedKeyring := kernel.ParseSigningKeyring("k2:new-secret:with-colon")
	if kernel.VerifyCloudEventSignatureWithKeyring(evK1, rotatedKeyring, fallback) {
		t.Fatal("expected retired k1 event to fail verification after removing k1 from keyring")
	}
}
