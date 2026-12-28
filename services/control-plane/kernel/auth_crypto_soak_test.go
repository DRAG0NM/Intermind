package kernel_test

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/DRAG0NM/Intermind/services/control-plane/kernel"
	"github.com/DRAG0NM/Intermind/services/control-plane/pkg/contracts"
)

func flipTrailingBase64URLBit(s string) (string, bool) {
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
	if len(s) == 0 {
		return "", false
	}
	last := s[len(s)-1]
	idx := strings.IndexByte(alphabet, last)
	if idx < 0 {
		return "", false
	}
	// A 32-byte HMAC-SHA256 produces 43 base64url chars (258 bits), leaving 2 unused trailing bits (0x01, 0x02).
	// Flipping bit 0 creates a non-canonical encoding that decodes identically under non-strict base64url,
	// but MUST be rejected by base64.RawURLEncoding.Strict().
	malleated := alphabet[idx^0x01]
	return s[:len(s)-1] + string(malleated), true
}

func TestKernelMultiKeyJCSAndAuthCryptoSoak(t *testing.T) {
	const (
		numWorkers      = 16
		eventsPerWorker = 12
		tokensPerWorker = 12
	)

	keyringSpec := "k1:soak-key-one-alpha-0123456789ab,k2:soak-key-two:colon-0123456789cd,k3:soak-key-three-gamma-0123456789ef"
	keyring := kernel.ParseSigningKeyring(keyringSpec)
	if len(keyring) != 3 {
		t.Fatalf("expected 3 rotated keys in keyring, got %d", len(keyring))
	}
	kids := []string{"k1", "k2", "k3"}
	fallbackSecret := []byte("soak-legacy-fallback-secret-32by")
	unknownSecret := []byte("soak-unknown-attacker-secret-32b")
	wrongSecret := []byte("soak-wrong-verifier-secret-32byt")
	authSecret := []byte("soak-auth-token-hmac-secret-32by")
	wrongAuthSecret := []byte("soak-wrong-auth-hmac-secret-32by")

	workspaces := []contracts.WorkspaceID{
		"ws_crypto_soak_alpha",
		"ws_crypto_soak_beta",
		"ws_crypto_soak_gamma",
		"ws_crypto_soak_delta",
	}

	// Canonical RFC 8785 reference digest for the UTF-16 ordering + separator + float vector.
	const wantEdgeCanonical = "{\"e20\":100000000000000000000,\"e21\":1e+21,\"em6\":0.000001,\"em7\":1e-7,\"line_sep\":\"a\u2028b\u2029c\",\"neg_zero\":0,\"observed_at\":\"2026-12-28T09:33:26.123456789Z\",\"😀\":2,\"\uE000\":1}"
	wantEdgeSum := sha256.Sum256([]byte(wantEdgeCanonical))
	wantEdgeSHA := hex.EncodeToString(wantEdgeSum[:])

	var (
		signedEvents    atomic.Int64
		verifiedEvents  atomic.Int64
		rejectedEvents  atomic.Int64
		mintedTokens    atomic.Int64
		verifiedTokens  atomic.Int64
		rejectedTokens  atomic.Int64
		wg              sync.WaitGroup
	)
	errCh := make(chan error, numWorkers)

	for w := 0; w < numWorkers; w++ {
		wg.Add(1)
		go func(workerID int) {
			defer wg.Done()
			ws := workspaces[workerID%len(workspaces)]
			subj, err := kernel.BuildSubject(ws, "topology", "entity_upserted")
			if err != nil {
				errCh <- fmt.Errorf("worker %d BuildSubject: %w", workerID, err)
				return
			}

			// Phase 1: Multi-key kid CloudEvent HMAC signing & RFC 8785 UTF-16 JCS soak.
			for i := 0; i < eventsPerWorker; i++ {
				kid := kids[(workerID+i)%len(kids)]
				secret := keyring[kid]
				ts := time.Date(2026, 12, 28, 9, 33, 26, 123456789+((workerID*17+i)*13)%800, time.UTC)

				extKey := kernel.CloudEventKeyIDExtension
				if i%2 == 1 {
					extKey = "kid"
				}

				// Alternate between the exact canonical edge vector and per-worker dynamic JCS payloads.
				var data map[string]any
				checkFixedDigest := i%3 == 0
				if checkFixedDigest {
					data = map[string]any{
						"\uE000":      1,
						"\U0001F600":  2,
						"line_sep":    "a\u2028b\u2029c",
						"neg_zero":    math.Copysign(0, -1),
						"e20":         1e20,
						"e21":         1e21,
						"em6":         1e-6,
						"em7":         1e-7,
						"observed_at": "2026-12-28T09:33:26.123456789Z",
					}
				} else {
					data = map[string]any{
						"\uE000":      workerID,
						"\U0001F600":  i,
						"line_sep":    fmt.Sprintf("w%d\u2028i%d\u2029end", workerID, i),
						"neg_zero":    math.Copysign(0, -1),
						"e20":         1e20,
						"em7":         1e-7,
						"observed_at": ts.Format(time.RFC3339Nano),
					}
				}

				ev := kernel.CloudEvent{
					SpecVersion:     kernel.CloudEventSpecVersion,
					ID:              fmt.Sprintf("evt_soak_w%02d_%02d", workerID, i),
					Source:          "urn:intermind:control-plane:soak",
					Type:            "topology.entity.upserted.v1",
					Subject:         subj,
					Time:            ts,
					DataContentType: kernel.CloudEventContentJSON,
					WorkspaceID:     ws,
					Extensions:      map[string]string{extKey: kid},
					Data:            data,
				}

				if checkFixedDigest {
					_, gotSHA, _, err := kernel.CanonicalCloudEventPayload(ev)
					if err != nil {
						errCh <- fmt.Errorf("worker %d CanonicalCloudEventPayload %d: %w", workerID, i, err)
						return
					}
					if gotSHA != wantEdgeSHA {
						errCh <- fmt.Errorf("worker %d iter %d RFC 8785 digest mismatch: got %s want %s", workerID, i, gotSHA, wantEdgeSHA)
						return
					}
				}

				kernel.SignCloudEvent(&ev, secret)
				signedEvents.Add(1)

				// JSON wire round-trip must preserve exact signature & UTF-16 JCS digest.
				wire, err := json.Marshal(ev)
				if err != nil {
					errCh <- fmt.Errorf("worker %d marshal event %d: %w", workerID, i, err)
					return
				}
				var decoded kernel.CloudEvent
				if err := json.Unmarshal(wire, &decoded); err != nil {
					errCh <- fmt.Errorf("worker %d unmarshal event %d: %w", workerID, i, err)
					return
				}
				if !kernel.VerifyCloudEventSignatureWithKeyring(decoded, keyring, fallbackSecret) {
					errCh <- fmt.Errorf("worker %d iter %d valid %s-signed event failed keyring verify", workerID, i, kid)
					return
				}
				verifiedEvents.Add(1)

				// 1. Unknown kid signed with unknown secret must be rejected.
				evUnknownKid := decoded
				evUnknownKid.Extensions = map[string]string{kernel.CloudEventKeyIDExtension: "k-unknown-999"}
				kernel.SignCloudEvent(&evUnknownKid, unknownSecret)
				if kernel.VerifyCloudEventSignatureWithKeyring(evUnknownKid, keyring, fallbackSecret) {
					errCh <- fmt.Errorf("worker %d iter %d unknown kid unexpectedly verified", workerID, i)
					return
				}
				rejectedEvents.Add(1)

				// 2. Wrong secret / mismatched kid claim must be rejected.
				wrongKID := kids[(workerID+i+1)%len(kids)]
				evMismatch := decoded
				evMismatch.Extensions = map[string]string{kernel.CloudEventKeyIDExtension: wrongKID}
				kernel.SignCloudEvent(&evMismatch, secret)
				if kernel.VerifyCloudEventSignatureWithKeyring(evMismatch, keyring, fallbackSecret) {
					errCh <- fmt.Errorf("worker %d iter %d mismatched kid (%s vs %s) unexpectedly verified", workerID, i, wrongKID, kid)
					return
				}
				if kernel.VerifyCloudEventSignature(decoded, wrongSecret) {
					errCh <- fmt.Errorf("worker %d iter %d wrong secret unexpectedly verified", workerID, i)
					return
				}
				rejectedEvents.Add(2)

				// 3. Tampered payload must be rejected.
				evTampered := decoded
				evTampered.Data = map[string]any{
					"\uE000":      999999,
					"\U0001F600":  i,
					"line_sep":    "tampered\u2028payload",
					"neg_zero":    0,
					"e20":         1e20,
					"em7":         1e-7,
					"observed_at": ts.Format(time.RFC3339Nano),
				}
				if kernel.VerifyCloudEventSignatureWithKeyring(evTampered, keyring, fallbackSecret) {
					errCh <- fmt.Errorf("worker %d iter %d tampered payload unexpectedly verified", workerID, i)
					return
				}
				rejectedEvents.Add(1)

				// 4. Stripped signature must be rejected.
				evStripped := decoded
				evStripped.IMEventSig = ""
				evStripped.Extensions = map[string]string{extKey: kid}
				if kernel.VerifyCloudEventSignatureWithKeyring(evStripped, keyring, fallbackSecret) {
					errCh <- fmt.Errorf("worker %d iter %d stripped signature unexpectedly verified", workerID, i)
					return
				}
				rejectedEvents.Add(1)
			}

			// Phase 2: Concurrent MintSignedToken / VerifySignedToken across 4 workspaces + strict base64url checks.
			now := time.Now().UTC().Truncate(time.Second)
			for i := 0; i < tokensPerWorker; i++ {
				targetWS := workspaces[(workerID+i)%len(workspaces)]
				actorID := fmt.Sprintf("soak-actor-%02d-%02d", workerID, i)
				tok, err := kernel.MintSignedToken(authSecret, kernel.SignedTokenClaims{
					WorkspaceID: targetWS,
					ActorID:     actorID,
					Roles:       []string{"Operator", "operator", "viewer"},
					Exp:         now.Add(10 * time.Minute).Unix(),
				})
				if err != nil {
					errCh <- fmt.Errorf("worker %d MintSignedToken %d: %w", workerID, i, err)
					return
				}
				mintedTokens.Add(1)

				claims, err := kernel.VerifySignedToken(authSecret, tok, now)
				if err != nil {
					errCh <- fmt.Errorf("worker %d VerifySignedToken %d: %w", workerID, i, err)
					return
				}
				if claims.WorkspaceID != targetWS || claims.ActorID != actorID || len(claims.Roles) != 2 {
					errCh <- fmt.Errorf("worker %d iter %d unexpected claims: %+v", workerID, i, claims)
					return
				}
				verifiedTokens.Add(1)

				parts := strings.Split(tok, ".")
				if len(parts) != 2 {
					errCh <- fmt.Errorf("worker %d iter %d malformed minted token segment count %d", workerID, i, len(parts))
					return
				}

				// 1. Padded base64url token must be strictly rejected.
				paddedSig := parts[0] + "." + parts[1] + "="
				if _, err := kernel.VerifySignedToken(authSecret, paddedSig, now); !errors.Is(err, kernel.ErrInvalidAuthToken) {
					errCh <- fmt.Errorf("worker %d iter %d padded signature expected ErrInvalidAuthToken, got %v", workerID, i, err)
					return
				}
				paddedPayload := parts[0] + "=" + "." + parts[1]
				if _, err := kernel.VerifySignedToken(authSecret, paddedPayload, now); !errors.Is(err, kernel.ErrInvalidAuthToken) {
					errCh <- fmt.Errorf("worker %d iter %d padded payload expected ErrInvalidAuthToken, got %v", workerID, i, err)
					return
				}
				rejectedTokens.Add(2)

				// 2. Malleable non-canonical trailing base64url bit must be strictly rejected.
				malleableSig, ok := flipTrailingBase64URLBit(parts[1])
				if !ok {
					errCh <- fmt.Errorf("worker %d iter %d failed to flip trailing base64url bit", workerID, i)
					return
				}
				if rawOrig, err1 := base64.RawURLEncoding.DecodeString(parts[1]); err1 == nil {
					if rawMal, err2 := base64.RawURLEncoding.DecodeString(malleableSig); err2 == nil {
						if string(rawOrig) != string(rawMal) {
							errCh <- fmt.Errorf("worker %d iter %d trailing bit test did not preserve decoded bytes", workerID, i)
							return
						}
					}
				}
				if _, err := kernel.VerifySignedToken(authSecret, parts[0]+"."+malleableSig, now); !errors.Is(err, kernel.ErrInvalidAuthToken) {
					errCh <- fmt.Errorf("worker %d iter %d malleable non-canonical base64url sig expected ErrInvalidAuthToken, got %v", workerID, i, err)
					return
				}
				rejectedTokens.Add(1)

				// 3. Expired token must be rejected.
				if _, err := kernel.VerifySignedToken(authSecret, tok, now.Add(11*time.Minute)); !errors.Is(err, kernel.ErrExpiredAuthToken) {
					errCh <- fmt.Errorf("worker %d iter %d expired token expected ErrExpiredAuthToken, got %v", workerID, i, err)
					return
				}
				rejectedTokens.Add(1)

				// 4. Tampered signature & wrong secret must be rejected.
				tamperedSig := "A" + parts[1][1:]
				if tamperedSig == parts[1] {
					tamperedSig = "B" + parts[1][1:]
				}
				if _, err := kernel.VerifySignedToken(authSecret, parts[0]+"."+tamperedSig, now); !errors.Is(err, kernel.ErrInvalidAuthToken) {
					errCh <- fmt.Errorf("worker %d iter %d tampered signature expected ErrInvalidAuthToken, got %v", workerID, i, err)
					return
				}
				if _, err := kernel.VerifySignedToken(wrongAuthSecret, tok, now); !errors.Is(err, kernel.ErrInvalidAuthToken) {
					errCh <- fmt.Errorf("worker %d iter %d wrong auth secret expected ErrInvalidAuthToken, got %v", workerID, i, err)
					return
				}
				rejectedTokens.Add(2)
			}
		}(w)
	}

	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatal(err)
	}

	wantEvents := int64(numWorkers * eventsPerWorker)
	wantTokens := int64(numWorkers * tokensPerWorker)
	if signedEvents.Load() != wantEvents || verifiedEvents.Load() != wantEvents || rejectedEvents.Load() != wantEvents*5 {
		t.Fatalf("unexpected event soak counts: signed=%d verified=%d rejected=%d",
			signedEvents.Load(), verifiedEvents.Load(), rejectedEvents.Load())
	}
	if mintedTokens.Load() != wantTokens || verifiedTokens.Load() != wantTokens || rejectedTokens.Load() != wantTokens*6 {
		t.Fatalf("unexpected token soak counts: minted=%d verified=%d rejected=%d",
			mintedTokens.Load(), verifiedTokens.Load(), rejectedTokens.Load())
	}

	t.Logf("auth_crypto_soak OK: workers=%d keys=%d workspaces=%d events_signed=%d events_verified=%d events_rejected=%d tokens_minted=%d tokens_verified=%d tokens_rejected=%d",
		numWorkers, len(keyring), len(workspaces),
		signedEvents.Load(), verifiedEvents.Load(), rejectedEvents.Load(),
		mintedTokens.Load(), verifiedTokens.Load(), rejectedTokens.Load())
}
