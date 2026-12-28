// Package domain holds pure compliance aggregates: AuditEntry, LegalHold,
// and Ed25519-signed EvidenceBundle (pure Go stdlib crypto/ed25519 + crypto/sha256).
package domain

import (
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/DRAG0NM/Intermind/services/control-plane/pkg/contracts"
)

// AuditGenesisPrevHash is the canonical prev_hash assigned to the first entry of a workspace audit chain.
const AuditGenesisPrevHash = "GENESIS"

// ErrLegalHoldProtected is returned whenever a retention purge attempts to delete
// a partition or entity protected by an active LegalHold.
var ErrLegalHoldProtected = errors.New("target is protected by an active legal hold")

// ErrEvidenceTampered is returned when an EvidenceBundle hash or signature check fails.
var ErrEvidenceTampered = errors.New("evidence bundle integrity verification failed")

// ErrAuditChainTampered is returned when a per-workspace audit hash chain fails integrity verification.
var ErrAuditChainTampered = errors.New("audit hash chain integrity verification failed")

// AuditEntry is an immutable audit record.
type AuditEntry struct {
	ID          string
	WorkspaceID contracts.WorkspaceID
	ActorID     string
	Action      string
	ResourceURN string
	Decision    string
	Details     map[string]any
	RecordedAt  time.Time
	PrevHash    string `json:"prev_hash,omitempty"`
	ChainHash   string `json:"chain_hash,omitempty"`
}

func writeAuditHashField(h hash.Hash, v string) {
	_, _ = h.Write([]byte(strconv.Itoa(len(v))))
	_, _ = h.Write([]byte{':'})
	_, _ = h.Write([]byte(v))
	_, _ = h.Write([]byte{'\n'})
}

// ComputeChainedAuditHash computes a deterministic SHA-256 chain hash over prevHash
// and every immutable field of entry (excluding ChainHash itself).
func ComputeChainedAuditHash(prevHash string, entry AuditEntry) string {
	detailsJSON := "{}"
	if len(entry.Details) > 0 {
		if b, err := json.Marshal(entry.Details); err == nil {
			detailsJSON = string(b)
		}
	}
	h := sha256.New()
	writeAuditHashField(h, "intermind-compliance-audit-chain-v1")
	writeAuditHashField(h, prevHash)
	writeAuditHashField(h, entry.WorkspaceID.String())
	writeAuditHashField(h, entry.ID)
	writeAuditHashField(h, entry.ActorID)
	writeAuditHashField(h, entry.Action)
	writeAuditHashField(h, entry.ResourceURN)
	writeAuditHashField(h, entry.Decision)
	writeAuditHashField(h, detailsJSON)
	writeAuditHashField(h, entry.RecordedAt.UTC().Format(time.RFC3339Nano))
	return hex.EncodeToString(h.Sum(nil))
}

// VerifyAuditChain verifies that entries (in chronological oldest-to-newest order) belong
// exclusively to ws, link cleanly from AuditGenesisPrevHash via PrevHash/ChainHash, and
// match recomputed SHA-256 digests. Returns the verified entry count or ErrAuditChainTampered.
func VerifyAuditChain(ws contracts.WorkspaceID, entries []AuditEntry) (int, error) {
	return VerifyAuditChainFromAnchor(ws, AuditGenesisPrevHash, entries)
}

// VerifyAuditChainFromAnchor verifies that entries (in chronological oldest-to-newest order)
// belong exclusively to ws, link cleanly from expectedPrevHash (defaulting to AuditGenesisPrevHash
// when empty), and match recomputed SHA-256 digests.
func VerifyAuditChainFromAnchor(ws contracts.WorkspaceID, expectedPrevHash string, entries []AuditEntry) (int, error) {
	if err := ws.Validate(); err != nil {
		return 0, err
	}
	expectedPrev := expectedPrevHash
	if expectedPrev == "" {
		expectedPrev = AuditGenesisPrevHash
	}
	for i, entry := range entries {
		if entry.WorkspaceID != ws {
			return 0, fmt.Errorf("%w: cross-workspace entry at index %d (got %s, want %s)", ErrAuditChainTampered, i, entry.WorkspaceID, ws)
		}
		if entry.PrevHash != expectedPrev {
			return 0, fmt.Errorf("%w: broken prev_hash link in workspace %s at index %d (got %q, want %q)", ErrAuditChainTampered, ws, i, entry.PrevHash, expectedPrev)
		}
		if entry.ChainHash == "" {
			return 0, fmt.Errorf("%w: missing chain_hash in workspace %s at index %d", ErrAuditChainTampered, ws, i)
		}
		recomputed := ComputeChainedAuditHash(entry.PrevHash, entry)
		if entry.ChainHash != recomputed {
			return 0, fmt.Errorf("%w: chain_hash mismatch in workspace %s at index %d (id=%s)", ErrAuditChainTampered, ws, i, entry.ID)
		}
		expectedPrev = entry.ChainHash
	}
	return len(entries), nil
}

func NewAuditEntry(
	id string,
	ws contracts.WorkspaceID,
	actorID, action, resourceURN, decision string,
	details map[string]any,
	recordedAt time.Time,
) (AuditEntry, error) {
	if id == "" {
		return AuditEntry{}, errors.New("audit entry id is required")
	}
	if err := ws.Validate(); err != nil {
		return AuditEntry{}, fmt.Errorf("invalid audit workspace_id: %w", err)
	}
	if actorID == "" {
		return AuditEntry{}, errors.New("actor_id is required")
	}
	if action == "" {
		return AuditEntry{}, errors.New("action is required")
	}
	if decision == "" {
		return AuditEntry{}, errors.New("decision is required")
	}
	if recordedAt.IsZero() {
		recordedAt = time.Now().UTC()
	}
	var copied map[string]any
	if len(details) > 0 {
		copied = make(map[string]any, len(details))
		for k, v := range details {
			copied[k] = v
		}
	}
	return AuditEntry{
		ID:          id,
		WorkspaceID: ws,
		ActorID:     actorID,
		Action:      action,
		ResourceURN: resourceURN,
		Decision:    decision,
		Details:     copied,
		RecordedAt:  recordedAt.UTC(),
	}, nil
}

// LegalHold prevents retention policies from purging protected partitions or entities.
type LegalHold struct {
	ID          string
	WorkspaceID contracts.WorkspaceID
	TargetRef   string
	Reason      string
	CreatedBy   string
	Active      bool
	CreatedAt   time.Time
	ReleasedAt  *time.Time
}

func NewLegalHold(
	id string,
	ws contracts.WorkspaceID,
	targetRef, reason, createdBy string,
	active bool,
	createdAt time.Time,
	releasedAt *time.Time,
) (LegalHold, error) {
	if id == "" {
		return LegalHold{}, errors.New("legal hold id is required")
	}
	if err := ws.Validate(); err != nil {
		return LegalHold{}, fmt.Errorf("invalid legal hold workspace_id: %w", err)
	}
	if strings.TrimSpace(targetRef) == "" {
		return LegalHold{}, errors.New("legal hold target_ref is required")
	}
	if strings.TrimSpace(reason) == "" {
		return LegalHold{}, errors.New("legal hold reason is required")
	}
	if strings.TrimSpace(createdBy) == "" {
		return LegalHold{}, errors.New("legal hold created_by is required")
	}
	if createdAt.IsZero() {
		createdAt = time.Now().UTC()
	}
	var relCopy *time.Time
	if releasedAt != nil && !releasedAt.IsZero() {
		t := releasedAt.UTC()
		relCopy = &t
	}
	return LegalHold{
		ID:          id,
		WorkspaceID: ws,
		TargetRef:   strings.TrimSpace(targetRef),
		Reason:      strings.TrimSpace(reason),
		CreatedBy:   strings.TrimSpace(createdBy),
		Active:      active,
		CreatedAt:   createdAt.UTC(),
		ReleasedAt:  relCopy,
	}, nil
}

// IsProtected reports whether this hold currently protects partitionOrEntity.
func (h LegalHold) IsProtected(partitionOrEntity string) bool {
	return h.Active && h.TargetRef == strings.TrimSpace(partitionOrEntity)
}

// Release deactivates the legal hold while recording release time.
func (h *LegalHold) Release(now time.Time) {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	t := now.UTC()
	h.Active = false
	h.ReleasedAt = &t
}

// CanPurge enforces the hard legal-hold invariant before any retention deletion.
func CanPurge(holds []LegalHold, targetRef string) error {
	for _, h := range holds {
		if h.IsProtected(targetRef) {
			return fmt.Errorf("%w: target=%q hold_id=%s", ErrLegalHoldProtected, targetRef, h.ID)
		}
	}
	return nil
}

// EvidenceFileInput is a raw file entry submitted for sealing in an EvidenceBundle.
type EvidenceFileInput struct {
	Path    string
	Content []byte
}

// EvidenceFile stores content plus its SHA-256 digest.
type EvidenceFile struct {
	Path      string `json:"path"`
	Content   []byte `json:"content"`
	SHA256Hex string `json:"sha256"`
}

// EvidenceBundle is an immutable Ed25519-signed forensic evidence archive.
type EvidenceBundle struct {
	BundleID         string                `json:"bundle_id"`
	WorkspaceID      contracts.WorkspaceID `json:"workspace_id"`
	CreatedAt        time.Time             `json:"created_at"`
	CreatedBy        string                `json:"created_by"`
	Files            []EvidenceFile        `json:"files"`
	ManifestHash     string                `json:"manifest_hash"`
	SignatureB64     string                `json:"signature_b64"`
	PublicKeyB64     string                `json:"public_key_b64"`
	HMACSignatureHex string                `json:"hmac_signature_hex,omitempty"`
}

// ComputeBundleHMAC computes a keyed HMAC-SHA256 over the canonical evidence bundle manifest.
func ComputeBundleHMAC(bundle EvidenceBundle, key []byte) string {
	if len(key) == 0 {
		return ""
	}
	sorted := make([]EvidenceFile, len(bundle.Files))
	copy(sorted, bundle.Files)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].Path < sorted[j].Path })
	manifestBytes := canonicalManifestBytes(bundle.BundleID, bundle.WorkspaceID, bundle.CreatedBy, bundle.CreatedAt.UTC(), sorted)
	mac := hmac.New(sha256.New, key)
	mac.Write(manifestBytes)
	return hex.EncodeToString(mac.Sum(nil))
}

// VerifyBundleHMAC verifies bundle.HMACSignatureHex against key in constant time.
func VerifyBundleHMAC(bundle EvidenceBundle, key []byte) bool {
	if len(key) == 0 || strings.TrimSpace(bundle.HMACSignatureHex) == "" {
		return false
	}
	expected := ComputeBundleHMAC(bundle, key)
	return hmac.Equal([]byte(strings.TrimSpace(bundle.HMACSignatureHex)), []byte(expected))
}

// BuildEvidenceBundle hashes every file with SHA-256, builds a deterministic
// manifest digest, and signs it with Ed25519.
func BuildEvidenceBundle(
	bundleID string,
	ws contracts.WorkspaceID,
	createdBy string,
	createdAt time.Time,
	priv ed25519.PrivateKey,
	inputs []EvidenceFileInput,
) (EvidenceBundle, error) {
	if bundleID == "" {
		return EvidenceBundle{}, errors.New("bundle_id is required")
	}
	if err := ws.Validate(); err != nil {
		return EvidenceBundle{}, fmt.Errorf("invalid bundle workspace_id: %w", err)
	}
	if createdBy == "" {
		return EvidenceBundle{}, errors.New("created_by is required")
	}
	if len(priv) != ed25519.PrivateKeySize {
		return EvidenceBundle{}, errors.New("invalid ed25519 private key size")
	}
	if len(inputs) == 0 {
		return EvidenceBundle{}, errors.New("evidence bundle requires at least one file")
	}
	if createdAt.IsZero() {
		createdAt = time.Now().UTC()
	}
	createdAt = createdAt.UTC()

	files := make([]EvidenceFile, 0, len(inputs))
	seen := make(map[string]struct{}, len(inputs))
	for _, in := range inputs {
		if in.Path == "" {
			return EvidenceBundle{}, errors.New("evidence file path is required")
		}
		if _, dup := seen[in.Path]; dup {
			return EvidenceBundle{}, fmt.Errorf("duplicate evidence file path %q", in.Path)
		}
		seen[in.Path] = struct{}{}
		sum := sha256.Sum256(in.Content)
		contentCopy := make([]byte, len(in.Content))
		copy(contentCopy, in.Content)
		files = append(files, EvidenceFile{
			Path:      in.Path,
			Content:   contentCopy,
			SHA256Hex: hex.EncodeToString(sum[:]),
		})
	}
	sort.Slice(files, func(i, j int) bool { return files[i].Path < files[j].Path })

	manifestBytes := canonicalManifestBytes(bundleID, ws, createdBy, createdAt, files)
	digest := sha256.Sum256(manifestBytes)
	sig := ed25519.Sign(priv, digest[:])
	pub := priv.Public().(ed25519.PublicKey)

	return EvidenceBundle{
		BundleID:     bundleID,
		WorkspaceID:  ws,
		CreatedAt:    createdAt,
		CreatedBy:    createdBy,
		Files:        files,
		ManifestHash: hex.EncodeToString(digest[:]),
		SignatureB64: base64.StdEncoding.EncodeToString(sig),
		PublicKeyB64: base64.StdEncoding.EncodeToString(pub),
	}, nil
}

// VerifyEvidenceBundle recomputes every file SHA-256 hash, checks the manifest
// digest, and verifies the Ed25519 signature against pub.
func VerifyEvidenceBundle(bundle EvidenceBundle, pub ed25519.PublicKey) error {
	if len(pub) != ed25519.PublicKeySize {
		return fmt.Errorf("%w: invalid ed25519 public key size", ErrEvidenceTampered)
	}
	if len(bundle.Files) == 0 {
		return fmt.Errorf("%w: bundle contains no files", ErrEvidenceTampered)
	}
	sorted := make([]EvidenceFile, len(bundle.Files))
	copy(sorted, bundle.Files)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].Path < sorted[j].Path })

	for _, f := range sorted {
		sum := sha256.Sum256(f.Content)
		got := hex.EncodeToString(sum[:])
		if got != f.SHA256Hex {
			return fmt.Errorf("%w: file %q sha256 mismatch", ErrEvidenceTampered, f.Path)
		}
	}

	manifestBytes := canonicalManifestBytes(bundle.BundleID, bundle.WorkspaceID, bundle.CreatedBy, bundle.CreatedAt.UTC(), sorted)
	digest := sha256.Sum256(manifestBytes)
	if hex.EncodeToString(digest[:]) != bundle.ManifestHash {
		return fmt.Errorf("%w: manifest hash mismatch", ErrEvidenceTampered)
	}

	sig, err := base64.StdEncoding.DecodeString(bundle.SignatureB64)
	if err != nil {
		return fmt.Errorf("%w: invalid signature base64", ErrEvidenceTampered)
	}
	if !ed25519.Verify(pub, digest[:], sig) {
		return fmt.Errorf("%w: ed25519 signature verification failed", ErrEvidenceTampered)
	}
	return nil
}

func canonicalManifestBytes(
	bundleID string,
	ws contracts.WorkspaceID,
	createdBy string,
	createdAt time.Time,
	sortedFiles []EvidenceFile,
) []byte {
	var b strings.Builder
	b.WriteString("intermind-evidence-v1\n")
	b.WriteString(bundleID)
	b.WriteByte('\n')
	b.WriteString(ws.String())
	b.WriteByte('\n')
	b.WriteString(createdBy)
	b.WriteByte('\n')
	b.WriteString(createdAt.UTC().Format(time.RFC3339Nano))
	b.WriteByte('\n')
	for _, f := range sortedFiles {
		b.WriteString(f.Path)
		b.WriteByte(':')
		b.WriteString(f.SHA256Hex)
		b.WriteByte('\n')
	}
	return []byte(b.String())
}
