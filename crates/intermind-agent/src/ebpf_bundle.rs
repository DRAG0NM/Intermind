//! Signed CO-RE eBPF bytecode bundle verification and loader backend selection pipeline.
//!
//! Security invariants:
//! - Manifests are cryptographically authenticated via Ed25519 (`ed25519-dalek`) against an
//!   explicit trust store of verifying keys (`key_id -> VerifyingKey`) using strict verification.
//! - Validity windows (`[issued_at_unix, expires_at_unix]`) prevent stale/future replay.
//! - ELF payloads are size-capped (default 4 MiB), SHA-256 digest-pinned (constant-time comparison),
//!   checked against a revocation set, and structurally validated as ELF64 little-endian
//!   relocatable BPF objects (`EI_CLASS = 2`, `EI_DATA = 1`, `ET_REL = 1`, `EM_BPF = 247`).
//! - Monotonic per-program `min_version` tracking rejects downgrade and replay attacks.
//! - Kernel compatibility (`kernel_version >= (min_kernel_major, min_kernel_minor)` and CO-RE BTF)
//!   is enforced prior to accepting any bundle; incompatible or unverified states cleanly select
//!   `EbpfBackendSelection::ProcNetFallback` with a structured audit reason.

use std::collections::{HashMap, HashSet};

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

use crate::aya_ebpf::{BackendMode, EbpfKernelCapabilities};

/// Default maximum permitted eBPF ELF object size (4 MiB).
pub const DEFAULT_MAX_ELF_BYTES: usize = 4 * 1024 * 1024;

/// Minimum ELF64 file header size in bytes.
pub const ELF64_HEADER_SIZE: usize = 64;

/// Minimum non-stub ELF64 BPF object size in bytes (header + at least one section/program table).
pub const MIN_ELF64_BPF_BYTES: usize = 128;

/// Standard ELF magic prefix `\x7fELF`.
pub const ELF_MAGIC: [u8; 4] = [0x7f, b'E', b'L', b'F'];

/// ELF `EI_CLASS` for 64-bit objects.
pub const ELFCLASS64: u8 = 2;

/// ELF `EI_DATA` for two's complement little-endian objects.
pub const ELFDATA2LSB: u8 = 1;

/// ELF `e_type` for relocatable object files (`.o`).
pub const ET_REL: u16 = 1;

/// ELF `e_machine` for Linux BPF bytecode (`EM_BPF`).
pub const EM_BPF: u16 = 247;

/// Signed metadata describing a CO-RE eBPF bytecode artifact.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EbpfBytecodeManifest {
    pub bundle_id: String,
    pub version: u64,
    pub program_name: String,
    pub section: String,
    pub min_kernel_major: u32,
    pub min_kernel_minor: u32,
    pub target_arch: String,
    pub requires_btf: bool,
    pub elf_sha256_hex: String,
    pub issued_at_unix: i64,
    pub expires_at_unix: i64,
    pub signer_key_id: String,
}

/// Wire/storage container pairing canonical manifest JSON, its Ed25519 signature, and raw ELF bytes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedEbpfBundle {
    pub manifest_json: Vec<u8>,
    pub signature_hex: String,
    pub elf_bytes: Vec<u8>,
}

/// Result of full cryptographic, structural, kernel, and anti-downgrade verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedEbpfBundle {
    pub manifest: EbpfBytecodeManifest,
    pub elf_sha256_hex: String,
    pub elf_bytes: Vec<u8>,
    pub verified_at_unix: i64,
}

/// Errors returned during eBPF bundle verification and acceptance.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum EbpfBundleError {
    #[error("failed to parse eBPF manifest JSON: {0}")]
    InvalidManifestJson(String),
    #[error("invalid eBPF manifest field: {0}")]
    InvalidManifestField(String),
    #[error("untrusted eBPF bundle signer key_id `{key_id}`")]
    UntrustedSigner { key_id: String },
    #[error("invalid Ed25519 signature encoding: {0}")]
    InvalidSignatureFormat(String),
    #[error("Ed25519 signature verification failed for signer `{key_id}`")]
    SignatureVerificationFailed { key_id: String },
    #[error("eBPF bundle not yet valid (now={now_unix}, issued_at={issued_at_unix})")]
    BundleNotYetValid { now_unix: i64, issued_at_unix: i64 },
    #[error("eBPF bundle expired (now={now_unix}, expires_at={expires_at_unix})")]
    BundleExpired { now_unix: i64, expires_at_unix: i64 },
    #[error("eBPF ELF size {size_bytes} bytes exceeds maximum {max_bytes} bytes")]
    ElfTooLarge {
        size_bytes: usize,
        max_bytes: usize,
    },
    #[error("eBPF ELF SHA-256 mismatch (expected={expected}, actual={actual})")]
    ElfDigestMismatch { expected: String, actual: String },
    #[error("eBPF ELF SHA-256 digest `{digest}` is revoked")]
    RevokedDigest { digest: String },
    #[error("invalid ELF64 BPF header: {0}")]
    InvalidElfHeader(String),
    #[error("eBPF bundle target_arch `{target_arch}` does not match host arch `{host_arch}`")]
    IncompatibleArch {
        host_arch: String,
        target_arch: String,
    },
    #[error("host kernel incompatible with eBPF bundle: {reason}")]
    IncompatibleKernel { reason: String },
    #[error(
        "downgrade rejected for program `{program_name}`: offered version {offered_version} <= last accepted {last_accepted_version}"
    )]
    DowngradeRejected {
        program_name: String,
        offered_version: u64,
        last_accepted_version: u64,
    },
}

/// Stateful verifier enforcing Ed25519 signatures, digest pinning, revocations, ELF64 BPF
/// structure, kernel compatibility, and monotonic anti-downgrade versioning.
#[derive(Debug, Clone)]
pub struct EbpfBundleVerifier {
    trusted_keys: HashMap<String, VerifyingKey>,
    revoked_digests: HashSet<String>,
    max_elf_bytes: usize,
    min_version: HashMap<String, u64>,
}

impl Default for EbpfBundleVerifier {
    fn default() -> Self {
        Self::new()
    }
}

impl EbpfBundleVerifier {
    /// Create a new verifier with an empty trust store and the default 4 MiB ELF size limit.
    pub fn new() -> Self {
        Self {
            trusted_keys: HashMap::new(),
            revoked_digests: HashSet::new(),
            max_elf_bytes: DEFAULT_MAX_ELF_BYTES,
            min_version: HashMap::new(),
        }
    }

    /// Builder method to register a trusted Ed25519 verifying key under `key_id`.
    pub fn with_trusted_key(
        mut self,
        key_id: impl Into<String>,
        verifying_key: VerifyingKey,
    ) -> Self {
        self.add_trusted_key(key_id, verifying_key);
        self
    }

    /// Register or replace a trusted Ed25519 verifying key.
    pub fn add_trusted_key(&mut self, key_id: impl Into<String>, verifying_key: VerifyingKey) {
        self.trusted_keys.insert(key_id.into(), verifying_key);
    }

    /// Builder method to revoke a lowercase SHA-256 ELF hex digest.
    pub fn with_revoked_digest(mut self, sha256_hex: impl AsRef<str>) -> Self {
        self.revoke_digest(sha256_hex);
        self
    }

    /// Add an ELF SHA-256 hex digest to the revocation deny-list.
    pub fn revoke_digest(&mut self, sha256_hex: impl AsRef<str>) {
        self.revoked_digests
            .insert(sha256_hex.as_ref().trim().to_ascii_lowercase());
    }

    /// Override the maximum accepted ELF object size in bytes.
    pub fn with_max_elf_bytes(mut self, max_elf_bytes: usize) -> Self {
        self.max_elf_bytes = max_elf_bytes;
        self
    }

    /// Seed an initial minimum accepted version for `program_name` (anti-downgrade floor).
    pub fn seed_min_version(&mut self, program_name: impl Into<String>, version: u64) {
        let name = program_name.into();
        self.min_version
            .entry(name)
            .and_modify(|v| *v = (*v).max(version))
            .or_insert(version);
    }

    /// Query the highest accepted version recorded for `program_name`, if any.
    pub fn last_accepted_version(&self, program_name: &str) -> Option<u64> {
        self.min_version.get(program_name).copied()
    }

    /// Verify every cryptographic, temporal, structural, kernel, and anti-downgrade invariant
    /// on `bundle`, recording its version upon acceptance.
    pub fn verify_and_accept(
        &mut self,
        bundle: &SignedEbpfBundle,
        caps: &EbpfKernelCapabilities,
        now_unix: i64,
    ) -> Result<VerifiedEbpfBundle, EbpfBundleError> {
        // 1. Parse manifest JSON, resolve trusted signer key, and verify Ed25519 signature over canonical bytes.
        let manifest: EbpfBytecodeManifest = serde_json::from_slice(&bundle.manifest_json)
            .map_err(|e| EbpfBundleError::InvalidManifestJson(e.to_string()))?;

        if manifest.signer_key_id.trim().is_empty() {
            return Err(EbpfBundleError::InvalidManifestField(
                "signer_key_id must not be empty".to_string(),
            ));
        }

        let verifying_key = self
            .trusted_keys
            .get(&manifest.signer_key_id)
            .ok_or_else(|| EbpfBundleError::UntrustedSigner {
                key_id: manifest.signer_key_id.clone(),
            })?;

        let sig_bytes = hex::decode(bundle.signature_hex.trim())
            .map_err(|e| EbpfBundleError::InvalidSignatureFormat(e.to_string()))?;
        let signature = Signature::from_slice(&sig_bytes).map_err(|e| {
            EbpfBundleError::InvalidSignatureFormat(format!(
                "expected 64-byte Ed25519 signature: {e}"
            ))
        })?;

        verifying_key
            .verify_strict(&bundle.manifest_json, &signature)
            .map_err(|_| EbpfBundleError::SignatureVerificationFailed {
                key_id: manifest.signer_key_id.clone(),
            })?;

        if manifest.bundle_id.trim().is_empty() {
            return Err(EbpfBundleError::InvalidManifestField(
                "bundle_id must not be empty".to_string(),
            ));
        }
        if manifest.program_name.trim().is_empty() {
            return Err(EbpfBundleError::InvalidManifestField(
                "program_name must not be empty".to_string(),
            ));
        }
        if manifest.target_arch.trim().is_empty() {
            return Err(EbpfBundleError::InvalidManifestField(
                "target_arch must not be empty".to_string(),
            ));
        }
        if manifest.expires_at_unix < manifest.issued_at_unix {
            return Err(EbpfBundleError::InvalidManifestField(
                "expires_at_unix must be >= issued_at_unix".to_string(),
            ));
        }

        // Validate target_arch against host architecture (reject mismatched architectures).
        let host_arch = canonical_arch(std::env::consts::ARCH);
        let target_arch = canonical_arch(&manifest.target_arch);
        if target_arch != host_arch {
            return Err(EbpfBundleError::IncompatibleArch {
                host_arch,
                target_arch: manifest.target_arch.clone(),
            });
        }

        // 2. Check validity window [issued_at_unix, expires_at_unix].
        if now_unix < manifest.issued_at_unix {
            return Err(EbpfBundleError::BundleNotYetValid {
                now_unix,
                issued_at_unix: manifest.issued_at_unix,
            });
        }
        if now_unix > manifest.expires_at_unix {
            return Err(EbpfBundleError::BundleExpired {
                now_unix,
                expires_at_unix: manifest.expires_at_unix,
            });
        }

        // 3. Check ELF size limit, SHA-256 constant-time equality, and revocation deny-list.
        if bundle.elf_bytes.len() > self.max_elf_bytes {
            return Err(EbpfBundleError::ElfTooLarge {
                size_bytes: bundle.elf_bytes.len(),
                max_bytes: self.max_elf_bytes,
            });
        }

        let expected_digest = manifest.elf_sha256_hex.trim().to_ascii_lowercase();
        if expected_digest.len() != 64 || !expected_digest.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(EbpfBundleError::InvalidManifestField(format!(
                "elf_sha256_hex must be 64 hex characters, got `{}`",
                manifest.elf_sha256_hex
            )));
        }

        let actual_digest = sha256_hex(&bundle.elf_bytes);
        if !constant_time_eq(actual_digest.as_bytes(), expected_digest.as_bytes()) {
            return Err(EbpfBundleError::ElfDigestMismatch {
                expected: expected_digest,
                actual: actual_digest,
            });
        }

        if self.revoked_digests.contains(&actual_digest) {
            return Err(EbpfBundleError::RevokedDigest {
                digest: actual_digest,
            });
        }

        // 4. Structurally validate ELF64 little-endian relocatable EM_BPF object header.
        validate_elf64_bpf_header(&bundle.elf_bytes)?;

        // 5. Check host kernel compatibility (Linux, min kernel version, bpffs, BTF if required).
        if !caps.is_linux {
            return Err(EbpfBundleError::IncompatibleKernel {
                reason: "non-Linux host OS cannot load eBPF bytecode".to_string(),
            });
        }
        let kernel = caps.kernel_version.ok_or_else(|| {
            EbpfBundleError::IncompatibleKernel {
                reason: "host kernel version is unknown".to_string(),
            }
        })?;
        if (kernel.major, kernel.minor) < (manifest.min_kernel_major, manifest.min_kernel_minor) {
            return Err(EbpfBundleError::IncompatibleKernel {
                reason: format!(
                    "kernel {kernel} is older than manifest minimum {}.{}",
                    manifest.min_kernel_major, manifest.min_kernel_minor
                ),
            });
        }
        if !caps.bpf_fs_mounted {
            return Err(EbpfBundleError::IncompatibleKernel {
                reason: "/sys/fs/bpf is not mounted".to_string(),
            });
        }
        if manifest.requires_btf && !caps.btf_vmlinux_available {
            return Err(EbpfBundleError::IncompatibleKernel {
                reason: "bundle requires CO-RE BTF (/sys/kernel/btf/vmlinux) which is unavailable"
                    .to_string(),
            });
        }

        // 6. Enforce strict monotonic anti-downgrade per program_name.
        if let Some(&last_version) = self.min_version.get(&manifest.program_name) {
            if manifest.version <= last_version {
                return Err(EbpfBundleError::DowngradeRejected {
                    program_name: manifest.program_name.clone(),
                    offered_version: manifest.version,
                    last_accepted_version: last_version,
                });
            }
        }

        self.min_version
            .insert(manifest.program_name.clone(), manifest.version);

        Ok(VerifiedEbpfBundle {
            manifest,
            elf_sha256_hex: actual_digest,
            elf_bytes: bundle.elf_bytes.clone(),
            verified_at_unix: now_unix,
        })
    }
}

/// Selected runtime socket discovery backend after evaluating host capabilities and bundle trust.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "backend", rename_all = "snake_case")]
pub enum EbpfBackendSelection {
    VerifiedAyaCore {
        bundle_id: String,
        elf_sha256: String,
        version: u64,
    },
    ProcNetFallback {
        reason: String,
    },
}

/// Loader pipeline pairing a stateful `EbpfBundleVerifier` with probed `EbpfKernelCapabilities`.
#[derive(Debug, Clone)]
pub struct EbpfLoaderPipeline {
    verifier: EbpfBundleVerifier,
    capabilities: EbpfKernelCapabilities,
}

impl EbpfLoaderPipeline {
    pub fn new(verifier: EbpfBundleVerifier, capabilities: EbpfKernelCapabilities) -> Self {
        Self {
            verifier,
            capabilities,
        }
    }

    pub fn verifier(&self) -> &EbpfBundleVerifier {
        &self.verifier
    }

    pub fn verifier_mut(&mut self) -> &mut EbpfBundleVerifier {
        &mut self.verifier
    }

    pub fn capabilities(&self) -> &EbpfKernelCapabilities {
        &self.capabilities
    }

    /// Evaluate host capabilities and an optional signed CO-RE bundle, selecting either
    /// `VerifiedAyaCore` or a structured `ProcNetFallback` audit reason.
    pub fn select_backend(
        &mut self,
        bundle: Option<&SignedEbpfBundle>,
        now_unix: i64,
    ) -> EbpfBackendSelection {
        if self.capabilities.selected_backend != BackendMode::AyaRingBuf {
            let reason = self
                .capabilities
                .fallback_reason
                .clone()
                .unwrap_or_else(|| "host kernel lacks eBPF CO-RE/ringbuf support".to_string());
            return EbpfBackendSelection::ProcNetFallback { reason };
        }

        let Some(signed_bundle) = bundle else {
            return EbpfBackendSelection::ProcNetFallback {
                reason: "no signed eBPF CO-RE bundle supplied".to_string(),
            };
        };

        match self
            .verifier
            .verify_and_accept(signed_bundle, &self.capabilities, now_unix)
        {
            Ok(verified) => {
                if cfg!(feature = "ebpf-aya") {
                    EbpfBackendSelection::VerifiedAyaCore {
                        bundle_id: verified.manifest.bundle_id,
                        elf_sha256: verified.elf_sha256_hex,
                        version: verified.manifest.version,
                    }
                } else {
                    EbpfBackendSelection::ProcNetFallback {
                        reason:
                            "ebpf-aya feature not enabled; bundle verified, falling back to /proc/net"
                                .to_string(),
                    }
                }
            }
            Err(err) => EbpfBackendSelection::ProcNetFallback {
                reason: format!("eBPF bundle verification failed: {err}"),
            },
        }
    }
}

/// Structural validator for ELF64 little-endian relocatable Linux BPF bytecode objects.
///
/// Enforces:
/// - Minimum 128-byte non-stub ELF64 object size (`len >= 128`)
/// - Magic `\x7fELF` (`bytes[0..4]`)
/// - `EI_CLASS = ELFCLASS64 (2)` (`bytes[4]`)
/// - `EI_DATA = ELFDATA2LSB (1)` (`bytes[5]`)
/// - `e_type = ET_REL (1)` (`bytes[16..18]` LE)
/// - `e_machine = EM_BPF (247)` (`bytes[18..20]` LE)
/// - At least one valid in-bounds section header (`e_shoff >= 64`) or program header (`e_phoff >= 64`) table
pub fn validate_elf64_bpf_header(bytes: &[u8]) -> Result<(), EbpfBundleError> {
    if bytes.len() < MIN_ELF64_BPF_BYTES {
        return Err(EbpfBundleError::InvalidElfHeader(format!(
            "buffer too short ({} bytes, minimum {MIN_ELF64_BPF_BYTES}-byte non-stub ELF64 BPF object)",
            bytes.len()
        )));
    }
    if bytes[0..4] != ELF_MAGIC {
        return Err(EbpfBundleError::InvalidElfHeader(format!(
            "invalid ELF magic {:02x?}",
            &bytes[0..4]
        )));
    }
    if bytes[4] != ELFCLASS64 {
        return Err(EbpfBundleError::InvalidElfHeader(format!(
            "unsupported ELF class {} (expected ELFCLASS64={ELFCLASS64})",
            bytes[4]
        )));
    }
    if bytes[5] != ELFDATA2LSB {
        return Err(EbpfBundleError::InvalidElfHeader(format!(
            "unsupported ELF endianness {} (expected ELFDATA2LSB={ELFDATA2LSB})",
            bytes[5]
        )));
    }
    let e_type = u16::from_le_bytes([bytes[16], bytes[17]]);
    if e_type != ET_REL {
        return Err(EbpfBundleError::InvalidElfHeader(format!(
            "unsupported ELF e_type {e_type} (expected ET_REL={ET_REL})"
        )));
    }
    let e_machine = u16::from_le_bytes([bytes[18], bytes[19]]);
    if e_machine != EM_BPF {
        return Err(EbpfBundleError::InvalidElfHeader(format!(
            "unsupported ELF e_machine {e_machine} (expected EM_BPF={EM_BPF})"
        )));
    }

    let len_u64 = bytes.len() as u64;
    let e_phoff = u64::from_le_bytes([
        bytes[32], bytes[33], bytes[34], bytes[35], bytes[36], bytes[37], bytes[38], bytes[39],
    ]);
    let e_shoff = u64::from_le_bytes([
        bytes[40], bytes[41], bytes[42], bytes[43], bytes[44], bytes[45], bytes[46], bytes[47],
    ]);
    let e_phentsize = u16::from_le_bytes([bytes[54], bytes[55]]) as u64;
    let e_phnum = u16::from_le_bytes([bytes[56], bytes[57]]) as u64;
    let e_shentsize = u16::from_le_bytes([bytes[58], bytes[59]]) as u64;
    let e_shnum = u16::from_le_bytes([bytes[60], bytes[61]]) as u64;

    if e_phoff != 0 {
        if e_phoff < ELF64_HEADER_SIZE as u64 || e_phoff >= len_u64 {
            return Err(EbpfBundleError::InvalidElfHeader(format!(
                "ELF e_phoff {e_phoff} out of bounds for {len_u64}-byte object"
            )));
        }
        let ph_table_bytes = e_phentsize.saturating_mul(e_phnum);
        if e_phoff.checked_add(ph_table_bytes).is_none_or(|end| end > len_u64) {
            return Err(EbpfBundleError::InvalidElfHeader(format!(
                "ELF program header table [{e_phoff}..+{ph_table_bytes}) exceeds {len_u64}-byte object"
            )));
        }
    }

    if e_shoff != 0 {
        if e_shoff < ELF64_HEADER_SIZE as u64 || e_shoff >= len_u64 {
            return Err(EbpfBundleError::InvalidElfHeader(format!(
                "ELF e_shoff {e_shoff} out of bounds for {len_u64}-byte object"
            )));
        }
        let sh_table_bytes = e_shentsize.saturating_mul(e_shnum);
        if e_shoff.checked_add(sh_table_bytes).is_none_or(|end| end > len_u64) {
            return Err(EbpfBundleError::InvalidElfHeader(format!(
                "ELF section header table [{e_shoff}..+{sh_table_bytes}) exceeds {len_u64}-byte object"
            )));
        }
    }

    let has_valid_shoff = e_shoff >= ELF64_HEADER_SIZE as u64
        && e_shoff < len_u64
        && e_shnum >= 1
        && e_shentsize >= ELF64_HEADER_SIZE as u64;
    let has_valid_phoff = e_phoff >= ELF64_HEADER_SIZE as u64
        && e_phoff < len_u64
        && e_phnum >= 1
        && e_phentsize >= 56;
    if !has_valid_shoff && !has_valid_phoff {
        return Err(EbpfBundleError::InvalidElfHeader(
            "ELF64 BPF object must declare an in-bounds section header table (e_shoff >= 64, e_shnum >= 1, e_shentsize >= 64) or program header table (e_phoff >= 64, e_phnum >= 1, e_phentsize >= 56)"
                .to_string(),
        ));
    }

    Ok(())
}

fn canonical_arch(arch: &str) -> String {
    match arch.trim().to_ascii_lowercase().as_str() {
        "x86_64" | "amd64" => "x86_64".to_string(),
        "aarch64" | "arm64" => "aarch64".to_string(),
        other => other.to_string(),
    }
}

/// Sign an `EbpfBytecodeManifest` and its ELF bytes using an Ed25519 `SigningKey`.
pub fn sign_ebpf_bundle(
    manifest: &EbpfBytecodeManifest,
    elf_bytes: Vec<u8>,
    signing_key: &SigningKey,
) -> Result<SignedEbpfBundle, EbpfBundleError> {
    let manifest_json = serde_json::to_vec(manifest)
        .map_err(|e| EbpfBundleError::InvalidManifestJson(e.to_string()))?;
    let signature = signing_key.sign(&manifest_json);
    Ok(SignedEbpfBundle {
        manifest_json,
        signature_hex: hex::encode(signature.to_bytes()),
        elf_bytes,
    })
}

/// Compute lowercase hexadecimal SHA-256 digest of `bytes`.
pub fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    hex::encode(digest)
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_signing_key(seed_byte: u8) -> SigningKey {
        SigningKey::from_bytes(&[seed_byte; 32])
    }

    fn build_minimal_elf64_bpf(payload: &[u8]) -> Vec<u8> {
        // Construct a valid non-stub ELF64 BPF relocatable object (>= 128 bytes)
        // with a 64-byte ELF header, bytecode payload, and a 64-byte section header at e_shoff.
        const SHDR_SIZE: usize = 64;
        let shoff = ELF64_HEADER_SIZE + payload.len();
        let total = (shoff + SHDR_SIZE).max(MIN_ELF64_BPF_BYTES);
        let mut elf = vec![0u8; total];
        elf[0..4].copy_from_slice(&ELF_MAGIC);
        elf[4] = ELFCLASS64;
        elf[5] = ELFDATA2LSB;
        elf[6] = 1; // EV_CURRENT
        elf[16..18].copy_from_slice(&ET_REL.to_le_bytes());
        elf[18..20].copy_from_slice(&EM_BPF.to_le_bytes());
        elf[20..24].copy_from_slice(&1u32.to_le_bytes()); // e_version = EV_CURRENT
        elf[40..48].copy_from_slice(&(shoff as u64).to_le_bytes()); // e_shoff
        elf[52..54].copy_from_slice(&(ELF64_HEADER_SIZE as u16).to_le_bytes()); // e_ehsize
        elf[58..60].copy_from_slice(&(SHDR_SIZE as u16).to_le_bytes()); // e_shentsize
        elf[60..62].copy_from_slice(&1u16.to_le_bytes()); // e_shnum
        elf[ELF64_HEADER_SIZE..ELF64_HEADER_SIZE + payload.len()].copy_from_slice(payload);
        elf
    }

    fn sign_ebpf_bundle_for_test_with_arch(
        version: u64,
        min_kernel_major: u32,
        min_kernel_minor: u32,
        target_arch: &str,
        requires_btf: bool,
        issued_at_unix: i64,
        expires_at_unix: i64,
        signer_key_id: &str,
        signing_key: &SigningKey,
        elf_bytes: Vec<u8>,
    ) -> SignedEbpfBundle {
        let manifest = EbpfBytecodeManifest {
            bundle_id: format!("intermind-sock-connect-v{version}"),
            version,
            program_name: "intermind_sock_connect".to_string(),
            section: "cgroup/connect4".to_string(),
            min_kernel_major,
            min_kernel_minor,
            target_arch: target_arch.to_string(),
            requires_btf,
            elf_sha256_hex: sha256_hex(&elf_bytes),
            issued_at_unix,
            expires_at_unix,
            signer_key_id: signer_key_id.to_string(),
        };
        sign_ebpf_bundle(&manifest, elf_bytes, signing_key).expect("sign test bundle")
    }

    fn sign_ebpf_bundle_for_test(
        version: u64,
        min_kernel_major: u32,
        min_kernel_minor: u32,
        requires_btf: bool,
        issued_at_unix: i64,
        expires_at_unix: i64,
        signer_key_id: &str,
        signing_key: &SigningKey,
        elf_bytes: Vec<u8>,
    ) -> SignedEbpfBundle {
        sign_ebpf_bundle_for_test_with_arch(
            version,
            min_kernel_major,
            min_kernel_minor,
            std::env::consts::ARCH,
            requires_btf,
            issued_at_unix,
            expires_at_unix,
            signer_key_id,
            signing_key,
            elf_bytes,
        )
    }

    fn linux_6_8_caps() -> EbpfKernelCapabilities {
        EbpfKernelCapabilities::evaluate(true, Some("6.8.12-arch1-1"), true, true, true)
    }

    #[test]
    fn valid_signed_core_bundle_is_accepted_and_selects_aya_core() {
        let sk = test_signing_key(0x11);
        let elf = build_minimal_elf64_bpf(&[0xb7, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00]);
        let expected_sha = sha256_hex(&elf);
        let bundle = sign_ebpf_bundle_for_test(
            1,
            5,
            8,
            true,
            1_700_000_000,
            1_800_000_000,
            "prod-key-1",
            &sk,
            elf,
        );

        let verifier = EbpfBundleVerifier::new().with_trusted_key("prod-key-1", sk.verifying_key());
        let mut pipeline = EbpfLoaderPipeline::new(verifier, linux_6_8_caps());

        let selection = pipeline.select_backend(Some(&bundle), 1_750_000_000);
        if cfg!(feature = "ebpf-aya") {
            assert_eq!(
                selection,
                EbpfBackendSelection::VerifiedAyaCore {
                    bundle_id: "intermind-sock-connect-v1".to_string(),
                    elf_sha256: expected_sha,
                    version: 1,
                }
            );
        } else {
            let _ = expected_sha;
            assert_eq!(
                selection,
                EbpfBackendSelection::ProcNetFallback {
                    reason:
                        "ebpf-aya feature not enabled; bundle verified, falling back to /proc/net"
                            .to_string(),
                }
            );
        }
        assert_eq!(
            pipeline
                .verifier()
                .last_accepted_version("intermind_sock_connect"),
            Some(1)
        );
    }

    #[test]
    fn tampered_elf_bytes_are_rejected() {
        let sk = test_signing_key(0x22);
        let elf = build_minimal_elf64_bpf(&[0x95, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);
        let mut bundle = sign_ebpf_bundle_for_test(
            1,
            5,
            8,
            true,
            1_700_000_000,
            1_800_000_000,
            "prod-key-1",
            &sk,
            elf,
        );
        // Flip one byte in the BPF payload after signing.
        bundle.elf_bytes[ELF64_HEADER_SIZE] ^= 0xFF;

        let mut verifier =
            EbpfBundleVerifier::new().with_trusted_key("prod-key-1", sk.verifying_key());
        let err = verifier
            .verify_and_accept(&bundle, &linux_6_8_caps(), 1_750_000_000)
            .expect_err("tampered ELF must fail");
        assert!(matches!(err, EbpfBundleError::ElfDigestMismatch { .. }));
        assert_eq!(verifier.last_accepted_version("intermind_sock_connect"), None);
    }

    #[test]
    fn tampered_manifest_is_rejected_by_ed25519_verification() {
        let sk = test_signing_key(0x33);
        let elf = build_minimal_elf64_bpf(&[0x95; 8]);
        let mut bundle = sign_ebpf_bundle_for_test(
            1,
            5,
            8,
            true,
            1_700_000_000,
            1_800_000_000,
            "prod-key-1",
            &sk,
            elf,
        );

        // Mutate manifest_json after signing without re-signing.
        let mut manifest: EbpfBytecodeManifest =
            serde_json::from_slice(&bundle.manifest_json).unwrap();
        manifest.requires_btf = false;
        bundle.manifest_json = serde_json::to_vec(&manifest).unwrap();

        let mut verifier =
            EbpfBundleVerifier::new().with_trusted_key("prod-key-1", sk.verifying_key());
        let err = verifier
            .verify_and_accept(&bundle, &linux_6_8_caps(), 1_750_000_000)
            .expect_err("tampered manifest must fail signature verification");
        assert!(matches!(
            err,
            EbpfBundleError::SignatureVerificationFailed { .. }
        ));
    }

    #[test]
    fn untrusted_signer_key_id_is_rejected() {
        let trusted_sk = test_signing_key(0x44);
        let rogue_sk = test_signing_key(0x55);
        let elf = build_minimal_elf64_bpf(&[0x95; 8]);
        let bundle = sign_ebpf_bundle_for_test(
            1,
            5,
            8,
            true,
            1_700_000_000,
            1_800_000_000,
            "rogue-key",
            &rogue_sk,
            elf,
        );

        let mut verifier =
            EbpfBundleVerifier::new().with_trusted_key("prod-key-1", trusted_sk.verifying_key());
        let err = verifier
            .verify_and_accept(&bundle, &linux_6_8_caps(), 1_750_000_000)
            .expect_err("untrusted signer must fail");
        assert!(matches!(
            err,
            EbpfBundleError::UntrustedSigner { ref key_id } if key_id == "rogue-key"
        ));
    }

    #[test]
    fn expired_and_not_yet_valid_bundles_are_rejected() {
        let sk = test_signing_key(0x66);
        let elf = build_minimal_elf64_bpf(&[0x95; 8]);
        let bundle = sign_ebpf_bundle_for_test(
            1,
            5,
            8,
            true,
            1_700_000_000,
            1_700_003_600,
            "prod-key-1",
            &sk,
            elf,
        );

        let mut verifier =
            EbpfBundleVerifier::new().with_trusted_key("prod-key-1", sk.verifying_key());

        let expired = verifier
            .verify_and_accept(&bundle, &linux_6_8_caps(), 1_700_003_601)
            .expect_err("expired bundle must fail");
        assert!(matches!(expired, EbpfBundleError::BundleExpired { .. }));

        let early = verifier
            .verify_and_accept(&bundle, &linux_6_8_caps(), 1_699_999_999)
            .expect_err("future bundle must fail");
        assert!(matches!(early, EbpfBundleError::BundleNotYetValid { .. }));
    }

    #[test]
    fn revoked_elf_digest_is_rejected() {
        let sk = test_signing_key(0x77);
        let elf = build_minimal_elf64_bpf(&[0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08]);
        let digest = sha256_hex(&elf);
        let bundle = sign_ebpf_bundle_for_test(
            1,
            5,
            8,
            true,
            1_700_000_000,
            1_800_000_000,
            "prod-key-1",
            &sk,
            elf,
        );

        let mut verifier = EbpfBundleVerifier::new()
            .with_trusted_key("prod-key-1", sk.verifying_key())
            .with_revoked_digest(&digest);

        let err = verifier
            .verify_and_accept(&bundle, &linux_6_8_caps(), 1_750_000_000)
            .expect_err("revoked digest must fail");
        assert!(matches!(
            err,
            EbpfBundleError::RevokedDigest { digest: ref d } if d == &digest
        ));
    }

    #[test]
    fn invalid_non_bpf_elf_magic_and_machine_are_rejected() {
        let sk = test_signing_key(0x88);
        let mut verifier =
            EbpfBundleVerifier::new().with_trusted_key("prod-key-1", sk.verifying_key());

        // Bad magic bytes.
        let mut bad_magic = build_minimal_elf64_bpf(&[0x95; 8]);
        bad_magic[0..4].copy_from_slice(b"NOPE");
        let bad_magic_bundle = sign_ebpf_bundle_for_test(
            1,
            5,
            8,
            true,
            1_700_000_000,
            1_800_000_000,
            "prod-key-1",
            &sk,
            bad_magic,
        );
        assert!(matches!(
            verifier.verify_and_accept(&bad_magic_bundle, &linux_6_8_caps(), 1_750_000_000),
            Err(EbpfBundleError::InvalidElfHeader(_))
        ));

        // Valid ELF64 magic, but x86_64 machine (62) instead of EM_BPF (247).
        let mut x86_elf = build_minimal_elf64_bpf(&[0x90; 8]);
        x86_elf[18..20].copy_from_slice(&62u16.to_le_bytes());
        let x86_bundle = sign_ebpf_bundle_for_test(
            2,
            5,
            8,
            true,
            1_700_000_000,
            1_800_000_000,
            "prod-key-1",
            &sk,
            x86_elf,
        );
        assert!(matches!(
            verifier.verify_and_accept(&x86_bundle, &linux_6_8_caps(), 1_750_000_000),
            Err(EbpfBundleError::InvalidElfHeader(_))
        ));

        // 65-byte fake ELF stub (64-byte header + 1 byte) must be rejected (M3-08 / L3-01).
        let mut stub_65 = vec![0u8; ELF64_HEADER_SIZE + 1];
        stub_65[0..4].copy_from_slice(&ELF_MAGIC);
        stub_65[4] = ELFCLASS64;
        stub_65[5] = ELFDATA2LSB;
        stub_65[16..18].copy_from_slice(&ET_REL.to_le_bytes());
        stub_65[18..20].copy_from_slice(&EM_BPF.to_le_bytes());
        assert!(matches!(
            validate_elf64_bpf_header(&stub_65),
            Err(EbpfBundleError::InvalidElfHeader(_))
        ));

        // 128-byte buffer with missing e_shoff/e_phoff (both 0) must be rejected.
        let mut zero_tables = vec![0u8; MIN_ELF64_BPF_BYTES];
        zero_tables[0..4].copy_from_slice(&ELF_MAGIC);
        zero_tables[4] = ELFCLASS64;
        zero_tables[5] = ELFDATA2LSB;
        zero_tables[16..18].copy_from_slice(&ET_REL.to_le_bytes());
        zero_tables[18..20].copy_from_slice(&EM_BPF.to_le_bytes());
        assert!(matches!(
            validate_elf64_bpf_header(&zero_tables),
            Err(EbpfBundleError::InvalidElfHeader(_))
        ));

        // Out-of-bounds e_shoff must be rejected.
        let mut oob_shoff = build_minimal_elf64_bpf(&[0x95; 8]);
        oob_shoff[40..48].copy_from_slice(&9999u64.to_le_bytes());
        assert!(matches!(
            validate_elf64_bpf_header(&oob_shoff),
            Err(EbpfBundleError::InvalidElfHeader(_))
        ));
    }

    #[test]
    fn mismatched_target_arch_is_rejected() {
        let sk = test_signing_key(0xAB);
        let elf = build_minimal_elf64_bpf(&[0x95; 16]);
        let wrong_arch = if canonical_arch(std::env::consts::ARCH) == "x86_64" {
            "aarch64"
        } else {
            "x86_64"
        };
        let bundle = sign_ebpf_bundle_for_test_with_arch(
            1,
            5,
            8,
            wrong_arch,
            true,
            1_700_000_000,
            1_800_000_000,
            "prod-key-1",
            &sk,
            elf,
        );

        let mut verifier =
            EbpfBundleVerifier::new().with_trusted_key("prod-key-1", sk.verifying_key());
        let err = verifier
            .verify_and_accept(&bundle, &linux_6_8_caps(), 1_750_000_000)
            .expect_err("mismatched target_arch must be rejected");
        assert!(matches!(err, EbpfBundleError::IncompatibleArch { .. }));
    }

    #[test]
    fn downgrade_and_replay_versions_are_rejected() {
        let sk = test_signing_key(0x99);
        let elf_v2 = build_minimal_elf64_bpf(&[0x02; 16]);
        let elf_v1 = build_minimal_elf64_bpf(&[0x01; 16]);
        let elf_v3 = build_minimal_elf64_bpf(&[0x03; 16]);

        let b_v2 = sign_ebpf_bundle_for_test(
            2,
            5,
            8,
            true,
            1_700_000_000,
            1_800_000_000,
            "prod-key-1",
            &sk,
            elf_v2,
        );
        let b_v1 = sign_ebpf_bundle_for_test(
            1,
            5,
            8,
            true,
            1_700_000_000,
            1_800_000_000,
            "prod-key-1",
            &sk,
            elf_v1,
        );
        let b_v3 = sign_ebpf_bundle_for_test(
            3,
            5,
            8,
            true,
            1_700_000_000,
            1_800_000_000,
            "prod-key-1",
            &sk,
            elf_v3,
        );

        let mut verifier =
            EbpfBundleVerifier::new().with_trusted_key("prod-key-1", sk.verifying_key());

        verifier
            .verify_and_accept(&b_v2, &linux_6_8_caps(), 1_750_000_000)
            .expect("v2 accepted");

        // Same version replay rejected.
        assert!(matches!(
            verifier.verify_and_accept(&b_v2, &linux_6_8_caps(), 1_750_000_001),
            Err(EbpfBundleError::DowngradeRejected {
                offered_version: 2,
                last_accepted_version: 2,
                ..
            })
        ));

        // Lower version downgrade rejected.
        assert!(matches!(
            verifier.verify_and_accept(&b_v1, &linux_6_8_caps(), 1_750_000_002),
            Err(EbpfBundleError::DowngradeRejected {
                offered_version: 1,
                last_accepted_version: 2,
                ..
            })
        ));

        // Strictly higher version accepted.
        let v3 = verifier
            .verify_and_accept(&b_v3, &linux_6_8_caps(), 1_750_000_003)
            .expect("v3 accepted");
        assert_eq!(v3.manifest.version, 3);
        assert_eq!(
            verifier.last_accepted_version("intermind_sock_connect"),
            Some(3)
        );
    }

    #[test]
    fn graceful_proc_net_fallback_when_kernel_lacks_btf_or_below_5_8() {
        let sk = test_signing_key(0xAA);
        let elf = build_minimal_elf64_bpf(&[0x95; 16]);
        let bundle = sign_ebpf_bundle_for_test(
            1,
            5,
            8,
            true,
            1_700_000_000,
            1_800_000_000,
            "prod-key-1",
            &sk,
            elf,
        );

        // Host lacks CO-RE BTF -> verifier rejects and loader selects ProcNetFallback.
        let no_btf_caps = EbpfKernelCapabilities::evaluate(true, Some("6.8.12"), true, false, true);
        let mut verifier_btf =
            EbpfBundleVerifier::new().with_trusted_key("prod-key-1", sk.verifying_key());
        assert!(matches!(
            verifier_btf.verify_and_accept(&bundle, &no_btf_caps, 1_750_000_000),
            Err(EbpfBundleError::IncompatibleKernel { .. })
        ));
        let mut pipeline_no_btf = EbpfLoaderPipeline::new(verifier_btf, no_btf_caps);
        match pipeline_no_btf.select_backend(Some(&bundle), 1_750_000_000) {
            EbpfBackendSelection::ProcNetFallback { reason } => {
                assert!(reason.contains("BTF"), "unexpected fallback reason: {reason}");
            }
            other => panic!("expected ProcNetFallback for missing BTF, got {other:?}"),
        }

        // Host kernel 5.4 (< 5.8) -> verifier rejects and loader selects ProcNetFallback.
        let old_kernel_caps =
            EbpfKernelCapabilities::evaluate(true, Some("5.4.0-174-generic"), true, true, true);
        let mut verifier_old =
            EbpfBundleVerifier::new().with_trusted_key("prod-key-1", sk.verifying_key());
        assert!(matches!(
            verifier_old.verify_and_accept(&bundle, &old_kernel_caps, 1_750_000_000),
            Err(EbpfBundleError::IncompatibleKernel { .. })
        ));
        let mut pipeline_old = EbpfLoaderPipeline::new(verifier_old, old_kernel_caps);
        match pipeline_old.select_backend(Some(&bundle), 1_750_000_000) {
            EbpfBackendSelection::ProcNetFallback { reason } => {
                assert!(reason.contains("5.8"), "unexpected fallback reason: {reason}");
            }
            other => panic!("expected ProcNetFallback for kernel < 5.8, got {other:?}"),
        }
    }

    #[test]
    fn oversized_elf_payload_exceeding_4mib_is_rejected() {
        let sk = test_signing_key(0xBC);
        let payload_len = DEFAULT_MAX_ELF_BYTES + 1 - ELF64_HEADER_SIZE - 64;
        let oversized_elf = build_minimal_elf64_bpf(&vec![0x95u8; payload_len]);
        assert_eq!(oversized_elf.len(), DEFAULT_MAX_ELF_BYTES + 1);

        let bundle = sign_ebpf_bundle_for_test(
            1,
            5,
            8,
            true,
            1_700_000_000,
            1_800_000_000,
            "prod-key-1",
            &sk,
            oversized_elf,
        );

        let mut verifier =
            EbpfBundleVerifier::new().with_trusted_key("prod-key-1", sk.verifying_key());
        let err = verifier
            .verify_and_accept(&bundle, &linux_6_8_caps(), 1_750_000_000)
            .expect_err("oversized ELF > 4 MiB must be rejected");
        assert_eq!(
            err,
            EbpfBundleError::ElfTooLarge {
                size_bytes: DEFAULT_MAX_ELF_BYTES + 1,
                max_bytes: DEFAULT_MAX_ELF_BYTES,
            }
        );
    }

    #[test]
    fn signature_verified_before_elf_size_digest_or_parse() {
        let trusted_sk = test_signing_key(0xCD);
        let rogue_sk = test_signing_key(0xCE);

        // Oversized garbage non-ELF payload paired with a forged/bad signature must fail
        // at Ed25519 signature verification before ELF size checking, hashing, or parsing.
        let garbage_oversized = vec![0xDEu8; DEFAULT_MAX_ELF_BYTES + 64];
        let mut forged = sign_ebpf_bundle_for_test(
            1,
            5,
            8,
            true,
            1_700_000_000,
            1_800_000_000,
            "prod-key-1",
            &trusted_sk,
            garbage_oversized,
        );
        // Flip a byte in the signature hex to break signature verification.
        let mut sig_bytes = hex::decode(&forged.signature_hex).unwrap();
        sig_bytes[0] ^= 0xFF;
        forged.signature_hex = hex::encode(sig_bytes);

        let mut verifier =
            EbpfBundleVerifier::new().with_trusted_key("prod-key-1", trusted_sk.verifying_key());
        let err = verifier
            .verify_and_accept(&forged, &linux_6_8_caps(), 1_750_000_000)
            .expect_err("bad signature must fail before ELF parsing or size check");
        assert!(matches!(
            err,
            EbpfBundleError::SignatureVerificationFailed { ref key_id } if key_id == "prod-key-1"
        ));

        // Untrusted signer key with malformed non-ELF bytes must fail at UntrustedSigner.
        let untrusted = sign_ebpf_bundle_for_test(
            2,
            5,
            8,
            true,
            1_700_000_000,
            1_800_000_000,
            "unknown-key",
            &rogue_sk,
            b"NOT_AN_ELF".to_vec(),
        );
        let err2 = verifier
            .verify_and_accept(&untrusted, &linux_6_8_caps(), 1_750_000_000)
            .expect_err("untrusted signer must fail before ELF parsing");
        assert!(matches!(
            err2,
            EbpfBundleError::UntrustedSigner { ref key_id } if key_id == "unknown-key"
        ));

        // Also ensure non-64-bit ELFCLASS32 header and zero-entry e_shnum are rejected.
        let mut elf32 = build_minimal_elf64_bpf(&[0x95; 8]);
        elf32[4] = 1; // ELFCLASS32
        assert!(matches!(
            validate_elf64_bpf_header(&elf32),
            Err(EbpfBundleError::InvalidElfHeader(_))
        ));

        let mut zero_shnum = build_minimal_elf64_bpf(&[0x95; 8]);
        zero_shnum[60..62].copy_from_slice(&0u16.to_le_bytes());
        assert!(matches!(
            validate_elf64_bpf_header(&zero_shnum),
            Err(EbpfBundleError::InvalidElfHeader(_))
        ));
    }
}
