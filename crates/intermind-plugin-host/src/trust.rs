//! Trust policy, signed plugin envelope verification, and atomic runtime metrics
//! for Intermind L1 WASM micro-plugins.
//!
//! Security invariants:
//! - `SignedPluginEnvelope` binds a `PluginManifest` and raw WASM/WAT bytes to a SHA-256 digest
//!   and an RFC 2104 HMAC-SHA256 authentication tag computed over canonical length-prefixed fields.
//! - `PluginTrustPolicy` enforces explicit HMAC key lookup, optional SHA-256 allow-list pinning,
//!   and an overriding `revoked_digests` deny-list (revocation always wins).
//! - All digest and HMAC comparisons use constant-time equality.
//! - `PluginHostMetrics` tracks `invocations_total`, `denied_total`, `fuel_consumed_total`,
//!   and `last_exec_us` with lock-free atomics.

use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;

use crate::sandbox::{constant_time_eq, sha256_hex, PluginError};
use crate::wit_contract::PluginManifest;

type HmacSha256 = Hmac<Sha256>;

const ENVELOPE_DOMAIN_TAG: &[u8] = b"intermind.plugin.envelope.v1";

/// Signed distribution envelope binding a plugin's WIT manifest and WASM/WAT bytes
/// with SHA-256 digest pinning and an HMAC-SHA256 signature.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedPluginEnvelope {
    pub manifest: PluginManifest,
    pub wasm_bytes: Vec<u8>,
    pub sha256_hex: String,
    pub key_id: String,
    pub hmac_sha256_hex: String,
}

impl SignedPluginEnvelope {
    /// Construct and sign an envelope with HMAC-SHA256 using `key_id` and `hmac_secret`.
    ///
    /// Populates `manifest.sha256` with the computed digest if it was `None`.
    pub fn sign(
        mut manifest: PluginManifest,
        wasm_bytes: Vec<u8>,
        key_id: impl Into<String>,
        hmac_secret: &[u8],
    ) -> Self {
        let digest = sha256_hex(&wasm_bytes);
        if manifest.sha256.is_none() {
            manifest.sha256 = Some(digest.clone());
        }
        let key_id = key_id.into();
        let hmac_sha256_hex =
            compute_envelope_hmac_sha256_hex(&manifest, &digest, &key_id, hmac_secret);
        Self {
            manifest,
            wasm_bytes,
            sha256_hex: digest,
            key_id,
            hmac_sha256_hex,
        }
    }
}

/// Trust policy governing plugin admission: HMAC-SHA256 signing keys, SHA-256 digest allow-list,
/// and an overriding `revoked_digests` deny-list.
#[derive(Debug, Clone)]
pub struct PluginTrustPolicy {
    hmac_keys: HashMap<String, Vec<u8>>,
    allowed_digests: HashSet<String>,
    revoked_digests: HashSet<String>,
    require_hmac_signature: bool,
}

impl Default for PluginTrustPolicy {
    fn default() -> Self {
        Self::new()
    }
}

impl PluginTrustPolicy {
    /// Create a new trust policy requiring HMAC-SHA256 signatures by default.
    pub fn new() -> Self {
        Self {
            hmac_keys: HashMap::new(),
            allowed_digests: HashSet::new(),
            revoked_digests: HashSet::new(),
            require_hmac_signature: true,
        }
    }

    /// Builder method registering a trusted HMAC-SHA256 secret under `key_id`.
    pub fn with_hmac_key(mut self, key_id: impl Into<String>, secret: impl Into<Vec<u8>>) -> Self {
        self.add_hmac_key(key_id, secret);
        self
    }

    /// Register or replace a trusted HMAC-SHA256 secret.
    pub fn add_hmac_key(&mut self, key_id: impl Into<String>, secret: impl Into<Vec<u8>>) {
        self.hmac_keys.insert(key_id.into(), secret.into());
    }

    /// Builder method adding a pinned SHA-256 hex digest to the allow-list.
    pub fn with_allowed_digest(mut self, digest_hex: impl AsRef<str>) -> Self {
        self.allow_digest(digest_hex);
        self
    }

    /// Pin a SHA-256 hex digest in the allow-list.
    ///
    /// When the allow-list is non-empty, only plugins matching an allow-listed digest are admitted.
    pub fn allow_digest(&mut self, digest_hex: impl AsRef<str>) {
        self.allowed_digests
            .insert(digest_hex.as_ref().trim().to_ascii_lowercase());
    }

    /// Builder method adding a SHA-256 hex digest to the revocation deny-list.
    pub fn with_revoked_digest(mut self, digest_hex: impl AsRef<str>) -> Self {
        self.revoke_digest(digest_hex);
        self
    }

    /// Revoke a SHA-256 hex digest (always rejected even if validly signed or allow-listed).
    pub fn revoke_digest(&mut self, digest_hex: impl AsRef<str>) {
        self.revoked_digests
            .insert(digest_hex.as_ref().trim().to_ascii_lowercase());
    }

    /// Configure whether `verify_envelope` requires a valid HMAC-SHA256 signature.
    pub fn with_require_hmac_signature(mut self, require: bool) -> Self {
        self.require_hmac_signature = require;
        self
    }

    /// Returns `true` if `digest_hex` is present in `revoked_digests`.
    pub fn is_revoked(&self, digest_hex: &str) -> bool {
        self.revoked_digests
            .contains(&digest_hex.trim().to_ascii_lowercase())
    }

    /// Returns `true` if `digest_hex` passes revocation and allow-list checks.
    pub fn is_digest_permitted(&self, digest_hex: &str) -> bool {
        let norm = digest_hex.trim().to_ascii_lowercase();
        if self.revoked_digests.contains(&norm) {
            return false;
        }
        self.allowed_digests.is_empty() || self.allowed_digests.contains(&norm)
    }

    /// Validate an already-computed SHA-256 digest against the revocation and allow-list policy.
    pub fn verify_digest(
        &self,
        plugin_name: &str,
        actual_sha256_hex: &str,
    ) -> Result<(), PluginError> {
        let norm = validate_hex_64(actual_sha256_hex)?;
        if self.revoked_digests.contains(&norm) {
            return Err(PluginError::RevokedPlugin {
                plugin: plugin_name.to_string(),
                digest: norm,
            });
        }
        if !self.allowed_digests.is_empty() && !self.allowed_digests.contains(&norm) {
            return Err(PluginError::UntrustedDigest {
                plugin: plugin_name.to_string(),
                digest: norm,
            });
        }
        Ok(())
    }

    /// Verify a `SignedPluginEnvelope`'s SHA-256 digest pinning, revocation/allow-list policy,
    /// and HMAC-SHA256 authentication tag. Returns the verified lowercase SHA-256 hex digest.
    pub fn verify_envelope(&self, envelope: &SignedPluginEnvelope) -> Result<String, PluginError> {
        let plugin_name = &envelope.manifest.name;
        if envelope.wasm_bytes.len() > crate::sandbox::MAX_MODULE_BYTES {
            return Err(PluginError::ModuleTooLarge {
                name: plugin_name.clone(),
                size_bytes: envelope.wasm_bytes.len(),
                max_bytes: crate::sandbox::MAX_MODULE_BYTES,
            });
        }
        let actual_digest = sha256_hex(&envelope.wasm_bytes);

        let expected_env_digest = validate_hex_64(&envelope.sha256_hex)?;
        if !constant_time_eq(actual_digest.as_bytes(), expected_env_digest.as_bytes()) {
            return Err(PluginError::DigestMismatch {
                plugin: plugin_name.clone(),
                expected: expected_env_digest,
                actual: actual_digest,
            });
        }

        if let Some(ref manifest_digest_raw) = envelope.manifest.sha256 {
            let expected_manifest_digest = validate_hex_64(manifest_digest_raw)?;
            if !constant_time_eq(
                actual_digest.as_bytes(),
                expected_manifest_digest.as_bytes(),
            ) {
                return Err(PluginError::DigestMismatch {
                    plugin: plugin_name.clone(),
                    expected: expected_manifest_digest,
                    actual: actual_digest,
                });
            }
        }

        self.verify_digest(plugin_name, &actual_digest)?;

        if self.require_hmac_signature {
            let secret = self.hmac_keys.get(&envelope.key_id).ok_or_else(|| {
                PluginError::UntrustedSigner {
                    key_id: envelope.key_id.clone(),
                }
            })?;

            if secret.is_empty() {
                return Err(PluginError::UntrustedSigner {
                    key_id: envelope.key_id.clone(),
                });
            }

            let provided_hmac = validate_hex_64(&envelope.hmac_sha256_hex).map_err(|_| {
                PluginError::SignatureInvalid {
                    plugin: plugin_name.clone(),
                    key_id: envelope.key_id.clone(),
                }
            })?;

            let expected_hmac = compute_envelope_hmac_sha256_hex(
                &envelope.manifest,
                &actual_digest,
                &envelope.key_id,
                secret,
            );

            if !constant_time_eq(provided_hmac.as_bytes(), expected_hmac.as_bytes()) {
                return Err(PluginError::SignatureInvalid {
                    plugin: plugin_name.clone(),
                    key_id: envelope.key_id.clone(),
                });
            }
        }

        Ok(actual_digest)
    }
}

/// Lock-free atomic runtime telemetry counters for `PluginHost`.
#[derive(Debug, Default)]
pub struct PluginHostMetrics {
    invocations_total: AtomicU64,
    denied_total: AtomicU64,
    fuel_consumed_total: AtomicU64,
    last_exec_us: AtomicU64,
}

/// Serializable point-in-time snapshot of `PluginHostMetrics`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct PluginMetricsSnapshot {
    pub invocations_total: u64,
    pub denied_total: u64,
    pub fuel_consumed_total: u64,
    pub last_exec_us: u64,
}

impl PluginHostMetrics {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn record_invocation(&self, fuel_consumed: u64, exec_duration: Duration) {
        self.invocations_total.fetch_add(1, Ordering::Relaxed);
        self.fuel_consumed_total
            .fetch_add(fuel_consumed, Ordering::Relaxed);
        let us = exec_duration.as_micros().min(u64::MAX as u128) as u64;
        self.last_exec_us.store(us, Ordering::Relaxed);
    }

    pub fn record_denial(&self) {
        self.denied_total.fetch_add(1, Ordering::Relaxed);
    }

    pub fn invocations_total(&self) -> u64 {
        self.invocations_total.load(Ordering::Relaxed)
    }

    pub fn denied_total(&self) -> u64 {
        self.denied_total.load(Ordering::Relaxed)
    }

    pub fn fuel_consumed_total(&self) -> u64 {
        self.fuel_consumed_total.load(Ordering::Relaxed)
    }

    pub fn last_exec_us(&self) -> u64 {
        self.last_exec_us.load(Ordering::Relaxed)
    }

    pub fn snapshot(&self) -> PluginMetricsSnapshot {
        PluginMetricsSnapshot {
            invocations_total: self.invocations_total(),
            denied_total: self.denied_total(),
            fuel_consumed_total: self.fuel_consumed_total(),
            last_exec_us: self.last_exec_us(),
        }
    }
}

/// Compute canonical RFC 2104 HMAC-SHA256 hex tag for a plugin envelope.
pub fn compute_envelope_hmac_sha256_hex(
    manifest: &PluginManifest,
    sha256_hex_digest: &str,
    key_id: &str,
    hmac_secret: &[u8],
) -> String {
    let mut mac =
        HmacSha256::new_from_slice(hmac_secret).expect("HMAC-SHA256 accepts keys of any length");
    update_lp(&mut mac, ENVELOPE_DOMAIN_TAG);
    update_lp(&mut mac, key_id.as_bytes());
    update_lp(&mut mac, manifest.name.as_bytes());
    update_lp(&mut mac, manifest.version.as_bytes());
    update_lp(&mut mac, manifest.wit_package.as_bytes());
    update_lp(&mut mac, manifest.world.as_bytes());

    mac.update(&(manifest.operations.len() as u32).to_le_bytes());
    for op in &manifest.operations {
        update_lp(&mut mac, op.as_bytes());
    }

    mac.update(&(manifest.imports.len() as u32).to_le_bytes());
    for imp in &manifest.imports {
        update_lp(&mut mac, imp.as_bytes());
    }

    let norm_digest = sha256_hex_digest.trim().to_ascii_lowercase();
    update_lp(&mut mac, norm_digest.as_bytes());

    hex::encode(mac.finalize().into_bytes())
}

fn update_lp(mac: &mut HmacSha256, field: &[u8]) {
    mac.update(&(field.len() as u32).to_le_bytes());
    mac.update(field);
}

fn validate_hex_64(raw: &str) -> Result<String, PluginError> {
    let norm = raw.trim().to_ascii_lowercase();
    if norm.len() != 64 || !norm.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(PluginError::InvalidDigest(raw.to_string()));
    }
    Ok(norm)
}
