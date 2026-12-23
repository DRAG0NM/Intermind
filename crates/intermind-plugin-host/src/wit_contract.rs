//! WIT contract parser and manifest validator for Intermind L1 WASM micro-plugins.
//!
//! Validates plugin manifests and compiled `wasmi` modules against
//! `contracts/wit/intermind-plugin.wit`, enforcing zero ambient authority
//! (no imports) and exact alignment with the three canonical L1 operations:
//! - `normalize_alert` (interface `alert-normalizer`)
//! - `score_anomaly` (interface `anomaly-scorer`)
//! - `redact_custom` (interface `custom-redactor`)

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::sandbox::{sha256_hex, CompiledPlugin};
use crate::trust::SignedPluginEnvelope;

/// Canonical WIT operations supported by the linear-memory JSON ABI.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WitOperation {
    NormalizeAlert,
    ScoreAnomaly,
    RedactCustom,
}

impl WitOperation {
    pub const ALL: [WitOperation; 3] = [
        WitOperation::NormalizeAlert,
        WitOperation::ScoreAnomaly,
        WitOperation::RedactCustom,
    ];

    /// Exported WASM function name for the linear-memory JSON ABI.
    pub fn export_name(self) -> &'static str {
        match self {
            WitOperation::NormalizeAlert => "normalize_alert",
            WitOperation::ScoreAnomaly => "score_anomaly",
            WitOperation::RedactCustom => "redact_custom",
        }
    }

    /// Corresponding WIT interface name in `intermind-plugin.wit`.
    pub fn interface_name(self) -> &'static str {
        match self {
            WitOperation::NormalizeAlert => "alert-normalizer",
            WitOperation::ScoreAnomaly => "anomaly-scorer",
            WitOperation::RedactCustom => "custom-redactor",
        }
    }

    /// Resolve a runtime export name (`normalize_alert`, `score_anomaly`, `redact_custom`).
    pub fn from_export_name(name: &str) -> Option<Self> {
        match name {
            "normalize_alert" => Some(WitOperation::NormalizeAlert),
            "score_anomaly" => Some(WitOperation::ScoreAnomaly),
            "redact_custom" => Some(WitOperation::RedactCustom),
            _ => None,
        }
    }

    /// Resolve a WIT interface name (`alert-normalizer`, `anomaly-scorer`, `custom-redactor`).
    pub fn from_interface_name(name: &str) -> Option<Self> {
        match name {
            "alert-normalizer" => Some(WitOperation::NormalizeAlert),
            "anomaly-scorer" => Some(WitOperation::ScoreAnomaly),
            "custom-redactor" => Some(WitOperation::RedactCustom),
            _ => None,
        }
    }
}

/// Parsed WIT interface summary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WitInterface {
    pub name: String,
    pub functions: Vec<String>,
}

/// Parsed WIT world summary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WitWorld {
    pub name: String,
    pub exports: Vec<String>,
    pub imports: Vec<String>,
}

/// Parsed representation of `contracts/wit/intermind-plugin.wit`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WitContract {
    pub package: String,
    pub interfaces: BTreeMap<String, WitInterface>,
    pub worlds: BTreeMap<String, WitWorld>,
}

/// Declarative manifest describing an L1 WASM micro-plugin artifact.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PluginManifest {
    pub name: String,
    pub version: String,
    pub wit_package: String,
    pub world: String,
    pub operations: Vec<String>,
    #[serde(default)]
    pub imports: Vec<String>,
    #[serde(default)]
    pub sha256: Option<String>,
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum WitContractError {
    #[error("failed to read WIT contract file `{path}`: {reason}")]
    Io { path: String, reason: String },
    #[error("WIT parse error: {0}")]
    Parse(String),
    #[error("manifest name must not be empty")]
    EmptyName,
    #[error("WIT package mismatch: manifest declares `{declared}`, contract defines `{expected}`")]
    PackageMismatch { declared: String, expected: String },
    #[error("manifest references unknown WIT world `{0}`")]
    UnknownWorld(String),
    #[error("disallowed import `{0}` declared (L1 micro-plugins must be capability-free)")]
    DisallowedImport(String),
    #[error("manifest must declare at least one operation")]
    EmptyOperations,
    #[error("duplicate operation `{0}` in manifest")]
    DuplicateOperation(String),
    #[error("unknown WIT operation `{0}` (expected normalize_alert, score_anomaly, or redact_custom)")]
    UnknownOperation(String),
    #[error("operation `{operation}` requires WIT interface `{interface}`, which is not exported by world `{world}`")]
    OperationNotInWorld {
        operation: String,
        interface: String,
        world: String,
    },
    #[error("invalid SHA-256 digest format in manifest: `{0}`")]
    InvalidDigest(String),
    #[error("compiled plugin `{plugin}` SHA-256 mismatch (expected={expected}, actual={actual})")]
    DigestMismatch {
        plugin: String,
        expected: String,
        actual: String,
    },
    #[error("compiled plugin `{plugin}` is missing required WASM export `{export}`")]
    MissingExport { plugin: String, export: String },
}

impl WitContract {
    /// Load and parse the repository's `contracts/wit/intermind-plugin.wit`.
    pub fn load_repo_contract() -> Result<Self, WitContractError> {
        let path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../contracts/wit/intermind-plugin.wit");
        Self::from_file(path)
    }

    /// Read and parse a `.wit` file from disk.
    pub fn from_file(path: impl AsRef<Path>) -> Result<Self, WitContractError> {
        let path_ref = path.as_ref();
        let source = std::fs::read_to_string(path_ref).map_err(|e| WitContractError::Io {
            path: path_ref.display().to_string(),
            reason: e.to_string(),
        })?;
        Self::parse(&source)
    }

    /// Parse a WIT package source containing `package`, `interface`, and `world` declarations.
    pub fn parse(source: &str) -> Result<Self, WitContractError> {
        let mut package: Option<String> = None;
        let mut interfaces: BTreeMap<String, WitInterface> = BTreeMap::new();
        let mut worlds: BTreeMap<String, WitWorld> = BTreeMap::new();

        enum Block {
            None,
            Interface(WitInterface),
            World(WitWorld),
        }

        let mut current = Block::None;
        let mut brace_depth: usize = 0;

        for raw_line in source.lines() {
            let line = strip_line_comment(raw_line).trim();
            if line.is_empty() {
                continue;
            }

            match &mut current {
                Block::None => {
                    if let Some(rest) = line.strip_prefix("package ") {
                        let pkg = rest
                            .trim()
                            .trim_end_matches(';')
                            .trim();
                        if pkg.is_empty() {
                            return Err(WitContractError::Parse(
                                "empty package declaration".to_string(),
                            ));
                        }
                        package = Some(pkg.to_string());
                    } else if let Some(rest) = line.strip_prefix("interface ") {
                        let name = parse_ident_before_brace(rest, "interface")?;
                        current = Block::Interface(WitInterface {
                            name,
                            functions: Vec::new(),
                        });
                        brace_depth = count_char(line, '{').saturating_sub(count_char(line, '}'));
                        if brace_depth == 0 {
                            if let Block::Interface(iface) =
                                std::mem::replace(&mut current, Block::None)
                            {
                                interfaces.insert(iface.name.clone(), iface);
                            }
                        }
                    } else if let Some(rest) = line.strip_prefix("world ") {
                        let name = parse_ident_before_brace(rest, "world")?;
                        current = Block::World(WitWorld {
                            name,
                            exports: Vec::new(),
                            imports: Vec::new(),
                        });
                        brace_depth = count_char(line, '{').saturating_sub(count_char(line, '}'));
                        if brace_depth == 0 {
                            if let Block::World(world) =
                                std::mem::replace(&mut current, Block::None)
                            {
                                worlds.insert(world.name.clone(), world);
                            }
                        }
                    }
                }
                Block::Interface(iface) => {
                    if brace_depth == 1 {
                        if let Some((func_name, after_colon)) = line.split_once(':') {
                            let fname = func_name.trim();
                            let rhs = after_colon.trim();
                            if rhs.starts_with("func(") || rhs.starts_with("func ") {
                                if !fname.is_empty() {
                                    iface.functions.push(fname.to_string());
                                }
                            }
                        }
                    }
                    brace_depth = brace_depth
                        .saturating_add(count_char(line, '{'))
                        .saturating_sub(count_char(line, '}'));
                    if brace_depth == 0 {
                        if let Block::Interface(done) = std::mem::replace(&mut current, Block::None)
                        {
                            interfaces.insert(done.name.clone(), done);
                        }
                    }
                }
                Block::World(world) => {
                    if brace_depth == 1 {
                        if let Some(rest) = line.strip_prefix("export ") {
                            let target = rest.trim().trim_end_matches(';').trim();
                            if !target.is_empty() {
                                world.exports.push(target.to_string());
                            }
                        } else if let Some(rest) = line.strip_prefix("import ") {
                            let target = rest.trim().trim_end_matches(';').trim();
                            if !target.is_empty() {
                                world.imports.push(target.to_string());
                            }
                        }
                    }
                    brace_depth = brace_depth
                        .saturating_add(count_char(line, '{'))
                        .saturating_sub(count_char(line, '}'));
                    if brace_depth == 0 {
                        if let Block::World(done) = std::mem::replace(&mut current, Block::None) {
                            worlds.insert(done.name.clone(), done);
                        }
                    }
                }
            }
        }

        if !matches!(current, Block::None) {
            return Err(WitContractError::Parse(
                "unterminated interface or world block".to_string(),
            ));
        }

        let package = package
            .ok_or_else(|| WitContractError::Parse("missing `package` declaration".to_string()))?;

        if interfaces.is_empty() {
            return Err(WitContractError::Parse(
                "no `interface` declarations found".to_string(),
            ));
        }
        if worlds.is_empty() {
            return Err(WitContractError::Parse(
                "no `world` declarations found".to_string(),
            ));
        }

        Ok(Self {
            package,
            interfaces,
            worlds,
        })
    }

    /// Return the canonical `WitOperation`s exported by the named world.
    pub fn world_operations(&self, world_name: &str) -> Result<Vec<WitOperation>, WitContractError> {
        let world = self
            .worlds
            .get(world_name)
            .ok_or_else(|| WitContractError::UnknownWorld(world_name.to_string()))?;
        let mut ops = Vec::new();
        for export in &world.exports {
            if let Some(op) = WitOperation::from_interface_name(export) {
                ops.push(op);
            }
        }
        Ok(ops)
    }

    /// Validate a plugin manifest against this parsed WIT contract.
    pub fn validate_manifest(
        &self,
        manifest: &PluginManifest,
    ) -> Result<Vec<WitOperation>, WitContractError> {
        if manifest.name.trim().is_empty() {
            return Err(WitContractError::EmptyName);
        }
        if manifest.wit_package != self.package {
            return Err(WitContractError::PackageMismatch {
                declared: manifest.wit_package.clone(),
                expected: self.package.clone(),
            });
        }
        if let Some(imp) = manifest.imports.first() {
            return Err(WitContractError::DisallowedImport(imp.clone()));
        }
        let world = self
            .worlds
            .get(&manifest.world)
            .ok_or_else(|| WitContractError::UnknownWorld(manifest.world.clone()))?;
        if let Some(imp) = world.imports.first() {
            return Err(WitContractError::DisallowedImport(imp.clone()));
        }
        if manifest.operations.is_empty() {
            return Err(WitContractError::EmptyOperations);
        }
        if let Some(ref digest_raw) = manifest.sha256 {
            let digest = digest_raw.trim();
            if digest.len() != 64 || !digest.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(WitContractError::InvalidDigest(digest_raw.clone()));
            }
        }

        let mut seen = BTreeSet::new();
        let mut validated = Vec::with_capacity(manifest.operations.len());
        for raw_op in &manifest.operations {
            if !seen.insert(raw_op.as_str()) {
                return Err(WitContractError::DuplicateOperation(raw_op.clone()));
            }
            let op = WitOperation::from_export_name(raw_op)
                .ok_or_else(|| WitContractError::UnknownOperation(raw_op.clone()))?;
            let iface = op.interface_name();
            if !self.interfaces.contains_key(iface)
                || !world.exports.iter().any(|e| e == iface)
            {
                return Err(WitContractError::OperationNotInWorld {
                    operation: raw_op.clone(),
                    interface: iface.to_string(),
                    world: manifest.world.clone(),
                });
            }
            validated.push(op);
        }

        Ok(validated)
    }

    /// Validate both manifest declarations and the compiled WASM module's exports and digest.
    pub fn validate_compiled_plugin(
        &self,
        plugin: &CompiledPlugin,
        manifest: &PluginManifest,
    ) -> Result<Vec<WitOperation>, WitContractError> {
        let ops = self.validate_manifest(manifest)?;

        if let Some(ref expected_raw) = manifest.sha256 {
            let expected = expected_raw.trim().to_ascii_lowercase();
            let actual = plugin.sha256_hex();
            if actual != expected {
                return Err(WitContractError::DigestMismatch {
                    plugin: plugin.name().to_string(),
                    expected,
                    actual: actual.to_string(),
                });
            }
        }

        let exports: BTreeSet<String> = plugin.exports().into_iter().collect();
        for required in ["memory", "alloc"] {
            if !exports.contains(required) {
                return Err(WitContractError::MissingExport {
                    plugin: plugin.name().to_string(),
                    export: required.to_string(),
                });
            }
        }
        for op in &ops {
            let name = op.export_name();
            if !exports.contains(name) {
                return Err(WitContractError::MissingExport {
                    plugin: plugin.name().to_string(),
                    export: name.to_string(),
                });
            }
        }

        Ok(ops)
    }

    /// Validate a `SignedPluginEnvelope`'s manifest and payload SHA-256 consistency against
    /// this parsed WIT contract prior to compilation.
    pub fn validate_envelope_manifest(
        &self,
        envelope: &SignedPluginEnvelope,
    ) -> Result<Vec<WitOperation>, WitContractError> {
        let ops = self.validate_manifest(&envelope.manifest)?;
        let expected = envelope.sha256_hex.trim().to_ascii_lowercase();
        if expected.len() != 64 || !expected.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(WitContractError::InvalidDigest(envelope.sha256_hex.clone()));
        }
        let actual = sha256_hex(&envelope.wasm_bytes);
        if actual != expected {
            return Err(WitContractError::DigestMismatch {
                plugin: envelope.manifest.name.clone(),
                expected,
                actual,
            });
        }
        Ok(ops)
    }
}

fn strip_line_comment(line: &str) -> &str {
    match line.find("//") {
        Some(idx) => &line[..idx],
        None => line,
    }
}

fn count_char(s: &str, ch: char) -> usize {
    s.chars().filter(|&c| c == ch).count()
}

fn parse_ident_before_brace(rest: &str, kind: &str) -> Result<String, WitContractError> {
    let trimmed = rest.trim();
    let ident = trimmed
        .split(|c: char| c.is_whitespace() || c == '{')
        .next()
        .unwrap_or("")
        .trim();
    if ident.is_empty() {
        return Err(WitContractError::Parse(format!(
            "missing identifier for `{kind}` declaration"
        )));
    }
    Ok(ident.to_string())
}
