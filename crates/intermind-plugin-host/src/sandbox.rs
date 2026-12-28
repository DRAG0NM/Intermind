//! Capability-isolated `wasmi` interpreter sandbox for L1 micro-plugins.
//!
//! Security invariants:
//! - Pure-Rust WebAssembly interpreter (no Cranelift/JIT miscompilation surface).
//! - Zero WASI ambient authority (no filesystem, no network, no environment variables, no clocks).
//! - Any WASM module declaring imports is rejected at load time.
//! - Module byte size is capped (`MAX_MODULE_BYTES = 512 KiB`) before parsing/compilation.
//! - Optional SHA-256 artifact digest verification before compiling/loading bytes.
//! - Deterministic single-threaded execution (`wasm_memory64(false)`).
//! - Explicit per-call fuel budget prevents runaway / infinite loops.
//! - Explicit `StoreLimitsBuilder` linear memory, table, and instance caps bound resource usage.
//! - Fresh `Store` per invocation prevents cross-call state leakage.

use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;
use wasmi::core::{TrapCode, UntypedVal};
use wasmi::{
    Config, Engine, Linker, Module, StackLimits, Store, StoreLimits, StoreLimitsBuilder,
    WasmParams, WasmResults,
};

use crate::trust::{
    PluginHostMetrics, PluginMetricsSnapshot, PluginTrustPolicy, SignedPluginEnvelope,
};
use crate::wit_contract::{WitContract, WitOperation};

pub const DEFAULT_FUEL_BUDGET: u64 = 1_000_000;
pub const DEFAULT_MAX_MEMORY_BYTES: usize = 4 * 1024 * 1024; // 4 MiB
pub const DEFAULT_MAX_OUTPUT_BYTES: usize = 256 * 1024; // 256 KiB
pub const DEFAULT_MAX_TABLE_ELEMENTS: u32 = 1_024;
pub const DEFAULT_MAX_WASM_STACK_BYTES: usize = 256 * 1024; // 256 KiB
pub const MAX_MODULE_BYTES: usize = 512 * 1024; // 512 KiB

fn default_max_output_bytes() -> usize {
    DEFAULT_MAX_OUTPUT_BYTES
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SandboxLimits {
    pub fuel_budget: u64,
    pub max_memory_bytes: usize,
    #[serde(default = "default_max_output_bytes")]
    pub max_output_bytes: usize,
    pub max_table_elements: u32,
    pub max_wasm_stack_bytes: usize,
    pub max_module_bytes: usize,
    pub max_instances: usize,
    pub max_memories: usize,
    pub max_tables: usize,
}

impl Default for SandboxLimits {
    fn default() -> Self {
        Self {
            fuel_budget: DEFAULT_FUEL_BUDGET,
            max_memory_bytes: DEFAULT_MAX_MEMORY_BYTES,
            max_output_bytes: DEFAULT_MAX_OUTPUT_BYTES,
            max_table_elements: DEFAULT_MAX_TABLE_ELEMENTS,
            max_wasm_stack_bytes: DEFAULT_MAX_WASM_STACK_BYTES,
            max_module_bytes: MAX_MODULE_BYTES,
            max_instances: 1,
            max_memories: 1,
            max_tables: 1,
        }
    }
}

#[derive(Debug, Error)]
pub enum PluginError {
    #[error("failed to initialize wasmi engine: {0}")]
    EngineInit(String),
    #[error("plugin `{name}` size {size_bytes} bytes exceeds maximum {max_bytes} bytes")]
    ModuleTooLarge {
        name: String,
        size_bytes: usize,
        max_bytes: usize,
    },
    #[error("plugin `{plugin}` SHA-256 digest mismatch (expected={expected}, actual={actual})")]
    DigestMismatch {
        plugin: String,
        expected: String,
        actual: String,
    },
    #[error("invalid SHA-256 digest format: {0}")]
    InvalidDigest(String),
    #[error("plugin `{plugin}` rejected: SHA-256 digest `{digest}` is revoked")]
    RevokedPlugin { plugin: String, digest: String },
    #[error("plugin `{plugin}` rejected: SHA-256 digest `{digest}` is not in trust allow-list")]
    UntrustedDigest { plugin: String, digest: String },
    #[error("plugin rejected: untrusted HMAC signer key_id `{key_id}`")]
    UntrustedSigner { key_id: String },
    #[error("plugin `{plugin}` rejected: invalid HMAC-SHA256 signature for signer `{key_id}`")]
    SignatureInvalid { plugin: String, key_id: String },
    #[error("signed plugin verification requires a configured PluginTrustPolicy")]
    TrustPolicyRequired,
    #[error("plugin `{plugin}` rejected: strict trust policy requires a verified SignedPluginEnvelope")]
    UnsignedPluginRejected { plugin: String },
    #[error("WIT contract validation failed: {0}")]
    ContractViolation(String),
    #[error("failed to compile plugin module `{name}`: {reason}")]
    Compile { name: String, reason: String },
    #[error("plugin `{plugin}` rejected: disallowed import `{module}::{name}` (zero ambient authority enforced)")]
    DisallowedImport {
        plugin: String,
        module: String,
        name: String,
    },
    #[error("plugin instantiation failed: {0}")]
    Instantiate(String),
    #[error("plugin export `{0}` not found or signature mismatch")]
    MissingExport(String),
    #[error("plugin fuel exhausted (budget={fuel_budget})")]
    FuelExhausted { fuel_budget: u64 },
    #[error("plugin linear memory limit exceeded (limit={limit_bytes} bytes, requested={requested_bytes} bytes)")]
    MemoryLimitExceeded {
        limit_bytes: usize,
        requested_bytes: usize,
    },
    #[error("plugin output payload size {requested_bytes} bytes exceeds maximum {limit_bytes} bytes")]
    OutputTooLarge {
        limit_bytes: usize,
        requested_bytes: usize,
    },
    #[error("plugin linear memory ABI bounds violation: {0}")]
    MemoryBoundsViolation(String),
    #[error("plugin returned invalid UTF-8 output: {0}")]
    InvalidOutput(String),
    #[error("plugin execution trapped: {0}")]
    Execution(String),
}

#[derive(Debug, Clone)]
pub struct PluginExecutionResult<T> {
    pub output: T,
    pub fuel_consumed: u64,
    pub fuel_remaining: u64,
    pub instantiation_time: Duration,
    pub execution_time: Duration,
    pub total_time: Duration,
}

/// Pre-compiled, import-free WASM module validated for capability-free execution.
#[derive(Clone)]
pub struct CompiledPlugin {
    name: String,
    sha256_hex: String,
    module: Module,
}

impl CompiledPlugin {
    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn sha256_hex(&self) -> &str {
        &self.sha256_hex
    }

    pub fn exports(&self) -> Vec<String> {
        self.module
            .exports()
            .map(|export| export.name().to_string())
            .collect()
    }
}

/// Capability-isolated `wasmi` host for executing pure L1 micro-plugins.
pub struct PluginHost {
    engine: Engine,
    linker: Linker<StoreLimits>,
    limits: SandboxLimits,
    trust_policy: Option<PluginTrustPolicy>,
    require_signed: bool,
    metrics: PluginHostMetrics,
}

impl PluginHost {
    pub fn new(limits: SandboxLimits) -> Result<Self, PluginError> {
        if limits.max_wasm_stack_bytes == 0 {
            return Err(PluginError::EngineInit(
                "max_wasm_stack_bytes must be greater than 0".to_string(),
            ));
        }

        let slot_bytes = std::mem::size_of::<UntypedVal>().max(1);
        let maximum_value_stack_height = (limits.max_wasm_stack_bytes / slot_bytes).max(16);
        let initial_value_stack_height = maximum_value_stack_height.min(1024 / slot_bytes);
        let maximum_recursion_depth = (limits.max_wasm_stack_bytes / 256).clamp(8, 1024);
        let stack_limits = StackLimits::new(
            initial_value_stack_height,
            maximum_value_stack_height,
            maximum_recursion_depth,
        )
        .map_err(|e| PluginError::EngineInit(e.to_string()))?;

        let mut config = Config::default();
        config.consume_fuel(true);
        config.wasm_memory64(false);
        config.set_stack_limits(stack_limits);

        let engine = Engine::new(&config);
        // Empty linker: zero host functions, zero WASI, zero filesystem/network/env access.
        let linker = Linker::new(&engine);

        Ok(Self {
            engine,
            linker,
            limits,
            trust_policy: None,
            require_signed: false,
            metrics: PluginHostMetrics::new(),
        })
    }

    pub fn with_trust_policy(
        limits: SandboxLimits,
        trust_policy: PluginTrustPolicy,
    ) -> Result<Self, PluginError> {
        let mut host = Self::new(limits)?;
        host.trust_policy = Some(trust_policy);
        host.require_signed = true;
        Ok(host)
    }

    /// Construct a strict `PluginHost` with default sandbox limits that enforces
    /// `PluginTrustPolicy` and rejects all unsigned `compile_bytes` / `invoke_json` paths.
    pub fn new_strict(trust_policy: PluginTrustPolicy) -> Result<Self, PluginError> {
        Self::with_trust_policy(SandboxLimits::default(), trust_policy)
    }

    pub fn default_sandbox() -> Result<Self, PluginError> {
        Self::new(SandboxLimits::default())
    }

    pub fn limits(&self) -> &SandboxLimits {
        &self.limits
    }

    pub fn trust_policy(&self) -> Option<&PluginTrustPolicy> {
        self.trust_policy.as_ref()
    }

    pub fn require_signed(&self) -> bool {
        self.require_signed
    }

    pub fn set_trust_policy(&mut self, trust_policy: PluginTrustPolicy) {
        self.trust_policy = Some(trust_policy);
        self.require_signed = true;
    }

    pub fn metrics(&self) -> &PluginHostMetrics {
        &self.metrics
    }

    pub fn metrics_snapshot(&self) -> PluginMetricsSnapshot {
        self.metrics.snapshot()
    }

    /// Compile and validate a WebAssembly Text (`.wat`) micro-plugin.
    pub fn compile_wat(
        &self,
        name: impl Into<String>,
        wat_source: &str,
    ) -> Result<CompiledPlugin, PluginError> {
        self.compile_bytes(name, wat_source.as_bytes())
    }

    /// Compile and validate raw WASM binary (or WAT) bytes into a sandboxed module.
    pub fn compile_bytes(
        &self,
        name: impl Into<String>,
        bytes: &[u8],
    ) -> Result<CompiledPlugin, PluginError> {
        self.compile_bytes_with_digest(name, bytes, None)
    }

    /// Compile and validate raw WASM binary (or WAT) bytes, enforcing `max_module_bytes`,
    /// optional SHA-256 hex digest pinning, and configured `PluginTrustPolicy` allow/deny rules.
    ///
    /// Fails closed with `PluginError::UnsignedPluginRejected` when `require_signed` is enabled
    /// (i.e. hosts created via `with_trust_policy` or `new_strict`).
    pub fn compile_bytes_with_digest(
        &self,
        name: impl Into<String>,
        bytes: &[u8],
        expected_sha256_hex: Option<&str>,
    ) -> Result<CompiledPlugin, PluginError> {
        let plugin_name = name.into();
        if self.require_signed {
            self.metrics.record_denial();
            return Err(PluginError::UnsignedPluginRejected {
                plugin: plugin_name,
            });
        }
        self.compile_bytes_internal(plugin_name, bytes, expected_sha256_hex)
    }

    fn compile_bytes_internal(
        &self,
        plugin_name: String,
        bytes: &[u8],
        expected_sha256_hex: Option<&str>,
    ) -> Result<CompiledPlugin, PluginError> {

        if bytes.len() > self.limits.max_module_bytes {
            self.metrics.record_denial();
            return Err(PluginError::ModuleTooLarge {
                name: plugin_name,
                size_bytes: bytes.len(),
                max_bytes: self.limits.max_module_bytes,
            });
        }

        let actual_digest = sha256_hex(bytes);
        if let Some(expected_raw) = expected_sha256_hex {
            let expected = expected_raw.trim().to_ascii_lowercase();
            if expected.len() != 64 || !expected.bytes().all(|b| b.is_ascii_hexdigit()) {
                self.metrics.record_denial();
                return Err(PluginError::InvalidDigest(expected_raw.to_string()));
            }
            if !constant_time_eq(actual_digest.as_bytes(), expected.as_bytes()) {
                self.metrics.record_denial();
                return Err(PluginError::DigestMismatch {
                    plugin: plugin_name,
                    expected,
                    actual: actual_digest,
                });
            }
        }

        if let Some(ref policy) = self.trust_policy {
            if let Err(err) = policy.verify_digest(&plugin_name, &actual_digest) {
                self.metrics.record_denial();
                return Err(err);
            }
        }

        let module = Module::new(&self.engine, bytes).map_err(|e| {
            self.metrics.record_denial();
            PluginError::Compile {
                name: plugin_name.clone(),
                reason: e.to_string(),
            }
        })?;

        if let Some(import) = module.imports().next() {
            self.metrics.record_denial();
            return Err(PluginError::DisallowedImport {
                plugin: plugin_name,
                module: import.module().to_string(),
                name: import.name().to_string(),
            });
        }

        Ok(CompiledPlugin {
            name: plugin_name,
            sha256_hex: actual_digest,
            module,
        })
    }

    /// Verify a `SignedPluginEnvelope` against this host's configured `PluginTrustPolicy`
    /// (and optional `WitContract`), then compile and validate the WASM module.
    pub fn compile_signed_envelope(
        &self,
        envelope: &SignedPluginEnvelope,
        contract: Option<&WitContract>,
    ) -> Result<CompiledPlugin, PluginError> {
        let Some(ref policy) = self.trust_policy else {
            self.metrics.record_denial();
            return Err(PluginError::TrustPolicyRequired);
        };
        self.compile_signed_envelope_with_policy(envelope, policy, contract)
    }

    /// Verify a `SignedPluginEnvelope` against an explicit `PluginTrustPolicy` and optional
    /// `WitContract`, then compile and validate the WASM module.
    pub fn compile_signed_envelope_with_policy(
        &self,
        envelope: &SignedPluginEnvelope,
        policy: &PluginTrustPolicy,
        contract: Option<&WitContract>,
    ) -> Result<CompiledPlugin, PluginError> {
        let verified_digest = match policy.verify_envelope(envelope) {
            Ok(d) => d,
            Err(err) => {
                self.metrics.record_denial();
                return Err(err);
            }
        };

        let compiled = self.compile_bytes_internal(
            envelope.manifest.name.clone(),
            &envelope.wasm_bytes,
            Some(&verified_digest),
        )?;

        if let Some(wit_contract) = contract {
            if let Err(err) = wit_contract.validate_compiled_plugin(&compiled, &envelope.manifest) {
                self.metrics.record_denial();
                return Err(PluginError::ContractViolation(err.to_string()));
            }
        }

        Ok(compiled)
    }

    /// Instantiate `plugin` inside a fresh per-call `Store` and invoke a typed exported function.
    pub fn call_typed<Params, Results>(
        &self,
        plugin: &CompiledPlugin,
        export_name: &str,
        params: Params,
    ) -> Result<PluginExecutionResult<Results>, PluginError>
    where
        Params: WasmParams,
        Results: WasmResults,
    {
        let total_start = Instant::now();
        let inst_start = Instant::now();

        let store_limits = StoreLimitsBuilder::new()
            .memory_size(self.limits.max_memory_bytes)
            .table_elements(self.limits.max_table_elements as usize)
            .instances(self.limits.max_instances)
            .memories(self.limits.max_memories)
            .tables(self.limits.max_tables)
            .trap_on_grow_failure(false)
            .build();

        let mut store = Store::new(&self.engine, store_limits);
        store.limiter(|state| state);
        store
            .set_fuel(self.limits.fuel_budget)
            .map_err(|e| PluginError::Instantiate(e.to_string()))?;

        let instance_pre = self
            .linker
            .instantiate(&mut store, &plugin.module)
            .map_err(|e| PluginError::Instantiate(e.to_string()))?;
        let instance = instance_pre.start(&mut store).map_err(|e| {
            self.metrics.record_denial();
            if e.as_trap_code() == Some(TrapCode::OutOfFuel) {
                return PluginError::FuelExhausted {
                    fuel_budget: self.limits.fuel_budget,
                };
            }
            PluginError::Instantiate(e.to_string())
        })?;

        let instantiation_time = inst_start.elapsed();

        let func = instance
            .get_typed_func::<Params, Results>(&mut store, export_name)
            .map_err(|_| PluginError::MissingExport(export_name.to_string()))?;

        let exec_start = Instant::now();
        let output = func.call(&mut store, params).map_err(|e| {
            self.metrics.record_denial();
            if e.as_trap_code() == Some(TrapCode::OutOfFuel) {
                return PluginError::FuelExhausted {
                    fuel_budget: self.limits.fuel_budget,
                };
            }
            PluginError::Execution(e.to_string())
        })?;
        let execution_time = exec_start.elapsed();
        let total_time = total_start.elapsed();

        let fuel_remaining = store.get_fuel().unwrap_or(0);
        let fuel_consumed = self.limits.fuel_budget.saturating_sub(fuel_remaining);

        self.metrics
            .record_invocation(fuel_consumed, execution_time);

        Ok(PluginExecutionResult {
            output,
            fuel_consumed,
            fuel_remaining,
            instantiation_time,
            execution_time,
            total_time,
        })
    }

    /// Convenience helper for single-`i32` guest functions.
    pub fn call_i32(
        &self,
        plugin: &CompiledPlugin,
        export_name: &str,
        arg: i32,
    ) -> Result<PluginExecutionResult<i32>, PluginError> {
        self.call_typed::<i32, i32>(plugin, export_name, arg)
    }

    /// Convenience helper for 4-argument alert scoring functions `(error_rate_bp, latency_ms, cpu_pct, is_prod) -> score`.
    pub fn call_i32_4(
        &self,
        plugin: &CompiledPlugin,
        export_name: &str,
        a: i32,
        b: i32,
        c: i32,
        d: i32,
    ) -> Result<PluginExecutionResult<i32>, PluginError> {
        self.call_typed::<(i32, i32, i32, i32), i32>(plugin, export_name, (a, b, c, d))
    }

    /// Invoke a pre-compiled plugin using the linear-memory JSON ABI:
    /// - guest exports `memory`
    /// - guest exports `alloc(len: i32) -> i32`
    /// - guest exports `<func_name>(ptr: i32, len: i32) -> i64`
    ///   where the upper 32 bits are `out_ptr` and the lower 32 bits are `out_len`.
    ///
    /// Strictly validates input and output ranges against guest linear memory,
    /// enforces per-call fuel budget and memory/table/instance caps.
    pub fn call_json(
        &self,
        plugin: &CompiledPlugin,
        func_name: &str,
        input_json: &str,
    ) -> Result<PluginExecutionResult<String>, PluginError> {
        let total_start = Instant::now();
        let inst_start = Instant::now();

        let input_bytes = input_json.as_bytes();
        if input_bytes.len() > self.limits.max_memory_bytes {
            self.metrics.record_denial();
            return Err(PluginError::MemoryLimitExceeded {
                limit_bytes: self.limits.max_memory_bytes,
                requested_bytes: input_bytes.len(),
            });
        }
        let input_len_i32 = i32::try_from(input_bytes.len()).map_err(|_| {
            self.metrics.record_denial();
            PluginError::MemoryLimitExceeded {
                limit_bytes: self.limits.max_memory_bytes,
                requested_bytes: input_bytes.len(),
            }
        })?;

        let store_limits = StoreLimitsBuilder::new()
            .memory_size(self.limits.max_memory_bytes)
            .table_elements(self.limits.max_table_elements as usize)
            .instances(self.limits.max_instances)
            .memories(self.limits.max_memories)
            .tables(self.limits.max_tables)
            .trap_on_grow_failure(false)
            .build();

        let mut store = Store::new(&self.engine, store_limits);
        store.limiter(|state| state);
        store
            .set_fuel(self.limits.fuel_budget)
            .map_err(|e| PluginError::Instantiate(e.to_string()))?;

        let instance_pre = self
            .linker
            .instantiate(&mut store, &plugin.module)
            .map_err(|e| PluginError::Instantiate(e.to_string()))?;
        let instance = instance_pre.start(&mut store).map_err(|e| {
            self.metrics.record_denial();
            if e.as_trap_code() == Some(TrapCode::OutOfFuel) {
                return PluginError::FuelExhausted {
                    fuel_budget: self.limits.fuel_budget,
                };
            }
            PluginError::Instantiate(e.to_string())
        })?;

        let instantiation_time = inst_start.elapsed();

        let memory = instance
            .get_memory(&mut store, "memory")
            .ok_or_else(|| PluginError::MissingExport("memory".to_string()))?;
        let alloc_fn = instance
            .get_typed_func::<i32, i32>(&mut store, "alloc")
            .map_err(|_| PluginError::MissingExport("alloc".to_string()))?;
        let target_fn = instance
            .get_typed_func::<(i32, i32), i64>(&mut store, func_name)
            .map_err(|_| PluginError::MissingExport(func_name.to_string()))?;

        let exec_start = Instant::now();

        let in_ptr_i32 = alloc_fn.call(&mut store, input_len_i32).map_err(|e| {
            self.metrics.record_denial();
            if e.as_trap_code() == Some(TrapCode::OutOfFuel) {
                return PluginError::FuelExhausted {
                    fuel_budget: self.limits.fuel_budget,
                };
            }
            PluginError::Execution(e.to_string())
        })?;

        let in_ptr_u32 = u32::try_from(in_ptr_i32).map_err(|_| {
            self.metrics.record_denial();
            PluginError::MemoryBoundsViolation(format!(
                "guest alloc({input_len_i32}) returned negative pointer {in_ptr_i32}"
            ))
        })?;
        let in_len_u32 = u32::try_from(input_bytes.len()).map_err(|_| {
            self.metrics.record_denial();
            PluginError::MemoryLimitExceeded {
                limit_bytes: self.limits.max_memory_bytes,
                requested_bytes: input_bytes.len(),
            }
        })?;
        let mem_size_after_alloc = memory.data(&store).len();
        let (in_ptr, _in_end) =
            match checked_guest_range("input", in_ptr_u32, in_len_u32, mem_size_after_alloc) {
                Ok(range) => range,
                Err(err) => {
                    self.metrics.record_denial();
                    return Err(err);
                }
            };

        memory.write(&mut store, in_ptr, input_bytes).map_err(|e| {
            self.metrics.record_denial();
            PluginError::MemoryBoundsViolation(format!("memory write failed: {e}"))
        })?;

        let packed = target_fn
            .call(&mut store, (in_ptr_i32, input_len_i32))
            .map_err(|e| {
                self.metrics.record_denial();
                if e.as_trap_code() == Some(TrapCode::OutOfFuel) {
                    return PluginError::FuelExhausted {
                        fuel_budget: self.limits.fuel_budget,
                    };
                }
                PluginError::Execution(e.to_string())
            })?;

        let packed_u64 = packed as u64;
        let out_ptr_u32 = (packed_u64 >> 32) as u32;
        let out_len_u32 = (packed_u64 & 0xFFFF_FFFF) as u32;
        let out_len = usize::try_from(out_len_u32).map_err(|_| {
            self.metrics.record_denial();
            PluginError::OutputTooLarge {
                limit_bytes: self.limits.max_output_bytes.min(self.limits.max_memory_bytes),
                requested_bytes: usize::MAX,
            }
        })?;

        let max_output_bytes = self.limits.max_output_bytes.min(self.limits.max_memory_bytes);
        if out_len > max_output_bytes {
            self.metrics.record_denial();
            return Err(PluginError::OutputTooLarge {
                limit_bytes: max_output_bytes,
                requested_bytes: out_len,
            });
        }

        let mem_data = memory.data(&store);
        let (out_ptr, out_end) =
            match checked_guest_range("output", out_ptr_u32, out_len_u32, mem_data.len()) {
                Ok(range) => range,
                Err(err) => {
                    self.metrics.record_denial();
                    return Err(err);
                }
            };

        let out_buf = mem_data[out_ptr..out_end].to_vec();

        let execution_time = exec_start.elapsed();
        let total_time = total_start.elapsed();

        let output = String::from_utf8(out_buf).map_err(|e| {
            self.metrics.record_denial();
            PluginError::InvalidOutput(e.to_string())
        })?;

        let fuel_remaining = store.get_fuel().unwrap_or(0);
        let fuel_consumed = self.limits.fuel_budget.saturating_sub(fuel_remaining);

        self.metrics
            .record_invocation(fuel_consumed, execution_time);

        Ok(PluginExecutionResult {
            output,
            fuel_consumed,
            fuel_remaining,
            instantiation_time,
            execution_time,
            total_time,
        })
    }

    /// Invoke a pre-compiled plugin via its canonical `WitOperation` export name.
    pub fn call_wit_operation(
        &self,
        plugin: &CompiledPlugin,
        operation: WitOperation,
        input_json: &str,
    ) -> Result<PluginExecutionResult<String>, PluginError> {
        self.call_json(plugin, operation.export_name(), input_json)
    }

    /// Verify a `SignedPluginEnvelope` against this host's `PluginTrustPolicy` and `WitContract`,
    /// compile it, and execute the requested canonical `WitOperation`.
    pub fn invoke_signed_wit(
        &self,
        envelope: &SignedPluginEnvelope,
        contract: &WitContract,
        operation: WitOperation,
        input_json: &str,
    ) -> Result<PluginExecutionResult<String>, PluginError> {
        let compiled = self.compile_signed_envelope(envelope, Some(contract))?;
        self.call_wit_operation(&compiled, operation, input_json)
    }

    /// Compile and invoke raw WASM/WAT bytes on this host via the linear-memory JSON ABI.
    ///
    /// Fails closed with `PluginError::UnsignedPluginRejected` when strict trust policy is enabled.
    pub fn invoke_json_bytes(
        &self,
        wasm_bytes: &[u8],
        func_name: &str,
        input_json: &str,
    ) -> Result<PluginExecutionResult<String>, PluginError> {
        let plugin = self.compile_bytes(func_name, wasm_bytes)?;
        self.call_json(&plugin, func_name, input_json)
    }

    /// Production-safe one-shot JSON ABI invocation that enforces `PluginHost::new_strict` /
    /// `PluginHost::with_trust_policy` verification over a `SignedPluginEnvelope` and optional `WitContract`.
    pub fn invoke_json_signed(
        envelope: &SignedPluginEnvelope,
        policy: PluginTrustPolicy,
        contract: Option<&WitContract>,
        func_name: &str,
        input_json: &str,
        limits: Option<SandboxLimits>,
    ) -> Result<PluginExecutionResult<String>, PluginError> {
        let host = match limits {
            Some(lim) => Self::with_trust_policy(lim, policy)?,
            None => Self::new_strict(policy)?,
        };
        let plugin = host.compile_signed_envelope(envelope, contract)?;
        host.call_json(&plugin, func_name, input_json)
    }

    /// **Unsigned dev/test helper only.** Compile and invoke raw WASM/WAT bytes via the
    /// linear-memory JSON ABI without enforcing a `PluginTrustPolicy`.
    ///
    /// Production callers MUST use [`PluginHost::new_strict`] or [`PluginHost::invoke_json_signed`].
    #[deprecated(
        note = "unsigned dev/test helper only; production callers must use PluginHost::new_strict(policy) or PluginHost::invoke_json_signed"
    )]
    pub fn invoke_json(
        wasm_bytes: &[u8],
        func_name: &str,
        input_json: &str,
        limits: &SandboxLimits,
    ) -> Result<PluginExecutionResult<String>, PluginError> {
        #[allow(deprecated)]
        Self::invoke_json_with_digest(wasm_bytes, func_name, input_json, None, limits)
    }

    /// **Unsigned dev/test helper only.** Same as `invoke_json`, with optional SHA-256 hex digest
    /// verification before compilation (does NOT enforce HMAC signing or `PluginTrustPolicy`).
    ///
    /// Production callers MUST use [`PluginHost::new_strict`] or [`PluginHost::invoke_json_signed`].
    #[deprecated(
        note = "unsigned dev/test helper only; production callers must use PluginHost::new_strict(policy) or PluginHost::invoke_json_signed"
    )]
    pub fn invoke_json_with_digest(
        wasm_bytes: &[u8],
        func_name: &str,
        input_json: &str,
        expected_sha256_hex: Option<&str>,
        limits: &SandboxLimits,
    ) -> Result<PluginExecutionResult<String>, PluginError> {
        if is_production_env() {
            return Err(PluginError::UnsignedPluginRejected {
                plugin: func_name.to_string(),
            });
        }
        let host = Self::new(limits.clone())?;
        let plugin = host.compile_bytes_with_digest(func_name, wasm_bytes, expected_sha256_hex)?;
        host.call_json(&plugin, func_name, input_json)
    }
}

fn is_production_env() -> bool {
    ["INTERMIND_ENV", "APP_ENV"].iter().any(|key| {
        std::env::var(key)
            .map(|raw| matches!(raw.trim().to_ascii_lowercase().as_str(), "prod" | "production"))
            .unwrap_or(false)
    })
}

pub(crate) fn checked_guest_range(
    label: &str,
    ptr: u32,
    len: u32,
    mem_len: usize,
) -> Result<(usize, usize), PluginError> {
    let _end_u32 = ptr.checked_add(len).ok_or_else(|| {
        PluginError::MemoryBoundsViolation(format!(
            "{label} pointer + length overflows wasm32 address space (ptr={ptr}, len={len})"
        ))
    })?;
    let start = usize::try_from(ptr).map_err(|_| {
        PluginError::MemoryBoundsViolation(format!("{label} pointer {ptr} exceeds host usize"))
    })?;
    let len_usize = usize::try_from(len).map_err(|_| {
        PluginError::MemoryBoundsViolation(format!("{label} length {len} exceeds host usize"))
    })?;
    let end = start.checked_add(len_usize).ok_or_else(|| {
        PluginError::MemoryBoundsViolation(format!(
            "{label} pointer + length overflows usize (ptr={start}, len={len_usize})"
        ))
    })?;
    if end > mem_len {
        return Err(PluginError::MemoryBoundsViolation(format!(
            "{label} slice [{start}..{end}) exceeds linear memory size {mem_len}"
        )));
    }
    Ok((start, end))
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    hex::encode(digest)
}

pub(crate) fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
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

    #[test]
    fn start_function_out_of_fuel_maps_to_fuel_exhausted_and_records_denial() {
        let wat = r#"
            (module
                (func $spin (loop $l (br $l)))
                (start $spin)
                (memory (export "memory") 1)
                (func (export "alloc") (param i32) (result i32) (i32.const 0))
                (func (export "run") (param i32 i32) (result i64) (i64.const 0))
                (func (export "ping") (param i32) (result i32) (i32.const 1))
            )
        "#;
        let limits = SandboxLimits {
            fuel_budget: 500,
            ..SandboxLimits::default()
        };
        let host = PluginHost::new(limits).expect("create sandbox host");
        let plugin = host.compile_wat("start-spin", wat).expect("compile wat");

        let typed_err = host
            .call_typed::<i32, i32>(&plugin, "ping", 0)
            .expect_err("start infinite loop must exhaust fuel in call_typed");
        assert!(
            matches!(typed_err, PluginError::FuelExhausted { fuel_budget: 500 }),
            "expected FuelExhausted in call_typed, got {typed_err:?}"
        );
        assert_eq!(host.metrics_snapshot().denied_total, 1);

        let json_err = host
            .call_json(&plugin, "run", "{}")
            .expect_err("start infinite loop must exhaust fuel in call_json");
        assert!(
            matches!(json_err, PluginError::FuelExhausted { fuel_budget: 500 }),
            "expected FuelExhausted in call_json, got {json_err:?}"
        );
        assert_eq!(host.metrics_snapshot().denied_total, 2);
    }
}
