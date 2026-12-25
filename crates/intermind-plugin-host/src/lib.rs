//! Intermind v1.1 capability-isolated L1 WASM micro-plugin host.

pub mod builtin_plugins;
pub mod sandbox;
pub mod trust;
pub mod wit_contract;

pub use builtin_plugins::{
    ALERT_SEVERITY_SCORER_WAT, INFINITE_LOOP_ADVERSARY_WAT, JSON_ALERT_NORMALIZER_WAT,
    JSON_ANOMALY_SCORER_WAT, JSON_CUSTOM_REDACTOR_WAT, MEMORY_BOMB_ADVERSARY_WAT,
    WASI_IMPORT_ADVERSARY_WAT,
};
pub use sandbox::{
    sha256_hex, CompiledPlugin, PluginError, PluginExecutionResult, PluginHost, SandboxLimits,
    DEFAULT_FUEL_BUDGET, DEFAULT_MAX_MEMORY_BYTES, DEFAULT_MAX_OUTPUT_BYTES,
    DEFAULT_MAX_TABLE_ELEMENTS, DEFAULT_MAX_WASM_STACK_BYTES, MAX_MODULE_BYTES,
};
pub use trust::{
    compute_envelope_hmac_sha256_hex, PluginHostMetrics, PluginMetricsSnapshot, PluginTrustPolicy,
    SignedPluginEnvelope,
};
pub use wit_contract::{
    PluginManifest, WitContract, WitContractError, WitInterface, WitOperation, WitWorld,
};

#[cfg(test)]
#[allow(deprecated)]
mod tests {
    use std::ffi::OsString;
    use std::sync::Mutex;
    use std::time::Duration;

    use super::*;

    static ENV_LOCK: Mutex<()> = Mutex::new(());

    struct EnvVarGuard {
        key: &'static str,
        prev: Option<OsString>,
    }

    impl EnvVarGuard {
        fn set(key: &'static str, val: Option<&str>) -> Self {
            let prev = std::env::var_os(key);
            match val {
                Some(v) => std::env::set_var(key, v),
                None => std::env::remove_var(key),
            }
            Self { key, prev }
        }
    }

    impl Drop for EnvVarGuard {
        fn drop(&mut self) {
            match &self.prev {
                Some(v) => std::env::set_var(self.key, v),
                None => std::env::remove_var(self.key),
            }
        }
    }

    #[test]
    fn alert_severity_scorer_produces_deterministic_scores() {
        let host = PluginHost::default_sandbox().expect("host init");
        let plugin = host
            .compile_wat("alert_severity_scorer", ALERT_SEVERITY_SCORER_WAT)
            .expect("compile scorer");

        // Calm non-prod request -> score 0, tier 0 (info).
        let calm = host
            .call_i32_4(&plugin, "score_alert", 0, 20, 15, 0)
            .expect("score calm");
        assert_eq!(calm.output, 0);
        assert!(calm.fuel_consumed > 0);
        let calm_tier = host
            .call_i32(&plugin, "classify_tier", calm.output)
            .expect("tier calm");
        assert_eq!(calm_tier.output, 0);

        // Moderate prod spike: 1.5% errors (+25), 350ms (+15), 75% CPU (+10), prod (+15) = 65 -> warning (1).
        let warn = host
            .call_i32_4(&plugin, "score_alert", 150, 350, 75, 1)
            .expect("score warn");
        assert_eq!(warn.output, 65);
        let warn_tier = host
            .call_i32(&plugin, "classify_tier", warn.output)
            .expect("tier warn");
        assert_eq!(warn_tier.output, 1);

        // Severe prod incident: 8% errors (+45), 1500ms (+30), 95% CPU (+20), prod (+15) = 110 -> clamped to 100 -> emergency (3).
        let critical = host
            .call_i32_4(&plugin, "score_alert", 800, 1500, 95, 1)
            .expect("score critical");
        assert_eq!(critical.output, 100);
        let critical_tier = host
            .call_i32(&plugin, "classify_tier", critical.output)
            .expect("tier critical");
        assert_eq!(critical_tier.output, 3);

        // Determinism check: repeated invocation yields identical score and fuel usage.
        let repeat = host
            .call_i32_4(&plugin, "score_alert", 800, 1500, 95, 1)
            .expect("score repeat");
        assert_eq!(repeat.output, critical.output);
        assert_eq!(repeat.fuel_consumed, critical.fuel_consumed);
    }

    #[test]
    fn infinite_loop_adversary_aborts_on_fuel_exhaustion() {
        let limits = SandboxLimits {
            fuel_budget: 20_000,
            ..SandboxLimits::default()
        };
        let host = PluginHost::new(limits).expect("host init");
        let plugin = host
            .compile_wat("infinite_loop_adversary", INFINITE_LOOP_ADVERSARY_WAT)
            .expect("compile loop");

        let err = host
            .call_i32(&plugin, "spin", 7)
            .expect_err("infinite loop must exhaust fuel");
        assert!(
            matches!(err, PluginError::FuelExhausted { fuel_budget: 20_000 }),
            "expected FuelExhausted, got {err:?}"
        );
    }

    #[test]
    fn memory_limit_blocks_excess_linear_memory_growth() {
        let host = PluginHost::default_sandbox().expect("host init");
        let plugin = host
            .compile_wat("memory_bomb_adversary", MEMORY_BOMB_ADVERSARY_WAT)
            .expect("compile memory bomb");

        // Requesting 16 additional pages (1 MiB) stays within 4 MiB limit (succeeds, returns previous size = 1).
        let ok = host
            .call_i32(&plugin, "allocate_pages", 16)
            .expect("small grow should succeed");
        assert_eq!(ok.output, 1);

        // Requesting 128 additional pages (8 MiB + 64 KiB) exceeds 4 MiB cap (memory.grow returns -1).
        let denied = host
            .call_i32(&plugin, "allocate_pages", 128)
            .expect("memory.grow denial returns -1 cleanly");
        assert_eq!(denied.output, -1);
    }

    #[test]
    fn wasi_import_is_rejected_at_load_time() {
        let host = PluginHost::default_sandbox().expect("host init");
        let err = match host.compile_wat("wasi_adversary", WASI_IMPORT_ADVERSARY_WAT) {
            Ok(_) => panic!("WASI import must be rejected"),
            Err(err) => err,
        };
        assert!(
            matches!(
                err,
                PluginError::DisallowedImport {
                    ref module,
                    ref name,
                    ..
                } if module == "wasi_snapshot_preview1" && name == "fd_write"
            ),
            "expected DisallowedImport, got {err:?}"
        );
    }

    #[test]
    fn per_call_store_isolation_prevents_state_leakage() {
        let host = PluginHost::default_sandbox().expect("host init");
        let plugin = host
            .compile_wat("alert_severity_scorer", ALERT_SEVERITY_SCORER_WAT)
            .expect("compile scorer");

        // Every call gets a fresh Store, so the internal global counter always starts at 0.
        let first = host
            .call_typed::<(), i32>(&plugin, "bump_counter", ())
            .expect("first call");
        let second = host
            .call_typed::<(), i32>(&plugin, "bump_counter", ())
            .expect("second call");
        assert_eq!(first.output, 1);
        assert_eq!(second.output, 1);
    }

    #[test]
    fn rejects_oversized_module() {
        let host = PluginHost::default_sandbox().expect("host init");
        let oversized = vec![0u8; MAX_MODULE_BYTES + 1];
        let err = match host.compile_bytes("oversized", &oversized) {
            Ok(_) => panic!("oversized module must be rejected"),
            Err(err) => err,
        };
        assert!(
            matches!(
                err,
                PluginError::ModuleTooLarge {
                    size_bytes,
                    max_bytes,
                    ..
                } if size_bytes == MAX_MODULE_BYTES + 1 && max_bytes == MAX_MODULE_BYTES
            ),
            "expected ModuleTooLarge, got {err:?}"
        );
    }

    #[test]
    fn verifies_sha256_artifact_digest() {
        let host = PluginHost::default_sandbox().expect("host init");
        let expected = sha256_hex(ALERT_SEVERITY_SCORER_WAT.as_bytes());
        let ok = host
            .compile_bytes_with_digest(
                "alert_severity_scorer",
                ALERT_SEVERITY_SCORER_WAT.as_bytes(),
                Some(&expected),
            )
            .expect("matching digest must succeed");
        assert_eq!(ok.sha256_hex(), expected);

        let wrong = "0".repeat(64);
        let err = match host.compile_bytes_with_digest(
            "alert_severity_scorer",
            ALERT_SEVERITY_SCORER_WAT.as_bytes(),
            Some(&wrong),
        ) {
            Ok(_) => panic!("mismatched digest must be rejected"),
            Err(err) => err,
        };
        assert!(
            matches!(err, PluginError::DigestMismatch { .. }),
            "expected DigestMismatch, got {err:?}"
        );

        let bad_fmt = match host.compile_bytes_with_digest(
            "alert_severity_scorer",
            ALERT_SEVERITY_SCORER_WAT.as_bytes(),
            Some("not-a-sha256"),
        ) {
            Ok(_) => panic!("invalid digest format must be rejected"),
            Err(err) => err,
        };
        assert!(
            matches!(bad_fmt, PluginError::InvalidDigest(_)),
            "expected InvalidDigest, got {bad_fmt:?}"
        );
    }

    #[test]
    fn cold_start_compile_and_instantiate_latency_under_5ms_median() {
        use std::time::Instant;

        let host = PluginHost::default_sandbox().expect("host init");

        // Warm once for allocator stability, then measure full end-to-end compile + instantiate + call.
        let warm = host
            .compile_wat("alert_severity_scorer", ALERT_SEVERITY_SCORER_WAT)
            .expect("warmup compile");
        let _ = host
            .call_i32_4(&warm, "score_alert", 100, 200, 50, 1)
            .expect("warmup call");

        let iterations = 30usize;
        let mut samples = Vec::with_capacity(iterations);
        for i in 0..iterations {
            let start = Instant::now();
            let plugin = host
                .compile_wat("alert_severity_scorer", ALERT_SEVERITY_SCORER_WAT)
                .expect("compile");
            let res = host
                .call_i32_4(&plugin, "score_alert", (i * 15) as i32, 250, 60, 1)
                .expect("benchmark call");
            assert!(res.fuel_consumed > 0);
            samples.push(start.elapsed());
        }
        samples.sort();

        let median = samples[iterations / 2];
        let p95 = samples[(iterations * 95) / 100];
        let max = samples[iterations - 1];
        eprintln!(
            "wasmi end-to-end cold-start (compile+instantiate+call, n={iterations}): median={median:?}, p95={p95:?}, max={max:?}"
        );

        #[cfg(not(debug_assertions))]
        let max_median = Duration::from_millis(5);
        #[cfg(debug_assertions)]
        let max_median = Duration::from_millis(50);

        assert!(
            median < max_median,
            "expected median end-to-end cold-start < {max_median:?}, got {median:?}"
        );
    }

    #[test]
    fn json_alert_normalizer_transforms_inputs_in_linear_memory() {
        let _env_guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let limits = SandboxLimits::default();

        let crit_input = r#"{"service":"checkout-api","severity":"CRITICAL","msg":"p99 spike"}"#;
        let crit = PluginHost::invoke_json(
            JSON_ALERT_NORMALIZER_WAT.as_bytes(),
            "normalize_alert",
            crit_input,
            &limits,
        )
        .expect("normalize critical");
        assert_eq!(
            crit.output,
            format!(
                r#"{{"schema":"intermind.alert.normalized.v1","service":"checkout-api","severity":"critical","tier":2,"input_bytes":{},"valid_envelope":true}}"#,
                crit_input.len()
            )
        );
        assert!(crit.fuel_consumed > 0);

        let emerg_input = r#"{ "severity" : "P0" , "service" : "ledger-db" }"#;
        let emerg = PluginHost::invoke_json(
            JSON_ALERT_NORMALIZER_WAT.as_bytes(),
            "normalize_alert",
            emerg_input,
            &limits,
        )
        .expect("normalize emergency");
        assert_eq!(
            emerg.output,
            format!(
                r#"{{"schema":"intermind.alert.normalized.v1","service":"ledger-db","severity":"emergency","tier":3,"input_bytes":{},"valid_envelope":true}}"#,
                emerg_input.len()
            )
        );

        let warn_input = r#"{"severity":"warn","msg":"no critical issue"}"#;
        let warn = PluginHost::invoke_json(
            JSON_ALERT_NORMALIZER_WAT.as_bytes(),
            "normalize_alert",
            warn_input,
            &limits,
        )
        .expect("normalize warn with missing service");
        assert_eq!(
            warn.output,
            format!(
                r#"{{"schema":"intermind.alert.normalized.v1","service":"unknown","severity":"warning","tier":1,"input_bytes":{},"valid_envelope":true}}"#,
                warn_input.len()
            )
        );

        let bad_env = "not-a-json-object";
        let info = PluginHost::invoke_json(
            JSON_ALERT_NORMALIZER_WAT.as_bytes(),
            "normalize_alert",
            bad_env,
            &limits,
        )
        .expect("normalize invalid envelope");
        assert_eq!(
            info.output,
            format!(
                r#"{{"schema":"intermind.alert.normalized.v1","service":"unknown","severity":"info","tier":0,"input_bytes":{},"valid_envelope":false}}"#,
                bad_env.len()
            )
        );
    }

    #[test]
    fn json_alert_normalizer_verifies_sha256_and_runs_under_5ms_median() {
        use std::time::Instant;

        let _env_guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let limits = SandboxLimits::default();
        let digest = sha256_hex(JSON_ALERT_NORMALIZER_WAT.as_bytes());
        let input = r#"{"service":"payment-gateway","severity":"error","latency_ms":1450}"#;

        // Digest verification pass
        let ok = PluginHost::invoke_json_with_digest(
            JSON_ALERT_NORMALIZER_WAT.as_bytes(),
            "normalize_alert",
            input,
            Some(&digest),
            &limits,
        )
        .expect("valid sha256 must pass");
        assert!(ok.output.contains(r#""severity":"critical""#));

        // Digest verification fail
        let wrong = "f".repeat(64);
        let err = PluginHost::invoke_json_with_digest(
            JSON_ALERT_NORMALIZER_WAT.as_bytes(),
            "normalize_alert",
            input,
            Some(&wrong),
            &limits,
        )
        .expect_err("wrong sha256 must fail");
        assert!(matches!(err, PluginError::DigestMismatch { .. }));

        // Pre-compiled JSON ABI latency assertion (< 5 ms median)
        let host = PluginHost::new(limits).expect("host init");
        let plugin = host
            .compile_wat("json_alert_normalizer", JSON_ALERT_NORMALIZER_WAT)
            .expect("compile normalizer");
        let _ = host
            .call_json(&plugin, "normalize_alert", input)
            .expect("warmup");

        let iterations = 30usize;
        let mut samples = Vec::with_capacity(iterations);
        for _ in 0..iterations {
            let start = Instant::now();
            let res = host
                .call_json(&plugin, "normalize_alert", input)
                .expect("benchmark call_json");
            assert!(res.output.contains(r#""tier":2"#));
            samples.push(start.elapsed());
        }
        samples.sort();
        let median = samples[iterations / 2];
        let p95 = samples[(iterations * 95) / 100];
        eprintln!(
            "wasmi json_alert_normalizer linear-memory ABI (n={iterations}): median={median:?}, p95={p95:?}"
        );
        #[cfg(not(debug_assertions))]
        let max_median = Duration::from_millis(5);
        #[cfg(debug_assertions)]
        let max_median = Duration::from_millis(50);

        assert!(
            median < max_median,
            "expected median linear-memory JSON invocation < {max_median:?}, got {median:?}"
        );
    }

    #[test]
    fn json_abi_rejects_out_of_bounds_output_and_negative_alloc() {
        let _env_guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let oob_wat = r#"
        (module
          (memory (export "memory") 1 1)
          (func (export "alloc") (param i32) (result i32) (i32.const 16))
          (func (export "bad_out") (param i32 i32) (result i64)
            ;; out_ptr = 65530, out_len = 32 -> exceeds 65536 byte memory
            (i64.or (i64.shl (i64.const 65530) (i64.const 32)) (i64.const 32))
          )
        )
        "#;
        let err = PluginHost::invoke_json(
            oob_wat.as_bytes(),
            "bad_out",
            r#"{"a":1}"#,
            &SandboxLimits::default(),
        )
        .expect_err("OOB output slice must be rejected");
        assert!(
            matches!(err, PluginError::MemoryBoundsViolation(_)),
            "expected MemoryBoundsViolation, got {err:?}"
        );

        let neg_alloc_wat = r#"
        (module
          (memory (export "memory") 1 1)
          (func (export "alloc") (param i32) (result i32) (i32.const -1))
          (func (export "run") (param i32 i32) (result i64) (i64.const 0))
        )
        "#;
        let err = PluginHost::invoke_json(
            neg_alloc_wat.as_bytes(),
            "run",
            r#"{"a":1}"#,
            &SandboxLimits::default(),
        )
        .expect_err("negative alloc pointer must be rejected");
        assert!(
            matches!(err, PluginError::MemoryBoundsViolation(_)),
            "expected MemoryBoundsViolation, got {err:?}"
        );

        let loop_wat = r#"
        (module
          (memory (export "memory") 1 1)
          (func (export "alloc") (param i32) (result i32) (i32.const 16))
          (func (export "spin") (param i32 i32) (result i64)
            (loop $l (br $l))
            (i64.const 0)
          )
        )
        "#;
        let low_fuel = SandboxLimits {
            fuel_budget: 10_000,
            ..SandboxLimits::default()
        };
        let err = PluginHost::invoke_json(loop_wat.as_bytes(), "spin", "{}", &low_fuel)
            .expect_err("infinite loop must exhaust fuel");
        assert!(
            matches!(err, PluginError::FuelExhausted { fuel_budget: 10_000 }),
            "expected FuelExhausted, got {err:?}"
        );
    }

    #[test]
    fn wit_contract_parses_repo_spec_and_validates_all_3_operations() {
        let contract = WitContract::load_repo_contract().expect("parse intermind-plugin.wit");
        assert_eq!(contract.package, "intermind:plugin@1.1.0");
        assert!(contract.interfaces.contains_key("alert-normalizer"));
        assert!(contract.interfaces.contains_key("anomaly-scorer"));
        assert!(contract.interfaces.contains_key("custom-redactor"));
        assert_eq!(
            contract.world_operations("l1-micro-plugin").unwrap(),
            vec![
                WitOperation::NormalizeAlert,
                WitOperation::ScoreAnomaly,
                WitOperation::RedactCustom,
            ]
        );

        let host = PluginHost::default_sandbox().expect("host init");

        let cases = [
            (
                "alert-normalizer-builtin",
                "l1-alert-plugin",
                "normalize_alert",
                JSON_ALERT_NORMALIZER_WAT,
                WitOperation::NormalizeAlert,
            ),
            (
                "anomaly-scorer-builtin",
                "l1-anomaly-plugin",
                "score_anomaly",
                JSON_ANOMALY_SCORER_WAT,
                WitOperation::ScoreAnomaly,
            ),
            (
                "custom-redactor-builtin",
                "l1-redactor-plugin",
                "redact_custom",
                JSON_CUSTOM_REDACTOR_WAT,
                WitOperation::RedactCustom,
            ),
        ];

        for (name, world, op_name, wat, expected_op) in cases {
            let compiled = host.compile_wat(name, wat).expect("compile builtin");
            let manifest = PluginManifest {
                name: name.to_string(),
                version: "1.1.0".to_string(),
                wit_package: "intermind:plugin@1.1.0".to_string(),
                world: world.to_string(),
                operations: vec![op_name.to_string()],
                imports: Vec::new(),
                sha256: Some(compiled.sha256_hex().to_string()),
            };
            let validated = contract
                .validate_compiled_plugin(&compiled, &manifest)
                .expect("manifest + compiled module must satisfy WIT contract");
            assert_eq!(validated, vec![expected_op]);
        }

        // Reject manifest with disallowed import.
        let bad_import = PluginManifest {
            name: "bad-import".to_string(),
            version: "1.1.0".to_string(),
            wit_package: "intermind:plugin@1.1.0".to_string(),
            world: "l1-alert-plugin".to_string(),
            operations: vec!["normalize_alert".to_string()],
            imports: vec!["wasi:filesystem".to_string()],
            sha256: None,
        };
        assert!(matches!(
            contract.validate_manifest(&bad_import),
            Err(WitContractError::DisallowedImport(_))
        ));

        // Reject operation not exported by declared world.
        let wrong_world = PluginManifest {
            name: "wrong-world".to_string(),
            version: "1.1.0".to_string(),
            wit_package: "intermind:plugin@1.1.0".to_string(),
            world: "l1-alert-plugin".to_string(),
            operations: vec!["redact_custom".to_string()],
            imports: Vec::new(),
            sha256: None,
        };
        assert!(matches!(
            contract.validate_manifest(&wrong_world),
            Err(WitContractError::OperationNotInWorld { .. })
        ));

        // Reject unknown operation, duplicate operation, and bad package.
        let bad_op = PluginManifest {
            operations: vec!["exec_shell".to_string()],
            ..wrong_world.clone()
        };
        assert!(matches!(
            contract.validate_manifest(&bad_op),
            Err(WitContractError::UnknownOperation(_))
        ));
        let dup_op = PluginManifest {
            operations: vec!["normalize_alert".to_string(), "normalize_alert".to_string()],
            ..wrong_world.clone()
        };
        assert!(matches!(
            contract.validate_manifest(&dup_op),
            Err(WitContractError::DuplicateOperation(_))
        ));
        let bad_pkg = PluginManifest {
            wit_package: "other:pkg@0.1.0".to_string(),
            operations: vec!["normalize_alert".to_string()],
            ..wrong_world
        };
        assert!(matches!(
            contract.validate_manifest(&bad_pkg),
            Err(WitContractError::PackageMismatch { .. })
        ));
    }

    #[test]
    fn json_custom_redactor_masks_bearer_and_sk_tokens_in_linear_memory() {
        let _env_guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let limits = SandboxLimits::default();

        let input = r#"{"msg":"Authorization: Bearer eyJhbGciOi.abc.123 key=sk-live9876543210 host=disk-0001 task-1234"}"#;
        let res = PluginHost::invoke_json(
            JSON_CUSTOM_REDACTOR_WAT.as_bytes(),
            "redact_custom",
            input,
            &limits,
        )
        .expect("redact_custom ok");

        assert!(res.fuel_consumed > 0);
        assert!(!res.output.contains("eyJhbGciOi.abc.123"), "bearer leaked: {}", res.output);
        assert!(!res.output.contains("sk-live9876543210"), "sk key leaked: {}", res.output);
        assert!(res.output.contains("[REDACTED_BEARER]"), "missing bearer mask: {}", res.output);
        assert!(res.output.contains("[REDACTED_SK]"), "missing sk mask: {}", res.output);
        assert!(res.output.contains("disk-0001"), "false positive on disk-0001: {}", res.output);
        assert!(res.output.contains("task-1234"), "false positive on task-1234: {}", res.output);
        assert!(res.output.contains(r#""hits":2"#), "expected 2 hits: {}", res.output);
        assert!(res.output.contains(r#""modified":true"#), "expected modified=true: {}", res.output);
        assert!(res.output.contains(r#""bearer_token""#));
        assert!(res.output.contains(r#""openai_style_key""#));

        // Clean payload remains unmodified.
        let clean = PluginHost::invoke_json(
            JSON_CUSTOM_REDACTOR_WAT.as_bytes(),
            "redact_custom",
            "service=checkout status=ok risk-assessment=low",
            &limits,
        )
        .expect("redact clean ok");
        assert!(clean.output.contains(r#""hits":0"#));
        assert!(clean.output.contains(r#""modified":false"#));
        assert!(clean.output.contains(r#""rules":[]"#));
    }

    #[test]
    fn json_anomaly_scorer_scores_metrics_deterministically_in_linear_memory() {
        let _env_guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let limits = SandboxLimits::default();

        // 4.5-sigma spike: value=95, baseline=50, stddev=10 -> z_x100=450, score=90, anomalous=true.
        let spike_in = r#"{"metric_name":"cpu_pct","value":95,"baseline_mean":50,"baseline_stddev":10}"#;
        let spike = PluginHost::invoke_json(
            JSON_ANOMALY_SCORER_WAT.as_bytes(),
            "score_anomaly",
            spike_in,
            &limits,
        )
        .expect("score spike ok");
        assert_eq!(
            spike.output,
            r#"{"schema":"intermind.anomaly.score.v1","metric":"cpu_pct","score":90,"z_score_x100":450,"is_anomalous":true,"reason_code":"sigma_spike"}"#
        );

        // Nominal metric: value=48, baseline=50, stddev=5 -> z_x100=40, score=8, anomalous=false.
        let nom_in = r#"{"metric":"latency_ms","value":48,"baseline":50,"stddev":5}"#;
        let nom = PluginHost::invoke_json(
            JSON_ANOMALY_SCORER_WAT.as_bytes(),
            "score_anomaly",
            nom_in,
            &limits,
        )
        .expect("score nominal ok");
        assert_eq!(
            nom.output,
            r#"{"schema":"intermind.anomaly.score.v1","metric":"latency_ms","score":8,"z_score_x100":40,"is_anomalous":false,"reason_code":"nominal"}"#
        );
    }

    #[test]
    fn all_three_wit_ops_verify_sha256_fuel_and_run_under_5ms_cold_start() {
        use std::time::Instant;

        let _env_guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let limits = SandboxLimits::default();
        let ops = [
            (
                "normalize_alert",
                JSON_ALERT_NORMALIZER_WAT,
                r#"{"service":"payment-gateway","severity":"error"}"#,
            ),
            (
                "score_anomaly",
                JSON_ANOMALY_SCORER_WAT,
                r#"{"metric_name":"error_rate","value":80,"baseline_mean":20,"baseline_stddev":10}"#,
            ),
            (
                "redact_custom",
                JSON_CUSTOM_REDACTOR_WAT,
                r#"Authorization: bearer tok_secret_12345 api=sk-prod12345678"#,
            ),
        ];

        for (op_name, wat, sample) in ops {
            let digest = sha256_hex(wat.as_bytes());
            let verified = PluginHost::invoke_json_with_digest(
                wat.as_bytes(),
                op_name,
                sample,
                Some(&digest),
                &limits,
            )
            .expect("sha256 verified invocation must succeed");
            assert!(verified.fuel_consumed > 0);

            let wrong_digest = "a".repeat(64);
            let err = PluginHost::invoke_json_with_digest(
                wat.as_bytes(),
                op_name,
                sample,
                Some(&wrong_digest),
                &limits,
            )
            .expect_err("wrong sha256 must fail");
            assert!(matches!(err, PluginError::DigestMismatch { .. }));

            // Pre-compiled invocation median latency < 5 ms.
            let host = PluginHost::new(limits.clone()).expect("host init");
            let plugin = host.compile_wat(op_name, wat).expect("compile");
            let _ = host.call_json(&plugin, op_name, sample).expect("warmup");

            let iterations = 25usize;
            let mut samples = Vec::with_capacity(iterations);
            for _ in 0..iterations {
                let start = Instant::now();
                let res = host.call_json(&plugin, op_name, sample).expect("call_json");
                assert!(res.fuel_consumed > 0);
                samples.push(start.elapsed());
            }
            samples.sort();
            let median = samples[iterations / 2];
            eprintln!("wasmi WIT op `{op_name}` median={median:?} (n={iterations})");
            #[cfg(not(debug_assertions))]
            let max_median = Duration::from_millis(5);
            #[cfg(debug_assertions)]
            let max_median = Duration::from_millis(50);

            assert!(
                median < max_median,
                "expected `{op_name}` median < {max_median:?}, got {median:?}"
            );
        }
    }

    fn build_signed_wit_envelope(
        name: &str,
        world: &str,
        op: WitOperation,
        wat: &str,
        key_id: &str,
        secret: &[u8],
    ) -> SignedPluginEnvelope {
        let manifest = PluginManifest {
            name: name.to_string(),
            version: "1.4.0".to_string(),
            wit_package: "intermind:plugin@1.1.0".to_string(),
            world: world.to_string(),
            operations: vec![op.export_name().to_string()],
            imports: Vec::new(),
            sha256: None,
        };
        SignedPluginEnvelope::sign(manifest, wat.as_bytes().to_vec(), key_id, secret)
    }

    #[test]
    fn signed_plugin_envelope_verifies_and_updates_metrics_across_all_3_wit_ops() {
        let contract = WitContract::load_repo_contract().expect("load WIT contract");
        let secret = b"intermind-plugin-hmac-signing-key-v140";
        let key_id = "release-hmac-k1";

        let env_norm = build_signed_wit_envelope(
            "alert-normalizer-signed",
            "l1-alert-plugin",
            WitOperation::NormalizeAlert,
            JSON_ALERT_NORMALIZER_WAT,
            key_id,
            secret,
        );
        let env_anom = build_signed_wit_envelope(
            "anomaly-scorer-signed",
            "l1-anomaly-plugin",
            WitOperation::ScoreAnomaly,
            JSON_ANOMALY_SCORER_WAT,
            key_id,
            secret,
        );
        let env_redact = build_signed_wit_envelope(
            "custom-redactor-signed",
            "l1-redactor-plugin",
            WitOperation::RedactCustom,
            JSON_CUSTOM_REDACTOR_WAT,
            key_id,
            secret,
        );

        let policy = PluginTrustPolicy::new()
            .with_hmac_key(key_id, secret.to_vec())
            .with_allowed_digest(&env_norm.sha256_hex)
            .with_allowed_digest(&env_anom.sha256_hex)
            .with_allowed_digest(&env_redact.sha256_hex);

        let host = PluginHost::with_trust_policy(SandboxLimits::default(), policy)
            .expect("host with trust policy");

        assert_eq!(host.metrics_snapshot(), PluginMetricsSnapshot::default());

        // 1. normalize_alert
        assert_eq!(
            contract.validate_envelope_manifest(&env_norm).unwrap(),
            vec![WitOperation::NormalizeAlert]
        );
        let res_norm = host
            .invoke_signed_wit(
                &env_norm,
                &contract,
                WitOperation::NormalizeAlert,
                r#"{"service":"edge-gw","severity":"CRITICAL"}"#,
            )
            .expect("signed normalize_alert must succeed");
        assert!(res_norm.output.contains(r#""severity":"critical""#));

        let snap1 = host.metrics_snapshot();
        assert_eq!(snap1.invocations_total, 1);
        assert_eq!(snap1.denied_total, 0);
        assert_eq!(snap1.fuel_consumed_total, res_norm.fuel_consumed);
        assert!(snap1.fuel_consumed_total > 0);

        // 2. score_anomaly
        assert_eq!(
            contract.validate_envelope_manifest(&env_anom).unwrap(),
            vec![WitOperation::ScoreAnomaly]
        );
        let res_anom = host
            .invoke_signed_wit(
                &env_anom,
                &contract,
                WitOperation::ScoreAnomaly,
                r#"{"metric_name":"cpu_pct","value":95,"baseline_mean":50,"baseline_stddev":10}"#,
            )
            .expect("signed score_anomaly must succeed");
        assert!(res_anom.output.contains(r#""is_anomalous":true"#));

        let snap2 = host.metrics_snapshot();
        assert_eq!(snap2.invocations_total, 2);
        assert_eq!(snap2.denied_total, 0);
        assert_eq!(
            snap2.fuel_consumed_total,
            res_norm.fuel_consumed + res_anom.fuel_consumed
        );

        // 3. redact_custom
        assert_eq!(
            contract.validate_envelope_manifest(&env_redact).unwrap(),
            vec![WitOperation::RedactCustom]
        );
        let res_redact = host
            .invoke_signed_wit(
                &env_redact,
                &contract,
                WitOperation::RedactCustom,
                r#"Authorization: Bearer secret_token_xyz api=sk-prod987654321"#,
            )
            .expect("signed redact_custom must succeed");
        assert!(res_redact.output.contains("[REDACTED_BEARER]"));
        assert!(res_redact.output.contains("[REDACTED_SK]"));

        let snap3 = host.metrics_snapshot();
        assert_eq!(snap3.invocations_total, 3);
        assert_eq!(snap3.denied_total, 0);
        assert_eq!(
            snap3.fuel_consumed_total,
            res_norm.fuel_consumed + res_anom.fuel_consumed + res_redact.fuel_consumed
        );
        assert!(snap3.last_exec_us <= 5_000_000);
    }

    #[test]
    fn signed_plugin_rejects_tampered_wasm_bytes_and_bad_hmac_and_tracks_denials() {
        let contract = WitContract::load_repo_contract().expect("load WIT contract");
        let secret = b"intermind-plugin-hmac-signing-key-v140";
        let key_id = "release-hmac-k1";

        let valid_env = build_signed_wit_envelope(
            "alert-normalizer-signed",
            "l1-alert-plugin",
            WitOperation::NormalizeAlert,
            JSON_ALERT_NORMALIZER_WAT,
            key_id,
            secret,
        );

        let policy = PluginTrustPolicy::new().with_hmac_key(key_id, secret.to_vec());
        let host = PluginHost::with_trust_policy(SandboxLimits::default(), policy)
            .expect("host with trust policy");

        // Tamper raw WASM/WAT bytes -> DigestMismatch + denied_total incremented.
        let mut tampered_bytes = valid_env.clone();
        tampered_bytes.wasm_bytes.push(b' ');
        let err = host
            .invoke_signed_wit(
                &tampered_bytes,
                &contract,
                WitOperation::NormalizeAlert,
                "{}",
            )
            .expect_err("tampered wasm bytes must be rejected");
        assert!(matches!(err, PluginError::DigestMismatch { .. }));
        assert_eq!(host.metrics().denied_total(), 1);
        assert_eq!(host.metrics().invocations_total(), 0);

        // Tamper manifest after signing (without re-signing) -> SignatureInvalid.
        let mut tampered_manifest = valid_env.clone();
        tampered_manifest.manifest.version = "9.9.9-evil".to_string();
        let err = host
            .invoke_signed_wit(
                &tampered_manifest,
                &contract,
                WitOperation::NormalizeAlert,
                "{}",
            )
            .expect_err("tampered manifest must fail HMAC verification");
        assert!(matches!(err, PluginError::SignatureInvalid { .. }));
        assert_eq!(host.metrics().denied_total(), 2);

        // Unknown signer key_id -> UntrustedSigner.
        let rogue_env = build_signed_wit_envelope(
            "alert-normalizer-rogue",
            "l1-alert-plugin",
            WitOperation::NormalizeAlert,
            JSON_ALERT_NORMALIZER_WAT,
            "unknown-key",
            b"rogue-secret",
        );
        let err = host
            .invoke_signed_wit(&rogue_env, &contract, WitOperation::NormalizeAlert, "{}")
            .expect_err("untrusted signer must be rejected");
        assert!(matches!(
            err,
            PluginError::UntrustedSigner { ref key_id } if key_id == "unknown-key"
        ));
        assert_eq!(host.metrics().denied_total(), 3);
        assert_eq!(host.metrics().invocations_total(), 0);
    }

    #[test]
    fn revoked_digest_and_unlisted_digest_are_rejected_even_when_validly_signed() {
        let contract = WitContract::load_repo_contract().expect("load WIT contract");
        let secret = b"intermind-plugin-hmac-signing-key-v140";
        let key_id = "release-hmac-k1";

        let env_norm = build_signed_wit_envelope(
            "alert-normalizer-revoked",
            "l1-alert-plugin",
            WitOperation::NormalizeAlert,
            JSON_ALERT_NORMALIZER_WAT,
            key_id,
            secret,
        );
        let env_anom = build_signed_wit_envelope(
            "anomaly-scorer-unlisted",
            "l1-anomaly-plugin",
            WitOperation::ScoreAnomaly,
            JSON_ANOMALY_SCORER_WAT,
            key_id,
            secret,
        );

        // Revocation must override both valid HMAC signature and allow-list membership.
        let policy = PluginTrustPolicy::new()
            .with_hmac_key(key_id, secret.to_vec())
            .with_allowed_digest(&env_norm.sha256_hex)
            .with_revoked_digest(&env_norm.sha256_hex);

        assert!(policy.is_revoked(&env_norm.sha256_hex));
        assert!(!policy.is_digest_permitted(&env_norm.sha256_hex));

        let host = PluginHost::with_trust_policy(SandboxLimits::default(), policy)
            .expect("host with trust policy");

        let revoked_err = host
            .invoke_signed_wit(&env_norm, &contract, WitOperation::NormalizeAlert, "{}")
            .expect_err("revoked plugin must be rejected");
        assert!(matches!(
            revoked_err,
            PluginError::RevokedPlugin { ref digest, .. } if digest == &env_norm.sha256_hex
        ));
        assert_eq!(host.metrics().denied_total(), 1);

        // Digest not in non-empty allow-list -> UntrustedDigest.
        let unlisted_err = host
            .invoke_signed_wit(&env_anom, &contract, WitOperation::ScoreAnomaly, "{}")
            .expect_err("unlisted plugin digest must be rejected");
        assert!(matches!(
            unlisted_err,
            PluginError::UntrustedDigest { ref digest, .. } if digest == &env_anom.sha256_hex
        ));
        assert_eq!(host.metrics().denied_total(), 2);
        assert_eq!(host.metrics().invocations_total(), 0);
    }

    #[test]
    fn strict_trust_policy_host_rejects_unsigned_compile_and_invoke_paths() {
        let contract = WitContract::load_repo_contract().expect("load WIT contract");
        let secret = b"intermind-strict-hmac-key";
        let key_id = "strict-k1";

        let policy = PluginTrustPolicy::new().with_hmac_key(key_id, secret.to_vec());
        let strict_host = PluginHost::new_strict(policy.clone()).expect("strict host");
        assert!(strict_host.require_signed());

        // Unsigned compile_bytes MUST fail-closed with UnsignedPluginRejected.
        let err = match strict_host.compile_bytes("unsigned", JSON_ALERT_NORMALIZER_WAT.as_bytes())
        {
            Ok(_) => panic!("strict host must reject unsigned compile_bytes"),
            Err(e) => e,
        };
        assert!(
            matches!(err, PluginError::UnsignedPluginRejected { ref plugin } if plugin == "unsigned"),
            "expected UnsignedPluginRejected, got {err:?}"
        );

        // Unsigned compile_wat MUST fail-closed with UnsignedPluginRejected.
        let err = match strict_host.compile_wat("unsigned-wat", ALERT_SEVERITY_SCORER_WAT) {
            Ok(_) => panic!("strict host must reject unsigned compile_wat"),
            Err(e) => e,
        };
        assert!(matches!(err, PluginError::UnsignedPluginRejected { .. }));

        // Unsigned invoke_json_bytes MUST fail-closed with UnsignedPluginRejected.
        let err = strict_host
            .invoke_json_bytes(
                JSON_ALERT_NORMALIZER_WAT.as_bytes(),
                "normalize_alert",
                r#"{"severity":"info"}"#,
            )
            .expect_err("strict host must reject unsigned invoke_json_bytes");
        assert!(matches!(err, PluginError::UnsignedPluginRejected { .. }));
        assert_eq!(strict_host.metrics().denied_total(), 3);

        // Host created via with_trust_policy also enforces strict signed mode.
        let policy_host =
            PluginHost::with_trust_policy(SandboxLimits::default(), policy).expect("policy host");
        assert!(policy_host.require_signed());
        assert!(matches!(
            policy_host.compile_bytes("raw", JSON_ALERT_NORMALIZER_WAT.as_bytes()),
            Err(PluginError::UnsignedPluginRejected { .. })
        ));

        // Signed envelope still succeeds cleanly on strict host.
        let env = build_signed_wit_envelope(
            "alert-normalizer-strict-ok",
            "l1-alert-plugin",
            WitOperation::NormalizeAlert,
            JSON_ALERT_NORMALIZER_WAT,
            key_id,
            secret,
        );
        let res = strict_host
            .invoke_signed_wit(
                &env,
                &contract,
                WitOperation::NormalizeAlert,
                r#"{"service":"api","severity":"CRITICAL"}"#,
            )
            .expect("verified signed envelope must succeed on strict host");
        assert!(res.output.contains(r#""severity":"critical""#));
        assert_eq!(strict_host.metrics().invocations_total(), 1);

        // One-shot production-safe `invoke_json_signed` enforces strict trust policy.
        let signed_policy = PluginTrustPolicy::new().with_hmac_key(key_id, secret.to_vec());
        let signed_ok = PluginHost::invoke_json_signed(
            &env,
            signed_policy,
            Some(&contract),
            "normalize_alert",
            r#"{"service":"api","severity":"CRITICAL"}"#,
            None,
        )
        .expect("invoke_json_signed must succeed for valid signed envelope");
        assert!(signed_ok.output.contains(r#""severity":"critical""#));

        // Tampered envelope must be rejected by `invoke_json_signed`.
        let mut tampered = env.clone();
        tampered.wasm_bytes.push(b' ');
        let signed_policy_2 = PluginTrustPolicy::new().with_hmac_key(key_id, secret.to_vec());
        let err = PluginHost::invoke_json_signed(
            &tampered,
            signed_policy_2,
            Some(&contract),
            "normalize_alert",
            "{}",
            None,
        )
        .expect_err("invoke_json_signed must reject tampered envelope");
        assert!(matches!(err, PluginError::DigestMismatch { .. }));
    }

    #[test]
    fn json_abi_rejects_u32_wraparound_oob_and_oversized_output_lengths() {
        let _env_guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let limits = SandboxLimits::default();

        // 1. Integer wrap-around: (out_ptr = u32::MAX, out_len = 16).
        let wrap_wat = r#"
        (module
          (memory (export "memory") 1 1)
          (func (export "alloc") (param i32) (result i32) (i32.const 16))
          (func (export "wrap_out") (param i32 i32) (result i64)
            (i64.or
              (i64.shl (i64.extend_i32_u (i32.const -1)) (i64.const 32))
              (i64.const 16)
            )
          )
        )
        "#;
        let err = PluginHost::invoke_json(wrap_wat.as_bytes(), "wrap_out", "{}", &limits)
            .expect_err("u32::MAX + 16 wrap-around must be rejected");
        assert!(
            matches!(err, PluginError::MemoryBoundsViolation(ref msg) if msg.contains("overflow")),
            "expected MemoryBoundsViolation overflow error, got {err:?}"
        );

        // 2. Explicit out-of-bounds: (out_ptr = 999999, out_len = 64).
        let oob_wat = r#"
        (module
          (memory (export "memory") 1 1)
          (func (export "alloc") (param i32) (result i32) (i32.const 16))
          (func (export "oob_out") (param i32 i32) (result i64)
            (i64.or
              (i64.shl (i64.const 999999) (i64.const 32))
              (i64.const 64)
            )
          )
        )
        "#;
        let err = PluginHost::invoke_json(oob_wat.as_bytes(), "oob_out", "{}", &limits)
            .expect_err("(999999, 64) out-of-bounds slice must be rejected");
        assert!(
            matches!(err, PluginError::MemoryBoundsViolation(ref msg) if msg.contains("exceeds linear memory size")),
            "expected MemoryBoundsViolation size error, got {err:?}"
        );

        // 3. Oversized output payload: out_len = DEFAULT_MAX_OUTPUT_BYTES + 1 (even if memory is large enough).
        let oversized_len = DEFAULT_MAX_OUTPUT_BYTES + 1;
        let oversized_wat = format!(
            r#"
            (module
              (memory (export "memory") 8 8)
              (func (export "alloc") (param i32) (result i32) (i32.const 16))
              (func (export "huge_out") (param i32 i32) (result i64)
                (i64.const {oversized_len})
              )
            )
            "#
        );
        let err = PluginHost::invoke_json(oversized_wat.as_bytes(), "huge_out", "{}", &limits)
            .expect_err("oversized output length must be rejected");
        assert!(
            matches!(
                err,
                PluginError::OutputTooLarge {
                    limit_bytes,
                    requested_bytes,
                } if limit_bytes == DEFAULT_MAX_OUTPUT_BYTES && requested_bytes == oversized_len
            ),
            "expected OutputTooLarge, got {err:?}"
        );

        // 4. Maliciously huge u32::MAX output length (no OOM allocation attempt).
        let max_len_wat = r#"
        (module
          (memory (export "memory") 1 1)
          (func (export "alloc") (param i32) (result i32) (i32.const 16))
          (func (export "max_len_out") (param i32 i32) (result i64)
            (i64.extend_i32_u (i32.const -1))
          )
        )
        "#;
        let err = PluginHost::invoke_json(max_len_wat.as_bytes(), "max_len_out", "{}", &limits)
            .expect_err("u32::MAX output length must be rejected without OOM");
        assert!(
            matches!(
                err,
                PluginError::OutputTooLarge {
                    limit_bytes,
                    requested_bytes,
                } if limit_bytes == DEFAULT_MAX_OUTPUT_BYTES && requested_bytes == u32::MAX as usize
            ),
            "expected OutputTooLarge for u32::MAX, got {err:?}"
        );

        // 5. Custom tighter max_output_bytes cap is enforced.
        let tight_limits = SandboxLimits {
            max_output_bytes: 32,
            ..SandboxLimits::default()
        };
        let tight_wat = r#"
        (module
          (memory (export "memory") 1 1)
          (func (export "alloc") (param i32) (result i32) (i32.const 16))
          (func (export "over_cap") (param i32 i32) (result i64)
            (i64.const 33)
          )
        )
        "#;
        let err = PluginHost::invoke_json(tight_wat.as_bytes(), "over_cap", "{}", &tight_limits)
            .expect_err("output length > custom max_output_bytes must be rejected");
        assert!(
            matches!(
                err,
                PluginError::OutputTooLarge {
                    limit_bytes: 32,
                    requested_bytes: 33,
                }
            ),
            "expected OutputTooLarge(32, 33), got {err:?}"
        );
    }

    #[test]
    fn verify_envelope_rejects_oversized_module_and_empty_hmac_secret() {
        let manifest = PluginManifest {
            name: "oversized-envelope-plugin".to_string(),
            version: "1.17.0".to_string(),
            wit_package: "intermind:plugin@1.1.0".to_string(),
            world: "l1-alert-plugin".to_string(),
            operations: vec!["normalize_alert".to_string()],
            imports: Vec::new(),
            sha256: None,
        };

        let oversized_bytes = vec![0u8; MAX_MODULE_BYTES + 1];
        let oversized_envelope = SignedPluginEnvelope {
            manifest: manifest.clone(),
            wasm_bytes: oversized_bytes,
            sha256_hex: "0".repeat(64),
            key_id: "key-1".to_string(),
            hmac_sha256_hex: "0".repeat(64),
        };
        let policy = PluginTrustPolicy::new().with_hmac_key("key-1", b"non-empty-secret".to_vec());
        let err = policy
            .verify_envelope(&oversized_envelope)
            .expect_err("oversized envelope must be rejected");
        assert!(
            matches!(
                err,
                PluginError::ModuleTooLarge {
                    size_bytes,
                    max_bytes,
                    ..
                } if size_bytes == MAX_MODULE_BYTES + 1 && max_bytes == MAX_MODULE_BYTES
            ),
            "expected ModuleTooLarge, got {err:?}"
        );

        let small_bytes = JSON_ALERT_NORMALIZER_WAT.as_bytes().to_vec();
        let empty_key_envelope = SignedPluginEnvelope::sign(manifest, small_bytes, "empty-key", b"");
        let empty_key_policy = PluginTrustPolicy::new().with_hmac_key("empty-key", Vec::new());
        let err = empty_key_policy
            .verify_envelope(&empty_key_envelope)
            .expect_err("empty registered HMAC key must be rejected");
        assert!(
            matches!(
                err,
                PluginError::UntrustedSigner { ref key_id } if key_id == "empty-key"
            ),
            "expected UntrustedSigner, got {err:?}"
        );
    }

    #[test]
    fn concurrent_plugin_host_execution_maintains_per_call_isolation() {
        let host = PluginHost::default_sandbox().expect("host init");
        let plugin = host
            .compile_wat("alert_severity_scorer", ALERT_SEVERITY_SCORER_WAT)
            .expect("compile scorer");

        std::thread::scope(|s| {
            let handles: Vec<_> = (0..8usize)
                .map(|tid| {
                    let host = &host;
                    let plugin = &plugin;
                    s.spawn(move || {
                        for iter in 0..20usize {
                            // Per-call Store isolation must reset the internal counter to 0 each call.
                            let counter = host
                                .call_typed::<(), i32>(plugin, "bump_counter", ())
                                .expect("bump_counter under contention");
                            assert_eq!(
                                counter.output, 1,
                                "thread {tid} iter {iter} observed leaked global counter state"
                            );

                            let scored = host
                                .call_i32_4(plugin, "score_alert", 800, 1500, 95, 1)
                                .expect("score_alert under contention");
                            assert_eq!(scored.output, 100);
                            assert!(scored.fuel_consumed > 0);
                        }
                    })
                })
                .collect();

            for handle in handles {
                handle.join().expect("worker thread panicked");
            }
        });
    }

    #[test]
    fn wasm_stack_limits_reject_zero_and_trap_deep_recursion() {
        let zero_limits = SandboxLimits {
            max_wasm_stack_bytes: 0,
            ..SandboxLimits::default()
        };
        let err = match PluginHost::new(zero_limits) {
            Ok(_) => panic!("zero max_wasm_stack_bytes must be rejected"),
            Err(e) => e,
        };
        assert!(
            matches!(err, PluginError::EngineInit(_)),
            "expected EngineInit for zero stack limit, got {err:?}"
        );

        let recurse_wat = r#"
        (module
          (func (export "recurse") (param $n i32) (result i32)
            (if (result i32) (i32.le_s (local.get $n) (i32.const 0))
              (then (i32.const 0))
              (else
                (i32.add
                  (i32.const 1)
                  (call 0 (i32.sub (local.get $n) (i32.const 1)))
                )
              )
            )
          )
        )
        "#;

        let tight_limits = SandboxLimits {
            fuel_budget: 10_000_000,
            max_wasm_stack_bytes: 4096,
            ..SandboxLimits::default()
        };
        let host = PluginHost::new(tight_limits).expect("host with tight stack limit");
        let plugin = host
            .compile_wat("deep_recursion_adversary", recurse_wat)
            .expect("compile recursive module");

        // Shallow recursion within the 4096-byte stack limit (depth 16 max) must succeed.
        let ok = host
            .call_i32(&plugin, "recurse", 5)
            .expect("shallow recursion must succeed");
        assert_eq!(ok.output, 5);

        // Deep recursion exceeds the configured stack limit despite huge fuel budget.
        let err = host
            .call_i32(&plugin, "recurse", 200)
            .expect_err("deep recursion must trap on stack overflow");
        match err {
            PluginError::Execution(ref msg) => {
                let lower = msg.to_ascii_lowercase();
                assert!(
                    lower.contains("stack"),
                    "expected stack overflow trap message, got {msg:?}"
                );
            }
            other => panic!("expected PluginError::Execution (stack overflow), got {other:?}"),
        }
    }

    #[test]
    fn invoke_json_helpers_fail_closed_in_production_env() {
        let _env_guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let limits = SandboxLimits::default();
        let input = r#"{"service":"api","severity":"info"}"#;

        for (intermind_env, app_env) in [
            (Some("production"), None),
            (Some("prod"), None),
            (Some("  PROD  "), None),
            (None, Some("production")),
            (None, Some("prod")),
        ] {
            let _g1 = EnvVarGuard::set("INTERMIND_ENV", intermind_env);
            let _g2 = EnvVarGuard::set("APP_ENV", app_env);

            // Pass invalid bytes to prove rejection occurs BEFORE compilation.
            let err = PluginHost::invoke_json(b"not-valid-wasm", "normalize_alert", input, &limits)
                .expect_err("invoke_json must reject unsigned invocation in production");
            assert!(
                matches!(
                    err,
                    PluginError::UnsignedPluginRejected { ref plugin } if plugin == "normalize_alert"
                ),
                "expected UnsignedPluginRejected for ({intermind_env:?}, {app_env:?}), got {err:?}"
            );

            let err = PluginHost::invoke_json_with_digest(
                b"not-valid-wasm",
                "normalize_alert",
                input,
                None,
                &limits,
            )
            .expect_err("invoke_json_with_digest must reject unsigned invocation in production");
            assert!(
                matches!(
                    err,
                    PluginError::UnsignedPluginRejected { ref plugin } if plugin == "normalize_alert"
                ),
                "expected UnsignedPluginRejected for ({intermind_env:?}, {app_env:?}), got {err:?}"
            );
        }

        // Unset and dev modes continue to work.
        for (intermind_env, app_env) in [(None, None), (Some("dev"), None), (None, Some("development"))] {
            let _g1 = EnvVarGuard::set("INTERMIND_ENV", intermind_env);
            let _g2 = EnvVarGuard::set("APP_ENV", app_env);

            let ok = PluginHost::invoke_json(
                JSON_ALERT_NORMALIZER_WAT.as_bytes(),
                "normalize_alert",
                input,
                &limits,
            )
            .expect("invoke_json must succeed outside production");
            assert!(ok.output.contains(r#""valid_envelope":true"#));

            let digest = sha256_hex(JSON_ALERT_NORMALIZER_WAT.as_bytes());
            let ok = PluginHost::invoke_json_with_digest(
                JSON_ALERT_NORMALIZER_WAT.as_bytes(),
                "normalize_alert",
                input,
                Some(&digest),
                &limits,
            )
            .expect("invoke_json_with_digest must succeed outside production");
            assert!(ok.output.contains(r#""valid_envelope":true"#));
        }
    }
}
