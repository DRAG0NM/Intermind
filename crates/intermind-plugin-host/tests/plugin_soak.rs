use std::sync::Arc;
use std::thread;

use intermind_plugin_host::{
    PluginError, PluginHost, PluginManifest, PluginTrustPolicy, SignedPluginEnvelope,
    ALERT_SEVERITY_SCORER_WAT, INFINITE_LOOP_ADVERSARY_WAT, MEMORY_BOMB_ADVERSARY_WAT,
};

const STACK_BOMB_ADVERSARY_WAT: &str = r#"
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

fn sign_envelope(name: &str, wat: &str, key_id: &str, secret: &[u8]) -> SignedPluginEnvelope {
    let manifest = PluginManifest {
        name: name.to_string(),
        version: "1.30.0".to_string(),
        wit_package: "intermind:plugin@1.1.0".to_string(),
        world: "l1-soak-plugin".to_string(),
        operations: vec!["soak".to_string()],
        imports: Vec::new(),
        sha256: None,
    };
    SignedPluginEnvelope::sign(manifest, wat.as_bytes().to_vec(), key_id, secret)
}

#[test]
fn concurrent_2000_invocation_strict_plugin_host_soak() {
    const THREADS: usize = 8;
    const ITERS_PER_THREAD: usize = 250;
    const TOTAL_INVOCATIONS: u64 = (THREADS * ITERS_PER_THREAD) as u64;

    let key_id = "soak-hmac-k1";
    let secret = b"intermind-v130-wasm-soak-signing-key";

    let env_benign = sign_envelope("benign-scorer", ALERT_SEVERITY_SCORER_WAT, key_id, secret);
    let env_fuel = sign_envelope("fuel-bomb", INFINITE_LOOP_ADVERSARY_WAT, key_id, secret);
    let env_mem = sign_envelope("mem-bomb", MEMORY_BOMB_ADVERSARY_WAT, key_id, secret);
    let env_stack = sign_envelope("stack-bomb", STACK_BOMB_ADVERSARY_WAT, key_id, secret);

    let policy = PluginTrustPolicy::new()
        .with_hmac_key(key_id, secret.to_vec())
        .with_allowed_digest(&env_benign.sha256_hex)
        .with_allowed_digest(&env_fuel.sha256_hex)
        .with_allowed_digest(&env_mem.sha256_hex)
        .with_allowed_digest(&env_stack.sha256_hex);

    let host = Arc::new(PluginHost::new_strict(policy).expect("strict plugin host init"));
    assert!(host.require_signed());

    let benign = Arc::new(
        host.compile_signed_envelope(&env_benign, None)
            .expect("compile signed benign plugin"),
    );
    let fuel_bomb = Arc::new(
        host.compile_signed_envelope(&env_fuel, None)
            .expect("compile signed fuel bomb"),
    );
    let mem_bomb = Arc::new(
        host.compile_signed_envelope(&env_mem, None)
            .expect("compile signed memory bomb"),
    );
    let stack_bomb = Arc::new(
        host.compile_signed_envelope(&env_stack, None)
            .expect("compile signed stack bomb"),
    );

    let mut handles = Vec::with_capacity(THREADS);
    for tid in 0..THREADS {
        let host = Arc::clone(&host);
        let benign = Arc::clone(&benign);
        let fuel_bomb = Arc::clone(&fuel_bomb);
        let mem_bomb = Arc::clone(&mem_bomb);
        let stack_bomb = Arc::clone(&stack_bomb);

        handles.push(thread::spawn(move || {
            let mut local_benign = 0u64;
            let mut local_fuel = 0u64;
            let mut local_mem = 0u64;
            let mut local_stack = 0u64;

            for iter in 0..ITERS_PER_THREAD {
                match (tid + iter) % 4 {
                    0 => {
                        // Vary inputs deterministically and verify exact output with zero leakage.
                        let (err_bp, lat_ms, cpu_pct, is_prod, expected) = match iter % 3 {
                            0 => (0, 20, 15, 0, 0),
                            1 => (150, 350, 75, 1, 65),
                            _ => (800, 1500, 95, 1, 100),
                        };
                        let res = host
                            .call_i32_4(&benign, "score_alert", err_bp, lat_ms, cpu_pct, is_prod)
                            .expect("benign plugin must succeed");
                        assert_eq!(
                            res.output, expected,
                            "thread {tid} iter {iter}: unexpected benign output"
                        );
                        assert!(res.fuel_consumed > 0);
                        local_benign += 1;
                    }
                    1 => {
                        let err = host
                            .call_i32(&fuel_bomb, "spin", iter as i32)
                            .expect_err("infinite loop must exhaust fuel");
                        assert!(
                            matches!(err, PluginError::FuelExhausted { .. }),
                            "thread {tid} iter {iter}: expected FuelExhausted, got {err:?}"
                        );
                        local_fuel += 1;
                    }
                    2 => {
                        // Request 128 pages (8 MiB) exceeding 4 MiB cap -> memory.grow returns -1 safely.
                        let res = host
                            .call_i32(&mem_bomb, "allocate_pages", 128)
                            .expect("memory bomb must fail growth cleanly without crashing host");
                        assert_eq!(
                            res.output, -1,
                            "thread {tid} iter {iter}: expected memory.grow denial (-1), got {}",
                            res.output
                        );
                        local_mem += 1;
                    }
                    _ => {
                        // Default max_wasm_stack_bytes=256 KiB caps recursion at 1024 frames.
                        let err = host
                            .call_i32(&stack_bomb, "recurse", 2_500)
                            .expect_err("deep recursion must trap cleanly with stack overflow");
                        match err {
                            PluginError::Execution(ref msg) => {
                                assert!(
                                    msg.to_ascii_lowercase().contains("stack"),
                                    "thread {tid} iter {iter}: expected stack overflow trap, got {msg:?}"
                                );
                            }
                            other => panic!(
                                "thread {tid} iter {iter}: expected PluginError::Execution (stack), got {other:?}"
                            ),
                        }
                        local_stack += 1;
                    }
                }
            }

            (local_benign, local_fuel, local_mem, local_stack)
        }));
    }

    let mut total_benign = 0u64;
    let mut total_fuel = 0u64;
    let mut total_mem = 0u64;
    let mut total_stack = 0u64;

    for handle in handles {
        let (b, f, m, s) = handle.join().expect("soak worker thread panicked");
        total_benign += b;
        total_fuel += f;
        total_mem += m;
        total_stack += s;
    }

    assert_eq!(total_benign, 500);
    assert_eq!(total_fuel, 500);
    assert_eq!(total_mem, 500);
    assert_eq!(total_stack, 500);
    assert_eq!(total_benign + total_fuel + total_mem + total_stack, TOTAL_INVOCATIONS);

    let snap = host.metrics_snapshot();
    assert_eq!(
        snap.invocations_total,
        total_benign + total_mem,
        "invocations_total mismatch: {snap:?}"
    );
    assert_eq!(
        snap.denied_total,
        total_fuel + total_stack,
        "denied_total mismatch: {snap:?}"
    );
    assert_eq!(
        snap.invocations_total + snap.denied_total,
        TOTAL_INVOCATIONS,
        "total executions must equal {TOTAL_INVOCATIONS}: {snap:?}"
    );
    assert!(snap.fuel_consumed_total > 0);

    // Confirm unsigned compile path remains strictly blocked on this host (after exact soak count check).
    let err = match host.compile_wat("unsigned-probe", ALERT_SEVERITY_SCORER_WAT) {
        Ok(_) => panic!("strict host must reject unsigned compile_wat"),
        Err(e) => e,
    };
    assert!(matches!(err, PluginError::UnsignedPluginRejected { .. }));

    eprintln!(
        "[plugin_soak] total={} benign_ok={} mem_denied_safely={} fuel_exhausted={} stack_trapped={} metrics_invocations={} metrics_denials={} fuel_total={}",
        TOTAL_INVOCATIONS,
        total_benign,
        total_mem,
        total_fuel,
        total_stack,
        snap.invocations_total,
        snap.denied_total,
        snap.fuel_consumed_total,
    );
}
