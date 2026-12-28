use std::panic::{catch_unwind, AssertUnwindSafe};
use std::time::Instant;

use intermind_plugin_host::{
    PluginError, PluginHost, PluginManifest, PluginTrustPolicy, SignedPluginEnvelope,
    ALERT_SEVERITY_SCORER_WAT,
};

const TARGET_MALFORMED_INPUTS: usize = 1_000;
const KEY_ID: &str = "fuzz-hmac-k1";
const SECRET: &[u8] = b"intermind-v136-wasm-binary-fuzz-signing-key";
const MAX_MODULE_BYTES: usize = 512 * 1024;

/// Deterministic SplitMix64 PRNG for 100% reproducible adversarial fuzz runs.
#[derive(Clone)]
struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Self {
        Self(seed.wrapping_add(0x9E37_79B9_7F4A_7C15))
    }

    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn next_usize(&mut self, upper: usize) -> usize {
        if upper == 0 {
            0
        } else {
            (self.next_u64() as usize) % upper
        }
    }

    fn next_bytes(&mut self, len: usize) -> Vec<u8> {
        let mut out = Vec::with_capacity(len);
        while out.len() < len {
            let chunk = self.next_u64().to_le_bytes();
            let take = (len - out.len()).min(chunk.len());
            out.extend_from_slice(&chunk[..take]);
        }
        out
    }
}

fn sign_bytes(name: &str, bytes: Vec<u8>, key_id: &str, secret: &[u8]) -> SignedPluginEnvelope {
    let manifest = PluginManifest {
        name: name.to_string(),
        version: "1.36.0".to_string(),
        wit_package: "intermind:plugin@1.1.0".to_string(),
        world: "l1-fuzz-plugin".to_string(),
        operations: vec!["score_alert".to_string()],
        imports: Vec::new(),
        sha256: None,
    };
    SignedPluginEnvelope::sign(manifest, bytes, key_id, secret)
}

fn encode_uleb128(mut value: u64, out: &mut Vec<u8>) {
    loop {
        let mut byte = (value & 0x7F) as u8;
        value >>= 7;
        if value != 0 {
            byte |= 0x80;
        }
        out.push(byte);
        if value == 0 {
            break;
        }
    }
}

/// Build a minimal valid Wasm binary with a custom memory section declaration.
fn wasm_with_memory(flags: u8, min_pages: u64, max_pages: Option<u64>) -> Vec<u8> {
    let mut mem_sec = Vec::new();
    mem_sec.push(0x01); // 1 memory entry
    mem_sec.push(flags);
    encode_uleb128(min_pages, &mut mem_sec);
    if let Some(max) = max_pages {
        encode_uleb128(max, &mut mem_sec);
    }

    let mut wasm = vec![0x00, 0x61, 0x73, 0x6D, 0x01, 0x00, 0x00, 0x00];
    wasm.push(0x05); // Memory section ID
    encode_uleb128(mem_sec.len() as u64, &mut wasm);
    wasm.extend_from_slice(&mem_sec);
    wasm
}

/// Build a minimal valid Wasm binary containing a single function body with arbitrary opcodes.
fn wasm_with_code_body(body: &[u8]) -> Vec<u8> {
    let mut wasm = vec![0x00, 0x61, 0x73, 0x6D, 0x01, 0x00, 0x00, 0x00];

    // Type section: () -> ()
    wasm.extend_from_slice(&[0x01, 0x04, 0x01, 0x60, 0x00, 0x00]);
    // Function section: 1 function of type 0
    wasm.extend_from_slice(&[0x03, 0x02, 0x01, 0x00]);
    // Code section: 1 body with 0 locals + `body`
    let mut func_body = vec![0x00]; // 0 local decls
    func_body.extend_from_slice(body);

    let mut code_sec = Vec::new();
    code_sec.push(0x01); // 1 body
    encode_uleb128(func_body.len() as u64, &mut code_sec);
    code_sec.extend_from_slice(&func_body);

    wasm.push(0x0A); // Code section ID
    encode_uleb128(code_sec.len() as u64, &mut wasm);
    wasm.extend_from_slice(&code_sec);
    wasm
}

/// Build a minimal Wasm binary importing `wasi_snapshot_preview1::fd_write`.
fn wasm_with_wasi_import() -> Vec<u8> {
    let mut wasm = vec![0x00, 0x61, 0x73, 0x6D, 0x01, 0x00, 0x00, 0x00];
    // Type section: (i32, i32, i32, i32) -> (i32)
    wasm.extend_from_slice(&[0x01, 0x08, 0x01, 0x60, 0x04, 0x7F, 0x7F, 0x7F, 0x7F, 0x01, 0x7F]);
    // Import section
    let module = b"wasi_snapshot_preview1";
    let field = b"fd_write";
    let mut imp = Vec::new();
    imp.push(0x01); // 1 import
    encode_uleb128(module.len() as u64, &mut imp);
    imp.extend_from_slice(module);
    encode_uleb128(field.len() as u64, &mut imp);
    imp.extend_from_slice(field);
    imp.push(0x00); // func import
    imp.push(0x00); // type index 0
    wasm.push(0x02); // Import section ID
    encode_uleb128(imp.len() as u64, &mut wasm);
    wasm.extend_from_slice(&imp);
    wasm
}

fn expect_compile_err<T>(res: Result<T, PluginError>, msg: &str) -> PluginError {
    match res {
        Ok(_) => panic!("{msg}"),
        Err(err) => err,
    }
}

fn verify_benign_plugin_runs(host: &PluginHost, env_benign: &SignedPluginEnvelope) {
    let compiled = host
        .compile_signed_envelope(env_benign, None)
        .expect("valid signed benign plugin must still compile after fuzz soak");

    let calm = host
        .call_i32_4(&compiled, "score_alert", 0, 20, 15, 0)
        .expect("benign calm call failed");
    assert_eq!(calm.output, 0);
    assert!(calm.fuel_consumed > 0);

    let warn = host
        .call_i32_4(&compiled, "score_alert", 150, 350, 75, 1)
        .expect("benign warn call failed");
    assert_eq!(warn.output, 65);

    let critical = host
        .call_i32_4(&compiled, "score_alert", 800, 1500, 95, 1)
        .expect("benign critical call failed");
    assert_eq!(critical.output, 100);
}

#[derive(Default)]
struct CategoryStats {
    corrupt_magic: usize,
    bad_version: usize,
    truncated_or_leb128: usize,
    huge_memory: usize,
    invalid_opcode_or_import: usize,
    oversized: usize,
    tampered_hmac: usize,
    untrusted_or_revoked_digest: usize,
    unsigned_rejected: usize,
    random_bitflips_rejected: usize,
    benign_constant_flips_sandboxed: usize,
    compile_errors: usize,
    instantiate_or_runtime_errors: usize,
    policy_errors: usize,
}

impl CategoryStats {
    fn total_rejected(&self) -> usize {
        self.corrupt_magic
            + self.bad_version
            + self.truncated_or_leb128
            + self.huge_memory
            + self.invalid_opcode_or_import
            + self.oversized
            + self.tampered_hmac
            + self.untrusted_or_revoked_digest
            + self.unsigned_rejected
            + self.random_bitflips_rejected
    }
}

fn record_err_kind(stats: &mut CategoryStats, err: &PluginError) {
    match err {
        PluginError::Compile { .. } | PluginError::DisallowedImport { .. } => {
            stats.compile_errors += 1;
        }
        PluginError::Instantiate(_)
        | PluginError::MemoryLimitExceeded { .. }
        | PluginError::FuelExhausted { .. }
        | PluginError::Execution(_) => {
            stats.instantiate_or_runtime_errors += 1;
        }
        PluginError::ModuleTooLarge { .. }
        | PluginError::DigestMismatch { .. }
        | PluginError::InvalidDigest(_)
        | PluginError::RevokedPlugin { .. }
        | PluginError::UntrustedDigest { .. }
        | PluginError::UntrustedSigner { .. }
        | PluginError::SignatureInvalid { .. }
        | PluginError::UnsignedPluginRejected { .. }
        | PluginError::TrustPolicyRequired
        | PluginError::ContractViolation(_) => {
            stats.policy_errors += 1;
        }
        other => panic!("unexpected error variant during fuzz soak: {other:?}"),
    }
}

#[test]
fn wasm_binary_adversarial_fuzz_1000_modules_zero_panics() {
    let started = Instant::now();
    let mut rng = Rng::new(0x1360_FA22_B1A9_0001);

    // Compile the real benign WAT plugin to genuine binary Wasm bytes via `wat`.
    let benign_wasm =
        wat::parse_str(ALERT_SEVERITY_SCORER_WAT).expect("parse benign scorer WAT to binary Wasm");
    assert!(
        benign_wasm.starts_with(b"\0asm\x01\x00\x00\x00"),
        "expected valid Wasm binary header"
    );

    let env_benign = sign_bytes("benign-scorer", benign_wasm.clone(), KEY_ID, SECRET);
    let revoked_bytes = wat::parse_str(r#"(module (func (export "nop") (result i32) (i32.const 0)))"#)
        .expect("parse revoked dummy WAT");
    let env_revoked = sign_bytes("revoked-plugin", revoked_bytes, KEY_ID, SECRET);

    // Strict pinned host: enforces HMAC signature + SHA-256 allowlist + revocation list.
    let pinned_policy = PluginTrustPolicy::new()
        .with_hmac_key(KEY_ID, SECRET.to_vec())
        .with_allowed_digest(&env_benign.sha256_hex)
        .with_revoked_digest(&env_revoked.sha256_hex);
    let strict_pinned_host =
        PluginHost::new_strict(pinned_policy).expect("strict pinned host init");
    assert!(strict_pinned_host.require_signed());

    // Strict parser-fuzz host: requires valid HMAC signature with empty allowlist so signed
    // malformed Wasm binaries genuinely reach `wasmi::Module::new` and instantiation checks.
    let parser_policy = PluginTrustPolicy::new().with_hmac_key(KEY_ID, SECRET.to_vec());
    let strict_parser_host =
        PluginHost::new_strict(parser_policy).expect("strict parser host init");
    assert!(strict_parser_host.require_signed());

    let mut stats = CategoryStats::default();

    let compile_strict_catch = |host: &PluginHost, env: &SignedPluginEnvelope| {
        catch_unwind(AssertUnwindSafe(|| host.compile_signed_envelope(env, None)))
            .expect("PluginHost::compile_signed_envelope panicked on adversarial input")
    };

    // 1. Corrupt magic bytes (50 cases).
    for i in 0..50usize {
        let mut bytes = benign_wasm.clone();
        match i % 5 {
            0 => bytes.truncate(i % 4), // empty or 1..3 byte magic
            1 => bytes[0] ^= 0xFF,
            2 => bytes[..4].copy_from_slice(b"wasm"),
            3 => bytes[..4].copy_from_slice(b"\x7FELF"),
            _ => {
                let idx = rng.next_usize(4);
                bytes[idx] ^= (1u8 << rng.next_usize(8)) | 0x01;
            }
        }
        let env = sign_bytes(&format!("bad-magic-{i}"), bytes, KEY_ID, SECRET);
        let err = expect_compile_err(
            compile_strict_catch(&strict_parser_host, &env),
            "corrupt magic Wasm must be rejected",
        );
        record_err_kind(&mut stats, &err);
        stats.corrupt_magic += 1;
    }

    // 2. Bad Wasm versions (30 cases).
    let fixed_bad_versions: [u32; 6] = [0, 2, 3, 0x0001_0001, 0x8000_0000, u32::MAX];
    for i in 0..30usize {
        let mut bytes = benign_wasm.clone();
        let ver = if i < fixed_bad_versions.len() {
            fixed_bad_versions[i]
        } else {
            let mut v = rng.next_u64() as u32;
            if v == 1 {
                v = 2;
            }
            v
        };
        bytes[4..8].copy_from_slice(&ver.to_le_bytes());
        let env = sign_bytes(&format!("bad-ver-{i}"), bytes, KEY_ID, SECRET);
        let err = expect_compile_err(
            compile_strict_catch(&strict_parser_host, &env),
            "bad Wasm version must be rejected",
        );
        record_err_kind(&mut stats, &err);
        stats.bad_version += 1;
    }

    // 3. Truncated section headers & malformed LEB128 varints (150 cases).
    let mut trunc_cursor = 9usize; // skip valid 8-byte empty Wasm module header
    for i in 0..150usize {
        let bytes = match i % 5 {
            0 => {
                // Truncate real compiled Wasm binary strictly inside a section body.
                let cut = loop {
                    let c = trunc_cursor;
                    trunc_cursor += 1;
                    if trunc_cursor >= benign_wasm.len() {
                        trunc_cursor = 9;
                    }
                    let probe = sign_bytes("probe", benign_wasm[..c].to_vec(), KEY_ID, SECRET);
                    if strict_parser_host.compile_signed_envelope(&probe, None).is_err() {
                        break c;
                    }
                };
                benign_wasm[..cut].to_vec()
            }
            1 => {
                // Non-terminating LEB128 section length (all continuation bits set).
                let mut b = vec![0x00, 0x61, 0x73, 0x6D, 0x01, 0x00, 0x00, 0x00, 0x01];
                let count = 6 + (i % 24);
                b.extend(std::iter::repeat_n(0x80u8, count));
                b
            }
            2 => {
                // Overlong / overflowing LEB128 section size (u64::MAX).
                let mut b = vec![0x00, 0x61, 0x73, 0x6D, 0x01, 0x00, 0x00, 0x00];
                b.push(1 + (i % 12) as u8);
                encode_uleb128(u64::MAX, &mut b);
                b.extend_from_slice(&[0x01, 0x02, 0x03]);
                b
            }
            3 => {
                // Valid header + section id claiming more bytes than present.
                let mut b = vec![0x00, 0x61, 0x73, 0x6D, 0x01, 0x00, 0x00, 0x00];
                b.push(0x0A); // Code section
                encode_uleb128(4096 + (i as u64) * 17, &mut b);
                b.extend_from_slice(&rng.next_bytes(1 + (i % 12)));
                b
            }
            _ => {
                // Corrupt section IDs (13..=255 invalid in MVP Wasm).
                let mut b = vec![0x00, 0x61, 0x73, 0x6D, 0x01, 0x00, 0x00, 0x00];
                b.push((13 + (i % 242)) as u8);
                b.push(0x01);
                b.push(0x00);
                b
            }
        };
        let env = sign_bytes(&format!("trunc-leb-{i}"), bytes, KEY_ID, SECRET);
        let err = expect_compile_err(
            compile_strict_catch(&strict_parser_host, &env),
            "truncated/malformed LEB128 Wasm must be rejected",
        );
        record_err_kind(&mut stats, &err);
        stats.truncated_or_leb128 += 1;
    }

    // 4. Huge declared linear memory & invalid memory flags (40 cases).
    for i in 0..40usize {
        let bytes = match i % 6 {
            0 => wasm_with_memory(0x00, 65_536, None), // 4 GiB min (exceeds 4 MiB StoreLimits)
            1 => wasm_with_memory(0x01, 65_536, Some(65_536)), // 4 GiB min & max
            2 => wasm_with_memory(0x00, 65_537 + (i as u64), None), // > Wasm32 max pages
            3 => wasm_with_memory(0x01, 1024, Some(64)), // min > max
            4 => wasm_with_memory(0x04, 1, None), // memory64 flag (disabled)
            _ => wasm_with_memory(0x00, 256 + (i as u64) * 16, None), // 16+ MiB min (> 4 MiB cap)
        };
        let env = sign_bytes(&format!("huge-mem-{i}"), bytes, KEY_ID, SECRET);
        let res = compile_strict_catch(&strict_parser_host, &env);
        let err = match res {
            Err(e) => e,
            Ok(compiled) => {
                // Valid Wasm32 memory header >= 4 MiB may pass compile and MUST fail cleanly on instantiate.
                catch_unwind(AssertUnwindSafe(|| {
                    strict_parser_host.call_i32(&compiled, "noop", 0)
                }))
                .expect("instantiating huge-memory Wasm panicked")
                .expect_err("huge-memory Wasm must be rejected by StoreLimits at instantiation")
            }
        };
        record_err_kind(&mut stats, &err);
        stats.huge_memory += 1;
    }

    // 5. Invalid opcodes, malformed bodies, and disallowed WASI imports (80 cases).
    let invalid_opcodes: &[&[u8]] = &[
        &[0xFE, 0xFF, 0x0B],             // invalid atomic sub-opcode
        &[0xFC, 0xFF, 0x0B],             // invalid misc prefix opcode
        &[0xFD, 0xFF, 0xFF, 0x0B],       // invalid SIMD opcode
        &[0x0C, 0xFF, 0x0B],             // invalid branch depth
        &[0x10, 0xFF, 0x0B],             // invalid function index call
        &[0x20, 0x7F, 0x0B],             // out-of-range local.get
        &[0x41, 0x80, 0x80, 0x0B],       // truncated i32.const LEB128
        &[0x04, 0x40, 0x0B],             // unterminated if block
        &[0x0B, 0x0B],                   // extra end opcode
        &[0x00, 0x00],                   // missing function end opcode
        &[0x06, 0x07, 0x08, 0x09, 0x0B], // reserved MVP opcodes
        &[0x41, 0x01, 0x41, 0x02, 0x0B], // unexpected extra stack values
    ];
    for i in 0..80usize {
        let bytes = if i < 10 {
            let mut imp = wasm_with_wasi_import();
            if i > 0 {
                // Keep disallowed import valid so import-check catches every variant.
                let extra = format!("_{i}");
                let mut mutated = vec![0x00, 0x61, 0x73, 0x6D, 0x01, 0x00, 0x00, 0x00];
                mutated.extend_from_slice(&[
                    0x01, 0x04, 0x01, 0x60, 0x00, 0x00,
                ]);
                let mod_name = b"wasi_snapshot_preview1";
                let field_name = format!("fd_write{extra}");
                let mut sec = Vec::new();
                sec.push(0x01);
                encode_uleb128(mod_name.len() as u64, &mut sec);
                sec.extend_from_slice(mod_name);
                encode_uleb128(field_name.len() as u64, &mut sec);
                sec.extend_from_slice(field_name.as_bytes());
                sec.push(0x00);
                sec.push(0x00);
                mutated.push(0x02);
                encode_uleb128(sec.len() as u64, &mut mutated);
                mutated.extend_from_slice(&sec);
                imp = mutated;
            }
            imp
        } else if i < 50 {
            let pattern = invalid_opcodes[i % invalid_opcodes.len()];
            let mut body = pattern.to_vec();
            if i >= 22 {
                body.insert(0, 0x41);
                body.insert(1, (i & 0x7F) as u8);
            }
            wasm_with_code_body(&body)
        } else {
            // Fully random garbage bytes (never a valid Wasm module).
            let mut g = rng.next_bytes(16 + (i % 192));
            if g.starts_with(b"\0asm") {
                g[0] = 0xDE;
            }
            g
        };
        let env = sign_bytes(&format!("bad-op-{i}"), bytes, KEY_ID, SECRET);
        let err = expect_compile_err(
            compile_strict_catch(&strict_parser_host, &env),
            "invalid opcode / disallowed import Wasm must be rejected",
        );
        record_err_kind(&mut stats, &err);
        stats.invalid_opcode_or_import += 1;
    }

    // 6. Oversized modules exceeding `max_module_bytes` (20 cases).
    for i in 0..20usize {
        let size = MAX_MODULE_BYTES + 1 + i * 64;
        let mut oversized = vec![0u8; size];
        oversized[..benign_wasm.len().min(size)]
            .copy_from_slice(&benign_wasm[..benign_wasm.len().min(size)]);
        let env = sign_bytes(&format!("oversized-{i}"), oversized, KEY_ID, SECRET);
        let err = expect_compile_err(
            compile_strict_catch(&strict_pinned_host, &env),
            "oversized module must be rejected",
        );
        assert!(
            matches!(err, PluginError::ModuleTooLarge { size_bytes, max_bytes, .. } if size_bytes == size && max_bytes == MAX_MODULE_BYTES),
            "expected ModuleTooLarge, got {err:?}"
        );
        record_err_kind(&mut stats, &err);
        stats.oversized += 1;
    }

    // 7. Valid Wasm bytes with tampered HMAC signature (60 cases).
    for i in 0..60usize {
        let mut tampered = env_benign.clone();
        let mut sig = tampered.hmac_sha256_hex.into_bytes();
        let pos = rng.next_usize(sig.len());
        sig[pos] = if sig[pos] == b'0' { b'1' } else { b'0' };
        if i % 5 == 0 {
            // Corrupt length/format on a subset.
            sig.truncate(sig.len() - 2);
        }
        tampered.hmac_sha256_hex = String::from_utf8(sig).expect("ascii hex");
        let err = expect_compile_err(
            compile_strict_catch(&strict_pinned_host, &tampered),
            "tampered HMAC signature must be rejected",
        );
        assert!(
            matches!(err, PluginError::SignatureInvalid { .. }),
            "expected SignatureInvalid, got {err:?}"
        );
        record_err_kind(&mut stats, &err);
        stats.tampered_hmac += 1;
    }

    // 8. Valid HMAC with non-allowlisted SHA-256 digest, revoked digest, unknown signer,
    //    digest mismatch, and unsigned rejection paths (70 cases).
    for i in 0..40usize {
        let wat = format!(r#"(module (func (export "f") (result i32) (i32.const {i})))"#);
        let wasm = wat::parse_str(&wat).expect("valid non-allowlisted WAT");
        let env = sign_bytes(&format!("untrusted-digest-{i}"), wasm, KEY_ID, SECRET);
        let err = expect_compile_err(
            compile_strict_catch(&strict_pinned_host, &env),
            "valid HMAC with non-allowlisted SHA-256 must be rejected",
        );
        assert!(
            matches!(err, PluginError::UntrustedDigest { .. }),
            "expected UntrustedDigest, got {err:?}"
        );
        record_err_kind(&mut stats, &err);
        stats.untrusted_or_revoked_digest += 1;
    }
    for i in 0..10usize {
        let err = expect_compile_err(
            compile_strict_catch(&strict_pinned_host, &env_revoked),
            "revoked digest must be rejected",
        );
        assert!(
            matches!(err, PluginError::RevokedPlugin { .. }),
            "expected RevokedPlugin for iter {i}, got {err:?}"
        );
        record_err_kind(&mut stats, &err);
        stats.untrusted_or_revoked_digest += 1;
    }
    for i in 0..10usize {
        let rogue_env = sign_bytes(
            &format!("rogue-signer-{i}"),
            benign_wasm.clone(),
            "unknown-key",
            b"wrong-secret",
        );
        let err = expect_compile_err(
            compile_strict_catch(&strict_pinned_host, &rogue_env),
            "unknown signer must be rejected",
        );
        assert!(
            matches!(err, PluginError::UntrustedSigner { .. }),
            "expected UntrustedSigner, got {err:?}"
        );
        record_err_kind(&mut stats, &err);
        stats.untrusted_or_revoked_digest += 1;
    }
    // Unsigned rejection paths (10 cases).
    for i in 0..10usize {
        let res = match i % 4 {
            0 => catch_unwind(AssertUnwindSafe(|| {
                strict_pinned_host.compile_bytes("unsigned-bin", &benign_wasm)
            })),
            1 => catch_unwind(AssertUnwindSafe(|| {
                strict_pinned_host.compile_bytes_with_digest(
                    "unsigned-digest",
                    &benign_wasm,
                    Some(&env_benign.sha256_hex),
                )
            })),
            2 => catch_unwind(AssertUnwindSafe(|| {
                strict_pinned_host.compile_wat("unsigned-wat", ALERT_SEVERITY_SCORER_WAT)
            })),
            _ => catch_unwind(AssertUnwindSafe(|| {
                strict_pinned_host
                    .invoke_json_bytes(&benign_wasm, "score_alert", "{}")
                    .map(|_| unreachable!("unsigned invoke_json_bytes must fail"))
            })),
        }
        .expect("unsigned rejection path panicked");
        let err = expect_compile_err(res, "strict host must reject unsigned plugin");
        assert!(
            matches!(err, PluginError::UnsignedPluginRejected { .. }),
            "expected UnsignedPluginRejected, got {err:?}"
        );
        record_err_kind(&mut stats, &err);
        stats.unsigned_rejected += 1;
    }

    // 9. Deterministic random bitflips & multi-byte mutations over the real compiled Wasm binary
    //    until we collect exactly 500 rejected malformed binaries (any rare valid constant tweak
    //    is also executed inside the sandbox to confirm 0 panics / 0 OOM).
    let target_bitflips = TARGET_MALFORMED_INPUTS - stats.total_rejected();
    assert_eq!(target_bitflips, 500);

    let mut attempts = 0usize;
    while stats.random_bitflips_rejected < target_bitflips {
        attempts += 1;
        assert!(
            attempts < 10_000,
            "failed to reach {target_bitflips} rejected bitflip mutations in 10k attempts"
        );

        let mut mutated = benign_wasm.clone();
        match attempts % 4 {
            0 => {
                // Single-bit flip in the real binary.
                let pos = rng.next_usize(mutated.len());
                mutated[pos] ^= 1u8 << rng.next_usize(8);
            }
            1 => {
                // Multi-byte burst corruption (2..=6 bytes).
                let start = rng.next_usize(mutated.len());
                let count = 2 + rng.next_usize(5);
                for off in 0..count {
                    if start + off < mutated.len() {
                        mutated[start + off] ^= (rng.next_u64() as u8) | 0x01;
                    }
                }
            }
            2 => {
                // Splice / drop a slice from the middle of the binary.
                let start = rng.next_usize(mutated.len().saturating_sub(1));
                let drop_len = 1 + rng.next_usize((mutated.len() - start).min(16));
                mutated.drain(start..start + drop_len);
            }
            _ => {
                // Insert corrupted bytes inside the section stream.
                let pos = rng.next_usize(mutated.len());
                let junk_len = 1 + rng.next_usize(8);
                let junk = rng.next_bytes(junk_len);
                mutated.splice(pos..pos, junk);
            }
        }

        let env = sign_bytes(&format!("bitflip-{attempts}"), mutated, KEY_ID, SECRET);
        match compile_strict_catch(&strict_parser_host, &env) {
            Err(err) => {
                record_err_kind(&mut stats, &err);
                stats.random_bitflips_rejected += 1;
            }
            Ok(compiled) => {
                // Rare bitflip yielded a syntactically valid module (e.g. constant immediate tweak):
                // verify calling it stays strictly sandboxed with 0 panics and 0 OOM.
                let _ = catch_unwind(AssertUnwindSafe(|| {
                    strict_parser_host.call_i32_4(&compiled, "score_alert", 150, 350, 75, 1)
                }))
                .expect("constant-mutated Wasm execution panicked");
                stats.benign_constant_flips_sandboxed += 1;
            }
        }
    }

    assert_eq!(
        stats.total_rejected(),
        TARGET_MALFORMED_INPUTS,
        "expected exactly {TARGET_MALFORMED_INPUTS} rejected malformed/hostile Wasm inputs"
    );

    // 10. Confirm valid signed benign micro-plugin STILL executes cleanly on BOTH strict hosts.
    verify_benign_plugin_runs(&strict_pinned_host, &env_benign);
    verify_benign_plugin_runs(&strict_parser_host, &env_benign);

    let pinned_snap = strict_pinned_host.metrics_snapshot();
    let parser_snap = strict_parser_host.metrics_snapshot();
    assert_eq!(pinned_snap.invocations_total, 3);
    assert_eq!(pinned_snap.denied_total, 150); // 20 oversized + 60 hmac + 40 untrusted + 10 revoked + 10 rogue + 10 unsigned
    assert!(parser_snap.invocations_total >= 3);
    assert!(parser_snap.denied_total >= 850);
    assert!(pinned_snap.fuel_consumed_total > 0);
    assert!(parser_snap.fuel_consumed_total > 0);

    println!(
        "[wasm_binary_fuzz] PASSED: rejected={}/{TARGET_MALFORMED_INPUTS} (0 panics, 0 OOM) in {:.2} ms | magic={} ver={} trunc_leb128={} huge_mem={} bad_op_import={} oversized={} tampered_hmac={} untrusted_revoked={} unsigned={} bitflips={} (valid_const_flips_sandboxed={}, bitflip_attempts={attempts}) | err_breakdown: compile={} instantiate_or_runtime={} policy={} | pinned_metrics={{inv:{},den:{},fuel:{}}} parser_metrics={{inv:{},den:{},fuel:{}}}",
        stats.total_rejected(),
        started.elapsed().as_secs_f64() * 1000.0,
        stats.corrupt_magic,
        stats.bad_version,
        stats.truncated_or_leb128,
        stats.huge_memory,
        stats.invalid_opcode_or_import,
        stats.oversized,
        stats.tampered_hmac,
        stats.untrusted_or_revoked_digest,
        stats.unsigned_rejected,
        stats.random_bitflips_rejected,
        stats.benign_constant_flips_sandboxed,
        stats.compile_errors,
        stats.instantiate_or_runtime_errors,
        stats.policy_errors,
        pinned_snap.invocations_total,
        pinned_snap.denied_total,
        pinned_snap.fuel_consumed_total,
        parser_snap.invocations_total,
        parser_snap.denied_total,
        parser_snap.fuel_consumed_total,
    );
}
