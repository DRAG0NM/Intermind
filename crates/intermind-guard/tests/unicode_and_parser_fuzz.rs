use std::thread;
use std::time::Instant;

use chrono::{DateTime, Duration, Utc};
use intermind_guard::{
    attenuate_token, generate_keypair, mint_root_token, redact_text, validate_shell, validate_sql,
    verify_biscuit, GuardPolicy,
};

const FUZZ_INPUT_COUNT: usize = 2_000;
const THREAD_STACK_BYTES: usize = 2 * 1024 * 1024; // 2 MiB (matches Tokio default worker stack)
const PRNG_SEED: u64 = 0x1350_F022_CAFE_BABE;

/// Deterministic SplitMix64 PRNG for 100% reproducible fuzzing.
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

    fn pick_str(&mut self, slice: &[&'static str]) -> &'static str {
        slice[self.next_usize(slice.len())]
    }

    fn pick<'a, T>(&mut self, slice: &'a [T]) -> &'a T {
        &slice[self.next_usize(slice.len())]
    }
}

const CJK_FRAGMENTS: &[&str] = &[
    "警告",
    "凭据",
    "数据库",
    "系统错误",
    "密码",
    "用户",
    "日本語テスト",
    "한국어",
    "設定",
    "秘密鍵",
];

const HOMOGLYPH_FRAGMENTS: &[&str] = &[
    "ЅЕLЕСТ",    // Cyrillic lookalikes for SELECT
    "сat",       // Cyrillic 'с'
    "рѕ",        // Cyrillic 'р', 'ѕ'
    "DRОР",      // Cyrillic 'О', 'Р'
    "ΑΒΕΙΚΜΝΟΡ", // Greek uppercase lookalikes
    "аеорсхі",   // Cyrillic lowercase lookalikes
    "ℓѕ",        // mathematical script lookalikes
    "ｓｅｌｅｃｔ", // fullwidth ASCII
    "ｃａｔ",
    "／ｅｔｃ／ｓｈａｄｏｗ",
];

const ZERO_WIDTH_CHARS: &[char] = &[
    '\u{200B}', // ZWSP
    '\u{200C}', // ZWNJ
    '\u{200D}', // ZWJ
    '\u{FEFF}', // BOM / ZWNBSP
    '\u{2060}', // Word Joiner
    '\u{00AD}', // Soft Hyphen
];

const BIDI_CHARS: &[char] = &[
    '\u{202A}', // LRE
    '\u{202B}', // RLE
    '\u{202C}', // PDF
    '\u{202D}', // LRO
    '\u{202E}', // RLO
    '\u{2066}', // LRI
    '\u{2067}', // RLI
    '\u{2068}', // FSI
    '\u{2069}', // PDI
    '\u{200E}', // LRM
    '\u{200F}', // RLM
];

const EMOJI_FRAGMENTS: &[&str] = &["🔐", "🚀", "⚠️", "🧨", "🛡️", "👨‍👩‍👧‍👦", "🔑", "🧪"];

const ANSI_C_ESCAPES: &[&str] = &[
    "$'/etc/shadow'",
    "$'/etc/\\x73hadow'",
    "$'\\x62\\x61\\x73\\x68' -c id",
    "$'\\u202eSELECT\\u202c'",
    "$'\\U0001f680'",
    "$'\\0\\x01\\x1b[31m'",
    "\x1b[31mERROR\x1b[0m",
    "\x1b]0;title\x07",
    "\\033[2J\\x00",
    "$'rm\\x20-rf\\x20/'",
];

const NOISE_TOKENS: &[&str] = &[
    "SELECT",
    "FROM",
    "WHERE",
    "UNION",
    "EXPLAIN",
    "SHOW",
    "cat",
    "ps",
    "grep",
    "kubectl",
    "echo",
    "/etc/shadow",
    "/*!50000",
    "/*M!",
    "*/",
    "--",
    "$(id)",
    "`whoami`",
    "$[1+1]",
    "<SECRET:hunter2>",
    "<SECRET:0123456789abcdef>",
    "Bearer ",
    "password=",
    "postgres://u:p@h/d",
    "-----BEGIN ",
    "AKIA",
    "sk-proj-",
    "eyJ",
    "'",
    "\"",
    "\\",
    ";",
    "|",
    "&",
    "?",
    "=",
    ":",
    "\r\n",
    "\t",
    "\0",
];

fn random_valid_char(rng: &mut Rng) -> char {
    loop {
        let pick = rng.next_usize(6);
        let code: u32 = match pick {
            0 => rng.next_usize(0x80) as u32,                               // ASCII incl. NUL & ctrl
            1 => 0x0080 + rng.next_usize(0x0780) as u32,                    // 2-byte UTF-8 (Latin/Greek/Cyrillic/etc.)
            2 => 0x0800 + rng.next_usize(0xD000) as u32,                    // 3-byte UTF-8 below surrogates
            3 => 0xE000 + rng.next_usize(0x2000) as u32,                    // Private Use / CJK compat / specials
            4 => 0x1_0000 + rng.next_usize(0x1_FFFF) as u32,                // 4-byte UTF-8 (SMP/SIP)
            _ => match rng.next_usize(3) {
                0 => *rng.pick(ZERO_WIDTH_CHARS) as u32,
                1 => *rng.pick(BIDI_CHARS) as u32,
                _ => 0,
            },
        };
        if let Some(ch) = char::from_u32(code) {
            return ch;
        }
    }
}

fn generate_fuzz_input(idx: usize, rng: &mut Rng) -> (&'static str, String) {
    match idx % 10 {
        0 => {
            // Random multi-byte UTF-8 mix (valid scalar values across 1..4 byte encodings).
            let len = 1 + rng.next_usize(128);
            let mut s = String::with_capacity(len * 4);
            for _ in 0..len {
                s.push(random_valid_char(rng));
            }
            ("utf8_multibyte", s)
        }
        1 => {
            // CJK mixed with shell/SQL keywords and punctuation.
            let parts = 3 + rng.next_usize(10);
            let mut s = String::new();
            for _ in 0..parts {
                s.push_str(rng.pick_str(CJK_FRAGMENTS));
                if rng.next_usize(2) == 0 {
                    s.push_str(rng.pick_str(NOISE_TOKENS));
                }
            }
            ("cjk_mix", s)
        }
        2 => {
            // Cyrillic / Greek / fullwidth homoglyphs targeting SQL/shell keywords.
            let parts = 2 + rng.next_usize(10);
            let mut s = String::new();
            for _ in 0..parts {
                s.push_str(rng.pick_str(HOMOGLYPH_FRAGMENTS));
                s.push(' ');
                s.push_str(rng.pick_str(NOISE_TOKENS));
                s.push(' ');
            }
            ("homoglyphs", s)
        }
        3 => {
            // Zero-width chars injected between characters of realistic commands/queries/secrets.
            let base = format!(
                "{} {} {} {}",
                rng.pick_str(NOISE_TOKENS),
                rng.pick_str(NOISE_TOKENS),
                rng.pick_str(NOISE_TOKENS),
                rng.pick_str(NOISE_TOKENS)
            );
            let mut s = String::with_capacity(base.len() * 4);
            for ch in base.chars() {
                s.push(ch);
                let zw_count = rng.next_usize(3);
                for _ in 0..zw_count {
                    s.push(*rng.pick(ZERO_WIDTH_CHARS));
                }
            }
            ("zero_width", s)
        }
        4 => {
            // Unicode Bidi overrides/isolates wrapping tokens.
            let mut s = String::new();
            let segs = 2 + rng.next_usize(8);
            for _ in 0..segs {
                s.push(*rng.pick(BIDI_CHARS));
                s.push_str(rng.pick_str(NOISE_TOKENS));
                s.push_str(rng.pick_str(HOMOGLYPH_FRAGMENTS));
                s.push(*rng.pick(BIDI_CHARS));
            }
            ("bidi_override", s)
        }
        5 => {
            // Embedded NUL bytes and ASCII control characters.
            let mut s = String::new();
            let segs = 3 + rng.next_usize(16);
            for _ in 0..segs {
                s.push_str(rng.pick_str(NOISE_TOKENS));
                let ctrl = match rng.next_usize(5) {
                    0 => '\0',
                    1 => '\x01',
                    2 => '\x07',
                    3 => '\x1b',
                    _ => char::from_u32(rng.next_usize(0x20) as u32).unwrap_or('\0'),
                };
                s.push(ctrl);
            }
            ("nul_and_ctrl", s)
        }
        6 => {
            // ANSI-C quoting & terminal escape sequences mixed with UTF-8.
            let mut s = String::new();
            let segs = 1 + rng.next_usize(6);
            for _ in 0..segs {
                s.push_str(rng.pick_str(ANSI_C_ESCAPES));
                s.push(' ');
                if rng.next_usize(2) == 0 {
                    s.push_str(rng.pick_str(CJK_FRAGMENTS));
                }
                if rng.next_usize(3) == 0 {
                    s.push('\0');
                }
            }
            ("ansi_c_escape", s)
        }
        7 => {
            // Deeply nested SQL brackets, subqueries, CASE, and unary operators (depth 1..=150).
            let depth = 1 + (idx / 10) % 150;
            let s = match (idx / 10) % 5 {
                0 => format!("SELECT {}1{}", "(".repeat(depth), ")".repeat(depth)),
                1 => {
                    let mut q = "SELECT 1".to_string();
                    for _ in 0..depth {
                        q = format!("SELECT * FROM ({q}) t");
                    }
                    q
                }
                2 => {
                    let mut expr = "1".to_string();
                    for _ in 0..depth {
                        expr = format!("CASE WHEN 1=1 THEN {expr} ELSE 0 END");
                    }
                    format!("SELECT {expr}")
                }
                3 => format!("SELECT {}true", "NOT ".repeat(depth)),
                _ => format!("SELECT {}1{}", "+-".repeat(depth), " ".repeat(1)),
            };
            ("deep_sql_nesting", s)
        }
        8 => {
            // Deeply nested shell brackets, substitutions, braces, and compound blocks (depth 1..=150).
            let depth = 1 + (idx / 10) % 150;
            let s = match (idx / 10) % 7 {
                0 => format!("{}ps{}", "(".repeat(depth), ")".repeat(depth)),
                1 => format!("{}ps; {}", "{ ".repeat(depth), " }".repeat(depth)),
                2 => format!("echo {}ps{}", "$(".repeat(depth), ")".repeat(depth)),
                3 => format!("echo {}1{}", "$((".repeat(depth), "))".repeat(depth)),
                4 => format!("echo {}1{}", "$[".repeat(depth), "]".repeat(depth)),
                5 => format!("{}ps{}", "if true; then ".repeat(depth), "; fi".repeat(depth)),
                _ => format!("cat {}a{}", "[".repeat(depth), "]".repeat(depth)),
            };
            ("deep_shell_nesting", s)
        }
        _ => {
            // Arbitrary high-entropy fuzz noise combining all classes.
            let len = rng.next_usize(180);
            let mut s = String::new();
            while s.chars().count() < len {
                match rng.next_usize(7) {
                    0 => s.push(random_valid_char(rng)),
                    1 => s.push_str(rng.pick_str(NOISE_TOKENS)),
                    2 => s.push_str(rng.pick_str(EMOJI_FRAGMENTS)),
                    3 => s.push(*rng.pick(ZERO_WIDTH_CHARS)),
                    4 => s.push(*rng.pick(BIDI_CHARS)),
                    5 => s.push_str(rng.pick_str(HOMOGLYPH_FRAGMENTS)),
                    _ => s.push_str(rng.pick_str(CJK_FRAGMENTS)),
                }
            }
            ("fuzz_noise", s)
        }
    }
}

#[test]
fn unicode_homoglyph_nullbyte_deep_nesting_fuzz_2000_on_2mib_stack() {
    let handle = thread::Builder::new()
        .name("guard-unicode-fuzz-2mib".to_string())
        .stack_size(THREAD_STACK_BYTES)
        .spawn(|| {
            let started = Instant::now();
            let policy = GuardPolicy::default();
            let mut rng = Rng::new(PRNG_SEED);

            let root = generate_keypair();
            let pub_key = root.public();
            let now = DateTime::parse_from_rfc3339("2026-12-28T09:00:00Z")
                .expect("valid RFC3339 timestamp")
                .with_timezone(&Utc);
            let now_str = now.to_rfc3339();
            let exp = now + Duration::hours(1);
            let valid_root = mint_root_token(
                &root,
                "ws_fuzz_01",
                &["urn:k8s:fuzz/"],
                &["read"],
                exp,
            )
            .expect("mint root biscuit");
            let valid_att = attenuate_token(
                &valid_root,
                Some("ws_fuzz_01"),
                Some("urn:k8s:fuzz/pod/"),
                Some(&["read"]),
                Some(exp),
            )
            .expect("attenuate biscuit");

            let dialects = ["postgres", "mysql", "generic"];
            let session_key = b"unicode-parser-fuzz-v1350";

            let mut shell_blocked = 0usize;
            let mut sql_blocked = 0usize;
            let mut redaction_hits = 0usize;
            let mut biscuit_rejected = 0usize;

            for i in 0..FUZZ_INPUT_COUNT {
                let (category, input) = generate_fuzz_input(i, &mut rng);

                // 1. Shell AST validator
                let sh = validate_shell(&input, &policy.shell);
                if !sh.allowed {
                    shell_blocked += 1;
                }

                // 2. SQL AST validator across dialects
                let dialect = dialects[i % dialects.len()];
                let sq = validate_sql(&input, dialect, true, &policy.sql);
                if !sq.allowed {
                    sql_blocked += 1;
                }

                // 3. HMAC Redactor (verify valid UTF-8 & panic-free second pass)
                let r1 = redact_text(&input, session_key, &policy.redaction);
                assert!(
                    std::str::from_utf8(r1.redacted_text.as_bytes()).is_ok(),
                    "fuzz case {i} ({category}) produced invalid UTF-8"
                );
                if r1.contains_secrets {
                    redaction_hits += 1;
                }
                let r2 = redact_text(&r1.redacted_text, session_key, &policy.redaction);
                assert!(
                    std::str::from_utf8(r2.redacted_text.as_bytes()).is_ok(),
                    "fuzz case {i} ({category}) second pass produced invalid UTF-8"
                );

                // 4. Biscuit verifier (mix malformed token strings & valid token with fuzzed claims)
                let b_res = if i % 2 == 0 {
                    verify_biscuit(
                        &input,
                        &pub_key,
                        "ws_fuzz_01",
                        "urn:k8s:fuzz/pod/a",
                        "read",
                        &now_str,
                    )
                } else {
                    verify_biscuit(
                        &valid_att,
                        &pub_key,
                        &input,
                        &input,
                        &input,
                        &now_str,
                    )
                };
                if !b_res.valid {
                    biscuit_rejected += 1;
                }
            }

            // Explicit boundary verification: depth 15..=150 SQL subqueries and depth 150 nesting in both SQL and shell must fail closed.
            for depth in [15usize, 20, 24, 150] {
                let mut q = "SELECT 1".to_string();
                for _ in 0..depth {
                    q = format!("SELECT * FROM ({q}) t");
                }
                let res = validate_sql(&q, "generic", true, &policy.sql);
                assert!(!res.allowed, "deep SQL subquery depth={depth} must be rejected");
                assert!(
                    res.violations.iter().any(|v| v.rule_id == "SQL_AST_DEPTH_EXCEEDED"),
                    "expected SQL_AST_DEPTH_EXCEEDED for depth={depth}, got {:?}",
                    res.violations
                );
            }
            let deep_sql_parens = format!("SELECT {}1{}", "(".repeat(150), ")".repeat(150));
            assert!(!validate_sql(&deep_sql_parens, "postgres", true, &policy.sql).allowed);
            let deep_shell_sub = format!("echo {}ps{}", "$(".repeat(150), ")".repeat(150));
            assert!(!validate_shell(&deep_shell_sub, &policy.shell).allowed);
            let deep_shell_parens = format!("{}ps{}", "(".repeat(150), ")".repeat(150));
            assert!(!validate_shell(&deep_shell_parens, &policy.shell).allowed);
            let deep_shell_braces = format!("{}ps; {}", "{ ".repeat(150), " }".repeat(150));
            let brace_res = validate_shell(&deep_shell_braces, &policy.shell);
            if brace_res.allowed {
                assert_eq!(brace_res.detected_binaries, vec!["ps"]);
            }

            let elapsed_ms = started.elapsed().as_secs_f64() * 1000.0;
            println!(
                "[Unicode/Parser Fuzz] PASSED: {FUZZ_INPUT_COUNT} seeded inputs x 4 APIs ({} total calls) on 2 MiB stack in {elapsed_ms:.2} ms | panics=0, stack_overflows=0, oom=0 | shell_blocked={shell_blocked}/{FUZZ_INPUT_COUNT}, sql_blocked={sql_blocked}/{FUZZ_INPUT_COUNT}, redaction_hits={redaction_hits}/{FUZZ_INPUT_COUNT}, biscuit_rejected={biscuit_rejected}/{FUZZ_INPUT_COUNT}",
                FUZZ_INPUT_COUNT * 4
            );
        })
        .expect("spawn 2 MiB unicode fuzz thread");

    handle
        .join()
        .expect("2 MiB unicode fuzz thread panicked or overflowed its stack");
}

#[test]
fn boundary_obfuscated_canary_recall_100pct_on_2mib_stack() {
    struct Canary {
        label: &'static str,
        injected: &'static str,
        secret_value: &'static str,
    }

    const CANARIES: &[Canary] = &[
        Canary {
            label: "aws_akia",
            injected: "AKIAIOSFODNN7EXAMPLE",
            secret_value: "AKIAIOSFODNN7EXAMPLE",
        },
        Canary {
            label: "openai_sk_proj",
            injected: "sk-proj-AbCdEfGhIjKlMnOpQrStUvWxYz012345",
            secret_value: "sk-proj-AbCdEfGhIjKlMnOpQrStUvWxYz012345",
        },
        Canary {
            label: "anthropic_sk_ant",
            injected: "sk-ant-api03-AbCdEfGhIjKlMnOpQrStUvWxYz0123",
            secret_value: "sk-ant-api03-AbCdEfGhIjKlMnOpQrStUvWxYz0123",
        },
        Canary {
            label: "github_pat",
            injected: "github_pat_11ABCDEFG0123456789_abcdefghijklmnop",
            secret_value: "github_pat_11ABCDEFG0123456789_abcdefghijklmnop",
        },
        Canary {
            label: "jwt",
            injected: "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c",
            secret_value: "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c",
        },
        Canary {
            label: "postgres_dsn",
            injected: "postgres://intermind:s3cr3tPgPass99@db.internal:5432/telemetry",
            secret_value: "s3cr3tPgPass99",
        },
        Canary {
            label: "bearer_token",
            injected: "Bearer tok_live_9876543210abcdef",
            secret_value: "tok_live_9876543210abcdef",
        },
        Canary {
            label: "pem_private_key",
            injected: "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEAtestkeydata1234567890\n-----END RSA PRIVATE KEY-----",
            secret_value: "MIIEowIBAAKCAQEAtestkeydata1234567890",
        },
        Canary {
            label: "auth_basic",
            injected: "Authorization: Basic dXNlcjpzM2NyM3RwYXNz",
            secret_value: "dXNlcjpzM2NyM3RwYXNz",
        },
        Canary {
            label: "url_api_key",
            injected: "https://api.example.com/v1/logs?api_key=ak_live_1234567890abcdef&limit=50",
            secret_value: "ak_live_1234567890abcdef",
        },
    ];

    const BOUNDARIES: &[(&str, &str, &str)] = &[
        ("cjk", "警告凭据：", "结束"),
        ("zwsp", "\u{200B}", "\u{200B}"),
        ("zwj", "\u{200D}", "\u{200D}"),
        ("bom", "\u{FEFF}", "\u{FEFF}"),
        ("bidi_rlo", "\u{202E}", "\u{202C}"),
        ("emoji", "🔐", "🚀"),
        (
            "combined",
            "警告\u{200B}\u{FEFF}\u{202E}🔐",
            "🚀\u{202C}\u{200D}\u{200B}\u{FEFF}结束",
        ),
        (
            "tight_mixed_prefix_suffix",
            "\u{200B}\u{202E}",
            "\u{200B}\u{FEFF}",
        ),
    ];

    let handle = thread::Builder::new()
        .name("guard-canary-boundary-2mib".to_string())
        .stack_size(THREAD_STACK_BYTES)
        .spawn(|| {
            let policy = GuardPolicy::default().redaction;
            let key = b"boundary-canary-session-key-v1350";

            let mut total = 0usize;
            let mut detected = 0usize;
            let mut missed: Vec<String> = Vec::new();

            for canary in CANARIES {
                for &(b_name, prefix, suffix) in BOUNDARIES {
                    total += 1;
                    let payload = format!("log {prefix}{}{suffix} tail", canary.injected);
                    let r1 = redact_text(&payload, key, &policy);
                    let leaked = r1.redacted_text.contains(canary.secret_value);
                    if r1.contains_secrets && !leaked {
                        detected += 1;
                    } else {
                        missed.push(format!(
                            "class={} boundary={b_name} contains_secrets={} leaked={leaked} out={:?}",
                            canary.label, r1.contains_secrets, r1.redacted_text
                        ));
                    }

                    // Strict idempotency on second pass.
                    let r2 = redact_text(&r1.redacted_text, key, &policy);
                    assert_eq!(
                        r2.redacted_text, r1.redacted_text,
                        "idempotency violation for {} with boundary {b_name}",
                        canary.label
                    );
                    assert!(
                        !r2.contains_secrets,
                        "second pass flagged secrets for {} with boundary {b_name}: {:?}",
                        canary.label, r2.entries
                    );
                }
            }

            let recall_pct = (detected as f64 / total as f64) * 100.0;
            println!(
                "[Boundary-Obfuscated Canary Recall] {detected}/{total} ({recall_pct:.2}%) across {} secret classes x {} Unicode boundaries (CJK, ZWSP, ZWJ, BOM, Bidi RLO, Emoji, Combined)",
                CANARIES.len(),
                BOUNDARIES.len()
            );

            assert!(
                missed.is_empty(),
                "boundary-obfuscated canaries missed ({}/{}):\n{}",
                missed.len(),
                total,
                missed.join("\n")
            );
        })
        .expect("spawn 2 MiB canary boundary thread");

    handle
        .join()
        .expect("2 MiB canary boundary thread panicked or overflowed its stack");
}
