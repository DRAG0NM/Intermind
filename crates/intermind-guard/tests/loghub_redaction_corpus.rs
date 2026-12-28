use std::fs;
use std::path::Path;

use intermind_guard::{GuardPolicy, Redactor};

const LOGHUB_FILES: &[&str] = &[
    "Linux_2k.log",
    "Apache_2k.log",
    "OpenStack_2k.log",
    "HDFS_2k.log",
];

fn load_loghub_corpora() -> Vec<(&'static str, Vec<String>)> {
    let base = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../deploy/benchmarks/datasets/loghub");
    LOGHUB_FILES
        .iter()
        .map(|&name| {
            let path = base.join(name);
            let raw = fs::read_to_string(&path)
                .unwrap_or_else(|e| panic!("failed to read {}: {e}", path.display()));
            let lines: Vec<String> = raw.lines().map(String::from).collect();
            assert_eq!(lines.len(), 2000, "expected 2000 lines in {name}");
            (name, lines)
        })
        .collect()
}

#[test]
fn loghub_8000_real_lines_redact_safely_idempotently_and_with_low_false_positives() {
    let corpora = load_loghub_corpora();
    let total_lines: usize = corpora.iter().map(|(_, lines)| lines.len()).sum();
    assert_eq!(total_lines, 8000, "expected exactly 8,000 Loghub-2k lines");

    let policy = GuardPolicy::default().redaction;
    let redactor = Redactor::new(b"loghub-2k-corpus-session-key".to_vec(), policy);

    let mut total_redacted = 0usize;
    let mut total_policy_pattern = 0usize;

    for (name, lines) in &corpora {
        let mut redacted_count = 0usize;
        let mut policy_pattern_hits = 0usize;
        let mut high_entropy_hits = 0usize;
        let mut samples = Vec::new();

        for (idx, line) in lines.iter().enumerate() {
            let r1 = redactor.redact(line);
            assert!(
                std::str::from_utf8(r1.redacted_text.as_bytes()).is_ok(),
                "{name}:{idx} produced invalid UTF-8"
            );

            // Strict idempotency on every single real log line.
            let r2 = redactor.redact(&r1.redacted_text);
            assert_eq!(
                r2.redacted_text, r1.redacted_text,
                "idempotency violation at {name}:{idx}\n  r1: {}\n  r2: {}",
                r1.redacted_text, r2.redacted_text
            );
            assert!(
                !r2.contains_secrets,
                "second pass flagged secrets at {name}:{idx}: {:?}\n  r1: {}",
                r2.entries, r1.redacted_text
            );

            if r1.contains_secrets {
                redacted_count += 1;
                if r1.entries.iter().any(|e| e.category == "policy_pattern") {
                    policy_pattern_hits += 1;
                }
                if r1.entries.iter().any(|e| e.category == "high_entropy") {
                    high_entropy_hits += 1;
                }
                if samples.len() < 3 {
                    samples.push((idx, r1.redacted_text.clone(), r1.entries.clone()));
                }
            }
        }

        let pct = (redacted_count as f64 / lines.len() as f64) * 100.0;
        println!(
            "[Loghub Redaction] {name}: {redacted_count}/{} lines flagged ({pct:.2}%) [policy_pattern={policy_pattern_hits}, high_entropy={high_entropy_hits}]",
            lines.len()
        );
        for (idx, redacted, entries) in samples {
            println!("  sample {name}:{idx}: entries={entries:?} line={redacted}");
        }

        // Zero structured policy-pattern false positives across all benign Loghub corpora.
        assert_eq!(
            policy_pattern_hits, 0,
            "unexpected policy_pattern false positives on {name}: {policy_pattern_hits}"
        );

        // Tight per-corpus high-entropy ceilings reflecting measured Loghub-2k behavior.
        // Note: HDFS_2k.log and OpenStack_2k.log contain POSIX paths with embedded block IDs
        // or UUIDs (`/mnt/hadoop/dfs/data/current/subdirN/blk_...` and
        // `/var/lib/nova/instances/<uuid>_del`) that exceed the 4.5-bit entropy threshold
        // because `/` is retained as a base64 token character.
        let max_pct = match *name {
            "Linux_2k.log" => 0.0,
            "Apache_2k.log" => 0.0,
            "OpenStack_2k.log" => 1.0,
            "HDFS_2k.log" => 15.0,
            _ => 5.0,
        };
        assert!(
            pct <= max_pct,
            "false-positive rate too high on {name}: {redacted_count}/{} ({pct:.2}% > {max_pct:.2}%)",
            lines.len()
        );

        total_redacted += redacted_count;
        total_policy_pattern += policy_pattern_hits;
    }

    let total_pct = (total_redacted as f64 / total_lines as f64) * 100.0;
    println!(
        "[Loghub Redaction] TOTAL: {total_redacted}/{total_lines} ({total_pct:.2}%) [policy_pattern={total_policy_pattern}]"
    );
    assert_eq!(total_policy_pattern, 0);
    assert!(
        total_pct <= 5.0,
        "overall false-positive rate too high: {total_redacted}/{total_lines} ({total_pct:.2}%)"
    );
}

#[test]
fn loghub_corpus_with_injected_canaries_achieves_100pct_recall() {
    let corpora = load_loghub_corpora();
    let policy = GuardPolicy::default().redaction;
    let redactor = Redactor::new(b"loghub-2k-canary-session-key".to_vec(), policy);

    struct Canary {
        label: &'static str,
        injected: &'static str,
        secret_value: &'static str,
    }

    let canaries: &[Canary] = &[
        Canary {
            label: "aws_akia",
            injected: "AKIAIOSFODNN7EXAMPLE",
            secret_value: "AKIAIOSFODNN7EXAMPLE",
        },
        Canary {
            label: "github_ghp",
            injected: "ghp_0123456789abcdef0123456789abcdef0123",
            secret_value: "ghp_0123456789abcdef0123456789abcdef0123",
        },
        Canary {
            label: "github_pat",
            injected: "github_pat_11ABCDEFG0123456789_abcdefghijklmnop",
            secret_value: "github_pat_11ABCDEFG0123456789_abcdefghijklmnop",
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
            label: "jwt",
            injected: "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c",
            secret_value: "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c",
        },
        Canary {
            label: "bearer_token",
            injected: "Bearer tok_live_9876543210abcdef",
            secret_value: "tok_live_9876543210abcdef",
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
        Canary {
            label: "postgres_dsn",
            injected: "postgres://intermind:s3cr3tPgPass99@db.internal:5432/telemetry",
            secret_value: "s3cr3tPgPass99",
        },
    ];

    let mut total_cases = 0usize;
    let mut detected_cases = 0usize;
    let mut cjk_cases = 0usize;

    // Sample 25 evenly spaced real lines from each of the 4 corpora = 100 sampled lines.
    for (name, lines) in &corpora {
        for sample_idx in 0..25usize {
            let line = &lines[sample_idx * 80];
            let canary = &canaries[total_cases % canaries.len()];
            let use_cjk = sample_idx % 2 == 1;
            let payload = if use_cjk {
                cjk_cases += 1;
                format!("{line} | 警告凭据：{}", canary.injected)
            } else {
                format!("{line} | {}", canary.injected)
            };

            let r1 = redactor.redact(&payload);
            assert!(
                r1.contains_secrets,
                "missed canary {} (cjk={use_cjk}) in {name}[{}]: {payload}",
                canary.label,
                sample_idx * 80
            );
            assert!(
                !r1.redacted_text.contains(canary.secret_value),
                "raw secret leaked for {} (cjk={use_cjk}) in {name}[{}]: {}",
                canary.label,
                sample_idx * 80,
                r1.redacted_text
            );

            let r2 = redactor.redact(&r1.redacted_text);
            assert_eq!(
                r2.redacted_text, r1.redacted_text,
                "canary redaction not idempotent for {} in {name}[{}]",
                canary.label,
                sample_idx * 80
            );

            total_cases += 1;
            detected_cases += 1;
        }
    }

    assert_eq!(total_cases, 100);
    assert_eq!(detected_cases, 100);
    println!(
        "[Loghub Canary Recall] {detected_cases}/{total_cases} (100.00%) detected & redacted across 10 secret classes ({cjk_cases} CJK-prefixed variants)"
    );
}
