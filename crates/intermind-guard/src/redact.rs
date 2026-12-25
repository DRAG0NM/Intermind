use std::collections::HashSet;
use std::sync::OnceLock;

use aho_corasick::{AhoCorasick, AhoCorasickBuilder, MatchKind};
use hmac::{Hmac, Mac};
use regex::Regex;
use sha2::Sha256;

use crate::policy::RedactionPolicy;
use crate::{RedactionEntry, RedactionResult};

type HmacSha256 = Hmac<Sha256>;

/// Number of lowercase hex characters emitted inside `<SECRET:<hex>>` placeholders.
/// 16 hex chars = 64-bit truncated HMAC-SHA256 tag.
pub const PLACEHOLDER_HEX_LEN: usize = 16;

/// Fast prefix markers checked via Aho-Corasick before regex/entropy classification.
const SECRET_PREFIX_MARKERS: &[&str] = &[
    "AKIA",
    "ASIA",
    "ghp_",
    "gho_",
    "ghu_",
    "ghs_",
    "ghr_",
    "glpat-",
    "sk-",
    "xoxb-",
    "xoxp-",
    "xoxa-",
    "xoxr-",
    "xoxs-",
    "AIza",
    "-----BEGIN ",
    "Bearer ",
    "bearer ",
    "Basic ",
    "basic ",
    "https://",
    "http://",
    "rediss://",
    "redis://",
];

fn shared_marker_ac() -> &'static AhoCorasick {
    static AC: OnceLock<AhoCorasick> = OnceLock::new();
    AC.get_or_init(|| {
        AhoCorasick::new(SECRET_PREFIX_MARKERS).expect("static secret prefix markers are valid")
    })
}

fn shared_pattern_regexes() -> &'static [(Regex, usize)] {
    static REGEXES: OnceLock<Vec<(Regex, usize)>> = OnceLock::new();
    REGEXES.get_or_init(|| {
        // Tuple is (regex, capture_group_index_to_redact).
        vec![
            (
                Regex::new(
                    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
                )
                .expect("valid PEM regex"),
                0,
            ),
            (
                Regex::new(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b").expect("valid AWS key regex"),
                0,
            ),
            (
                Regex::new(
                    r"\b(?:gh[pousr]_[A-Za-z0-9_]{20,}|glpat-[A-Za-z0-9\-_]{20,}|sk-[A-Za-z0-9\-_]{20,}|xox[baprs]-[A-Za-z0-9\-]{10,}|AIza[0-9A-Za-z\-_]{30,})\b",
                )
                .expect("valid API token regex"),
                0,
            ),
            (
                Regex::new(r"(?i)\bBearer\s+([A-Za-z0-9\-._~+/]+=*)").expect("valid Bearer regex"),
                1,
            ),
            (
                Regex::new(
                    r#"(?i)\b(?:Proxy-)?Authorization["']?\s*[:=]\s*["']?Basic\s+([A-Za-z0-9+/_=-]{4,})"#,
                )
                .expect("valid Basic Auth regex"),
                1,
            ),
            (
                Regex::new(
                    r"(?i)(?:postgres(?:ql)?|mysql|rediss?|mongodb(?:\+srv)?|amqps?|https?)://[^:\s/@]*:([^@\s/]+)@",
                )
                .expect("valid DSN/URL credential regex"),
                1,
            ),
            // Double-quoted KV/JSON secrets (supports multi-word values inside quotes).
            (
                Regex::new(
                    r#"(?i)(?:^|[^A-Za-z0-9])["']?(?:[A-Za-z0-9_-]*(?:password(?:[_-]?hint)?|passwd|passphrase|secret(?:[_-]?key)?|api[_-]?key|private[_-]?key|token)|pass(?:[_-]?hint)?|pwd)["']?\s*[:=]\s*"((?:[^"\\\r\n]|\\.)+)""#,
                )
                .expect("valid double-quoted KV/JSON secret regex"),
                1,
            ),
            // Single-quoted KV secrets (supports multi-word values inside quotes).
            (
                Regex::new(
                    r#"(?i)(?:^|[^A-Za-z0-9])["']?(?:[A-Za-z0-9_-]*(?:password(?:[_-]?hint)?|passwd|passphrase|secret(?:[_-]?key)?|api[_-]?key|private[_-]?key|token)|pass(?:[_-]?hint)?|pwd)["']?\s*[:=]\s*'((?:[^'\\\r\n]|\\.)+)'"#,
                )
                .expect("valid single-quoted KV secret regex"),
                1,
            ),
            // Unquoted multi-word passphrase KV (captures entire passphrase up to line/delimiter end).
            (
                Regex::new(
                    r#"(?i)(?:^|[^A-Za-z0-9])["']?[A-Za-z0-9_-]*passphrase["']?\s*[:=]\s*["']?([^\s"',;}\]\r\n](?:[^"',;}\]\r\n]*[^\s"',;}\]\r\n])?)"#,
                )
                .expect("valid unquoted passphrase regex"),
                1,
            ),
            // Unquoted single-token KV secrets:
            // - Compound unambiguous stems (*password, *passwd, *secret, *api_key, *private_key, *token)
            //   match with any alphanumeric/underscore/hyphen prefix (e.g. mypassword=VerySecret123).
            // - Short ambiguous stems (pass, pwd) require a non-alphanumeric boundary
            //   so bypass=true / compass=north / passed=10 do not false-positive.
            (
                Regex::new(
                    r#"(?i)(?:^|[^A-Za-z0-9])["']?(?:[A-Za-z0-9_-]*(?:password(?:[_-]?hint)?|passwd|secret(?:[_-]?key)?|api[_-]?key|private[_-]?key|token)|pass(?:[_-]?hint)?|pwd)["']?\s*[:=]\s*["']?([^\s"',;}\]]+)"#,
                )
                .expect("valid unquoted KV secret regex"),
                1,
            ),
        ]
    })
}

#[derive(Debug, Clone)]
struct MatchSpan {
    start: usize,
    end: usize,
    category: &'static str,
}

/// Deterministic session-scoped secret scanner and HMAC-SHA256 pseudonymizer.
pub struct Redactor {
    policy: RedactionPolicy,
    session_key: Vec<u8>,
    marker_ac: &'static AhoCorasick,
    known_secrets_ac: Option<AhoCorasick>,
    pattern_regexes: &'static [(Regex, usize)],
}

impl Redactor {
    pub fn new(session_key: Vec<u8>, policy: RedactionPolicy) -> Self {
        Self::with_known_secrets(session_key, policy, &[])
    }

    pub fn with_known_secrets(
        session_key: Vec<u8>,
        policy: RedactionPolicy,
        known_secrets: &[&str],
    ) -> Self {
        let non_empty_secrets: Vec<&str> = known_secrets
            .iter()
            .copied()
            .filter(|s| !s.is_empty())
            .collect();
        let known_secrets_ac = if non_empty_secrets.is_empty() {
            None
        } else {
            AhoCorasickBuilder::new()
                .match_kind(MatchKind::Standard)
                .build(non_empty_secrets)
                .ok()
        };

        Self {
            policy,
            session_key,
            marker_ac: shared_marker_ac(),
            known_secrets_ac,
            pattern_regexes: shared_pattern_regexes(),
        }
    }

    pub fn redact(&self, text: &str) -> RedactionResult {
        if text.is_empty() {
            return RedactionResult {
                redacted_text: String::new(),
                entries: Vec::new(),
                contains_secrets: false,
            };
        }

        let placeholder_ranges = self.find_valid_placeholder_ranges(text);
        let mut spans: Vec<MatchSpan> = Vec::new();

        // 1. Exact known session secrets via Aho-Corasick (overlapping matches merged below).
        if let Some(ac) = &self.known_secrets_ac {
            for m in ac.find_overlapping_iter(text) {
                if overlaps_or_inside_placeholder(m.start(), m.end(), &placeholder_ranges) {
                    continue;
                }
                spans.push(MatchSpan {
                    start: m.start(),
                    end: m.end(),
                    category: "hmac_secret",
                });
            }
        }

        // 2. Policy pattern scan using cached compiled regexes.
        let _has_prefix_marker = self.marker_ac.is_match(text);
        for (regex, group_idx) in self.pattern_regexes {
            for caps in regex.captures_iter(text) {
                if let Some(m) = caps.get(*group_idx) {
                    let matched = m.as_str();
                    // Only skip tokens that exactly match or sit inside a valid
                    // `<SECRET:[0-9a-f]{16}>` placeholder; forged values like `<SECRET:hunter2>`
                    // are still redacted.
                    if self.is_valid_placeholder(matched)
                        || overlaps_or_inside_placeholder(m.start(), m.end(), &placeholder_ranges)
                    {
                        continue;
                    }
                    spans.push(MatchSpan {
                        start: m.start(),
                        end: m.end(),
                        category: "policy_pattern",
                    });
                }
            }
        }

        // 3. High-entropy token scanner.
        self.scan_high_entropy_tokens(text, &placeholder_ranges, &mut spans);

        if spans.is_empty() {
            return RedactionResult {
                redacted_text: text.to_string(),
                entries: Vec::new(),
                contains_secrets: false,
            };
        }

        let merged = merge_spans(spans, text);
        let mut out = String::with_capacity(text.len());
        let mut entries: Vec<RedactionEntry> = Vec::new();
        let mut seen_placeholders: HashSet<String> = HashSet::new();
        let mut cursor = 0usize;

        for span in merged {
            if span.start < cursor
                || span.end > text.len()
                || span.start >= span.end
                || !text.is_char_boundary(span.start)
                || !text.is_char_boundary(span.end)
            {
                continue;
            }
            out.push_str(&text[cursor..span.start]);
            let secret = &text[span.start..span.end];
            let placeholder = self.pseudonymize(secret);
            out.push_str(&placeholder);
            if seen_placeholders.insert(placeholder.clone()) {
                entries.push(RedactionEntry {
                    placeholder,
                    category: span.category.to_string(),
                });
            }
            cursor = span.end;
        }
        out.push_str(&text[cursor..]);

        RedactionResult {
            redacted_text: out,
            contains_secrets: !entries.is_empty(),
            entries,
        }
    }

    fn scan_high_entropy_tokens(
        &self,
        text: &str,
        placeholder_ranges: &[(usize, usize)],
        spans: &mut Vec<MatchSpan>,
    ) {
        let min_len = self.policy.min_secret_length;
        let threshold = self.policy.shannon_entropy_threshold;

        let mut token_start: Option<usize> = None;
        for (idx, ch) in text.char_indices() {
            let is_token_char =
                ch.is_ascii_alphanumeric() || matches!(ch, '+' | '/' | '=' | '_' | '-' | '.');
            if is_token_char {
                if token_start.is_none() {
                    token_start = Some(idx);
                }
            } else if let Some(start) = token_start.take() {
                let token = &text[start..idx];
                if !overlaps_or_inside_placeholder(start, idx, placeholder_ranges)
                    && self.is_high_entropy_secret(token, text, start, idx, min_len, threshold)
                {
                    spans.push(MatchSpan {
                        start,
                        end: idx,
                        category: "high_entropy",
                    });
                }
            }
        }
        if let Some(start) = token_start {
            let token = &text[start..];
            if !overlaps_or_inside_placeholder(start, text.len(), placeholder_ranges)
                && self.is_high_entropy_secret(token, text, start, text.len(), min_len, threshold)
            {
                spans.push(MatchSpan {
                    start,
                    end: text.len(),
                    category: "high_entropy",
                });
            }
        }
    }

    fn is_high_entropy_secret(
        &self,
        token: &str,
        full_text: &str,
        start: usize,
        end: usize,
        min_len: usize,
        threshold: f64,
    ) -> bool {
        if token.len() < min_len {
            return false;
        }
        // Skip only if the surrounding slice is an exact valid `<SECRET:[0-9a-f]{16}>` placeholder.
        if self.is_wrapped_in_valid_placeholder(full_text, start, end) {
            return false;
        }
        if self.is_valid_placeholder(token) {
            return false;
        }
        // Require mixed character classes so plain English identifiers aren't falsely flagged.
        let has_upper = token.bytes().any(|b| b.is_ascii_uppercase());
        let has_lower = token.bytes().any(|b| b.is_ascii_lowercase());
        let has_digit = token.bytes().any(|b| b.is_ascii_digit());
        let class_count = (has_upper as u8) + (has_lower as u8) + (has_digit as u8);
        if class_count < 2 {
            return false;
        }
        shannon_entropy(token) >= threshold
    }

    fn find_valid_placeholder_ranges(&self, text: &str) -> Vec<(usize, usize)> {
        let prefix = self.policy.hmac_token_prefix.as_str();
        let suffix = self.policy.hmac_token_suffix.as_str();
        if prefix.is_empty() {
            return Vec::new();
        }
        let total_len = prefix.len() + PLACEHOLDER_HEX_LEN + suffix.len();
        let mut ranges = Vec::new();
        let mut search_from = 0usize;
        while search_from < text.len() {
            let Some(rel_pos) = text[search_from..].find(prefix) else {
                break;
            };
            let start = search_from + rel_pos;
            let end = start + total_len;
            if end <= text.len()
                && text.is_char_boundary(end)
                && self.is_valid_placeholder(&text[start..end])
            {
                ranges.push((start, end));
                search_from = end;
            } else {
                search_from = start + prefix.len();
            }
        }
        ranges
    }

    fn is_valid_placeholder(&self, s: &str) -> bool {
        let Some(rest) = s.strip_prefix(&self.policy.hmac_token_prefix) else {
            return false;
        };
        let Some(hex_part) = rest.strip_suffix(&self.policy.hmac_token_suffix) else {
            return false;
        };
        hex_part.len() == PLACEHOLDER_HEX_LEN
            && hex_part
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    }

    fn is_wrapped_in_valid_placeholder(&self, full_text: &str, start: usize, end: usize) -> bool {
        let p = &self.policy.hmac_token_prefix;
        let s = &self.policy.hmac_token_suffix;
        let Some(cand_start) = start.checked_sub(p.len()) else {
            return false;
        };
        let Some(cand_end) = end.checked_add(s.len()) else {
            return false;
        };
        if cand_end > full_text.len()
            || !full_text.is_char_boundary(cand_start)
            || !full_text.is_char_boundary(cand_end)
        {
            return false;
        }
        let candidate = &full_text[cand_start..cand_end];
        self.is_valid_placeholder(candidate)
    }

    /// Compute deterministic session-scoped HMAC-SHA256 tag: `<SECRET:16hex>`.
    pub fn pseudonymize(&self, secret: &str) -> String {
        let mut mac =
            HmacSha256::new_from_slice(&self.session_key).expect("HMAC accepts any key length");
        mac.update(secret.as_bytes());
        let digest = mac.finalize().into_bytes();
        let short_hex = hex::encode(&digest[..8]);
        format!(
            "{}{}{}",
            self.policy.hmac_token_prefix, short_hex, self.policy.hmac_token_suffix
        )
    }
}

/// Convenience helper for one-shot redaction with a session HMAC key.
pub fn redact_text(text: &str, session_key: &[u8], policy: &RedactionPolicy) -> RedactionResult {
    Redactor::new(session_key.to_vec(), policy.clone()).redact(text)
}

/// Calculate Shannon entropy (bits per symbol) of a string.
pub fn shannon_entropy(s: &str) -> f64 {
    if s.is_empty() {
        return 0.0;
    }
    let mut counts = [0usize; 256];
    let bytes = s.as_bytes();
    for &b in bytes {
        counts[b as usize] += 1;
    }
    let len = bytes.len() as f64;
    let mut entropy = 0.0f64;
    for &count in &counts {
        if count > 0 {
            let p = (count as f64) / len;
            entropy -= p * p.log2();
        }
    }
    entropy
}

fn overlaps_or_inside_placeholder(start: usize, end: usize, ranges: &[(usize, usize)]) -> bool {
    ranges
        .iter()
        .any(|&(p_start, p_end)| (start >= p_start && end <= p_end) || (start > p_start && start < p_end))
}

fn category_priority(cat: &str) -> u8 {
    match cat {
        "hmac_secret" => 3,
        "policy_pattern" => 2,
        _ => 1,
    }
}

fn floor_char_boundary(text: &str, mut idx: usize) -> usize {
    idx = idx.min(text.len());
    while idx > 0 && !text.is_char_boundary(idx) {
        idx -= 1;
    }
    idx
}

fn ceil_char_boundary(text: &str, mut idx: usize) -> usize {
    idx = idx.min(text.len());
    while idx < text.len() && !text.is_char_boundary(idx) {
        idx += 1;
    }
    idx
}

fn merge_spans(spans: Vec<MatchSpan>, text: &str) -> Vec<MatchSpan> {
    let mut normalized: Vec<MatchSpan> = spans
        .into_iter()
        .filter_map(|mut s| {
            s.start = floor_char_boundary(text, s.start);
            s.end = ceil_char_boundary(text, s.end);
            (s.start < s.end).then_some(s)
        })
        .collect();
    normalized.sort_by(|a, b| a.start.cmp(&b.start).then_with(|| b.end.cmp(&a.end)));
    let mut merged: Vec<MatchSpan> = Vec::with_capacity(normalized.len());
    for span in normalized {
        if let Some(last) = merged.last_mut() {
            if span.start < last.end {
                // Merge overlapping spans without dropping any inner or trailing secret bytes;
                // promote higher-priority secret category (hmac_secret > policy_pattern > high_entropy).
                if category_priority(span.category) > category_priority(last.category) {
                    last.category = span.category;
                }
                if span.end > last.end {
                    last.end = span.end;
                }
                continue;
            }
        }
        merged.push(span);
    }
    merged
}
