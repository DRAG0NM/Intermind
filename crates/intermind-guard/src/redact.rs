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

/// Fast ASCII case-insensitive prefix markers checked via Aho-Corasick before
/// running marker-gated secret regexes.
const SECRET_PREFIX_MARKERS: &[&str] = &[
    "://",
    "-----begin ",
    "bearer ",
    "basic ",
    "akia",
    "asia",
    "abia",
    "acca",
    "ghp_",
    "gho_",
    "ghu_",
    "ghs_",
    "ghr_",
    "github_pat_",
    "glpat-",
    "sk-",
    "xox",
    "aiza",
    "hf_",
    "pypi-",
    "npm_",
    "eyj",
    "?",
    "&",
];

fn shared_marker_ac() -> &'static AhoCorasick {
    static AC: OnceLock<AhoCorasick> = OnceLock::new();
    AC.get_or_init(|| {
        AhoCorasickBuilder::new()
            .ascii_case_insensitive(true)
            .build(SECRET_PREFIX_MARKERS)
            .expect("static secret prefix markers are valid")
    })
}

fn marker_gated_regexes() -> &'static [(Regex, usize)] {
    static REGEXES: OnceLock<Vec<(Regex, usize)>> = OnceLock::new();
    REGEXES.get_or_init(|| {
        // Tuple is (regex, capture_group_index_to_redact).
        // Every regex here is guaranteed to require at least one marker in `SECRET_PREFIX_MARKERS`.
        vec![
            (
                Regex::new(
                    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
                )
                .expect("valid PEM regex"),
                0,
            ),
            (
                Regex::new(r"(?-u:\b)(?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}(?-u:\b)")
                    .expect("valid AWS key regex"),
                0,
            ),
            (
                Regex::new(
                    r"(?-u:\b)(?:gh[pousr]_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]{22,}|glpat-[A-Za-z0-9\-_]{20,}|hf_[A-Za-z0-9]{20,}|pypi-[A-Za-z0-9_-]{20,}|npm_[A-Za-z0-9]{20,}|sk-(?:proj-|ant-)?[A-Za-z0-9\-_]{20,}|xox[bapreos]-[A-Za-z0-9\-]{10,}|AIza[0-9A-Za-z\-_]{30,})(?-u:\b)",
                )
                .expect("valid API token regex"),
                0,
            ),
            (
                Regex::new(r"(?-u:\b)eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}(?-u:\b)")
                    .expect("valid JWT regex"),
                0,
            ),
            (
                Regex::new(
                    r#"(?i)[?&](?:token|api[_-]?key|apikey|access[_-]?token|secret|password|passwd|sig|x-amz-signature)=([^&\s#"'<>]+)"#,
                )
                .expect("valid URL query secret regex"),
                1,
            ),
            (
                Regex::new(r"(?i)(?-u:\b)Bearer\s+([A-Za-z0-9\-._~+/]+=*)").expect("valid Bearer regex"),
                1,
            ),
            (
                Regex::new(
                    r#"(?i)(?-u:\b)(?:Proxy-)?Authorization["']?\s*[:=]\s*["']?Basic\s+([A-Za-z0-9+/_=-]{4,})"#,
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
        ]
    })
}

fn kv_secret_regexes() -> &'static [(Regex, usize)] {
    static REGEXES: OnceLock<Vec<(Regex, usize)>> = OnceLock::new();
    REGEXES.get_or_init(|| {
        // Every regex here requires either `=` or `:` delimiter.
        vec![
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
                    r#"(?i)(?:^|[^A-Za-z0-9])["']?(?:[A-Za-z0-9_-]*(?:password(?:[_-]?hint)?|passwd|secret(?:[_-]?key)?|api[_-]?key|private[_-]?key|token)|pass(?:[_-]?hint)?|pwd)["']?\s*[:=]\s*["']?([^\s"',;}\]&]+)"#,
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
    marker_regexes: &'static [(Regex, usize)],
    kv_regexes: &'static [(Regex, usize)],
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
            marker_regexes: marker_gated_regexes(),
            kv_regexes: kv_secret_regexes(),
        }
    }

    fn scan_regex_group(
        &self,
        regexes: &[(Regex, usize)],
        text: &str,
        placeholder_ranges: &[(usize, usize)],
        spans: &mut Vec<MatchSpan>,
    ) {
        for (regex, group_idx) in regexes {
            for caps in regex.captures_iter(text) {
                if let Some(m) = caps.get(*group_idx) {
                    let matched = m.as_str();
                    // Only skip tokens that exactly match or sit inside a valid
                    // `<SECRET:[0-9a-f]{16}>` placeholder; forged values like `<SECRET:hunter2>`
                    // are still redacted.
                    if self.is_valid_placeholder(matched)
                        || overlaps_or_inside_placeholder(m.start(), m.end(), placeholder_ranges)
                    {
                        continue;
                    }
                    if let Some(full) = caps.get(0) {
                        if is_benign_struct_header_value(text, full.as_str(), m) {
                            continue;
                        }
                    }
                    spans.push(MatchSpan {
                        start: m.start(),
                        end: m.end(),
                        category: "policy_pattern",
                    });
                }
            }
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

        // 2. Policy pattern scan using fast-path gates before invoking compiled regexes.
        if self.marker_ac.is_match(text) {
            self.scan_regex_group(self.marker_regexes, text, &placeholder_ranges, &mut spans);
        }
        if text.as_bytes().iter().any(|&b| b == b'=' || b == b':') {
            self.scan_regex_group(self.kv_regexes, text, &placeholder_ranges, &mut spans);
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
        let mut token_start: Option<usize> = None;
        for (idx, ch) in text.char_indices() {
            let is_token_char =
                ch.is_ascii_alphanumeric() || matches!(ch, '+' | '/' | '=' | '_' | '-' | '.');
            if is_token_char {
                if token_start.is_none() {
                    token_start = Some(idx);
                }
            } else if let Some(start) = token_start.take() {
                self.scan_high_entropy_candidate(text, start, idx, placeholder_ranges, spans);
            }
        }
        if let Some(start) = token_start {
            self.scan_high_entropy_candidate(text, start, text.len(), placeholder_ranges, spans);
        }
    }

    fn scan_high_entropy_candidate(
        &self,
        text: &str,
        start: usize,
        end: usize,
        placeholder_ranges: &[(usize, usize)],
        spans: &mut Vec<MatchSpan>,
    ) {
        let min_len = self.policy.min_secret_length;
        let threshold = self.policy.shannon_entropy_threshold;
        let token = &text[start..end];

        // Split on interior `=` so `key=value` pairs (e.g. `X-Amz-Signature=<hex>`)
        // do not swallow the key name into a high-entropy span, while keeping trailing
        // base64 padding (`=` / `==`) attached to the token.
        let bytes = token.as_bytes();
        let mut seg_start = 0usize;
        let mut i = 0usize;
        while i < bytes.len() {
            if bytes[i] == b'=' {
                if bytes[i..].iter().all(|&b| b == b'=') {
                    break;
                }
                if i > seg_start {
                    let abs_start = start + seg_start;
                    let abs_end = start + i;
                    let seg = &text[abs_start..abs_end];
                    if !overlaps_or_inside_placeholder(abs_start, abs_end, placeholder_ranges)
                        && self.is_high_entropy_secret(
                            seg, text, abs_start, abs_end, min_len, threshold,
                        )
                    {
                        spans.push(MatchSpan {
                            start: abs_start,
                            end: abs_end,
                            category: "high_entropy",
                        });
                    }
                }
                seg_start = i + 1;
            }
            i += 1;
        }

        if seg_start < token.len() {
            let abs_start = start + seg_start;
            let abs_end = end;
            let seg = &text[abs_start..abs_end];
            if !overlaps_or_inside_placeholder(abs_start, abs_end, placeholder_ranges)
                && self.is_high_entropy_secret(seg, text, abs_start, abs_end, min_len, threshold)
            {
                spans.push(MatchSpan {
                    start: abs_start,
                    end: abs_end,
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
        // Skip clearly benign multi-segment POSIX filesystem paths (e.g. HDFS/Nova paths)
        // or structured non-random underscore identifiers (e.g. Hadoop client IDs)
        // while keeping `/` in `is_token_char` for raw base64 secret detection.
        // Structured secret regexes still run unconditionally on all text including paths.
        if is_benign_unix_path(token) || is_benign_segmented_identifier(token) {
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
            let Some(end) = start.checked_add(total_len) else {
                break;
            };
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

/// Standard non-secret Unix root directory prefixes used to recognize benign
/// filesystem paths during high-entropy scanning (excludes `/etc/` and `/root/`).
const BENIGN_UNIX_ROOT_PREFIXES: &[&str] = &[
    "/bin/", "/boot/", "/data/", "/dev/", "/home/", "/lib/", "/lib64/", "/media/", "/mnt/",
    "/opt/", "/proc/", "/run/", "/sbin/", "/srv/", "/sys/", "/tmp/", "/usr/", "/var/",
];

const SENSITIVE_PATH_MARKERS: &[&str] = &[
    "/.ssh/",
    "/.aws/",
    "/.gnupg/",
    "/.kube/",
    "/.env",
    "id_rsa",
    "id_ed25519",
    "id_ecdsa",
    "id_dsa",
    "shadow",
    "passwd",
    "password",
    "secret",
    "token",
    "credential",
    "private",
    "api_key",
    "apikey",
    "keystore",
    ".pem",
    ".key",
    ".p12",
    ".pfx",
];

fn is_benign_struct_header_value(
    text: &str,
    full_match: &str,
    value_match: regex::Match<'_>,
) -> bool {
    let val = value_match.as_str();
    if !val.eq_ignore_ascii_case("token") {
        return false;
    }
    let after = text[value_match.end()..].trim_start();
    if !after.starts_with('{') {
        return false;
    }
    let before_val = &full_match[..full_match.len().saturating_sub(val.len())];
    let key = before_val
        .trim_end_matches(|c: char| c.is_whitespace() || c == ':' || c == '=' || c == '"' || c == '\'')
        .trim_start_matches(|c: char| !c.is_ascii_alphanumeric() && c != '_' && c != '-');
    key.eq_ignore_ascii_case("token")
}

fn is_benign_segmented_identifier(token: &str) -> bool {
    if !token.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
        return false;
    }
    let parts: Vec<&str> = token.split('_').collect();
    if parts.len() < 3 || parts.iter().any(|p| p.is_empty()) {
        return false;
    }
    let lower = token.to_ascii_lowercase();
    const SENSITIVE_WORDS: &[&str] = &[
        "secret",
        "token",
        "password",
        "passwd",
        "passphrase",
        "apikey",
        "credential",
        "private",
        "auth",
        "bearer",
    ];
    if SENSITIVE_WORDS.iter().any(|w| lower.contains(w)) {
        return false;
    }
    let mut has_long_alpha = false;
    let mut has_digit_seg = false;
    for part in parts {
        if part.bytes().all(|b| b.is_ascii_digit()) {
            has_digit_seg = true;
            continue;
        }
        if !part.bytes().all(|b| b.is_ascii_alphabetic()) {
            return false;
        }
        if part.len() >= 6 {
            has_long_alpha = true;
        }
        let mut runs = 1u8;
        let mut prev_upper = part.as_bytes()[0].is_ascii_uppercase();
        for &b in &part.as_bytes()[1..] {
            let cur_upper = b.is_ascii_uppercase();
            if cur_upper != prev_upper {
                runs = runs.saturating_add(1);
                if runs > 2 {
                    return false;
                }
                prev_upper = cur_upper;
            }
        }
    }
    has_long_alpha && has_digit_seg
}

fn is_benign_unix_path(token: &str) -> bool {
    let path = if token.starts_with('/') {
        token
    } else if let Some((prefix, _)) = token.split_once('/') {
        // Handle URI `host:port/path` slices where `:` splits off `port/path` (e.g. `9000/tmp/...`).
        if prefix.is_empty()
            || prefix.len() > 5
            || !prefix.bytes().all(|b| b.is_ascii_digit())
            || prefix.parse::<u16>().ok().is_none_or(|p| p == 0)
        {
            return false;
        }
        &token[prefix.len()..]
    } else {
        return false;
    };
    if path.contains('=') || path.contains('+') {
        return false;
    }
    let slash_count = path.bytes().filter(|&b| b == b'/').count();
    if slash_count < 2 {
        return false;
    }
    if !BENIGN_UNIX_ROOT_PREFIXES
        .iter()
        .any(|prefix| path.starts_with(prefix))
    {
        return false;
    }
    let lower = path.to_ascii_lowercase();
    !SENSITIVE_PATH_MARKERS.iter().any(|m| lower.contains(m))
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
    // `ranges` is sorted by start offset and non-overlapping, so at most one
    // interval can satisfy p_start <= start < p_end (or end <= p_end).
    let idx = ranges.partition_point(|&(_, p_end)| p_end <= start);
    if let Some(&(p_start, p_end)) = ranges.get(idx) {
        (start >= p_start && end <= p_end) || (start > p_start && start < p_end)
    } else {
        false
    }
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::GuardPolicy;

    #[test]
    fn redacts_modern_tokens_jwt_extended_aws_and_query_params_idempotently() {
        let policy = GuardPolicy::default().redaction;
        let redactor = Redactor::new(b"session-key-v1150".to_vec(), policy);

        let gh_pat = "github_pat_11ABCDEFG0123456789_abcdefghijklmnop";
        let aws_abia = "ABIAIOSFODNN7EXAMPLE";
        let aws_acca = "ACCAIOSFODNN7EXAMPLE";
        let hf_tok = "hf_aBcDeFgHiJkLmNoPqRsTuVwXyZ012345";
        let pypi_tok = "pypi-AgEIcHlwaS5vcmcCJGRlYWRiZWVmLTAxMjMtNDU2Ny";
        let npm_tok = "npm_1234567890abcdefghijklmnopqrstuvwxyz";
        let sk_proj = "sk-proj-AbCdEfGhIjKlMnOpQrStUvWxYz012345";
        let sk_ant = "sk-ant-api03-AbCdEfGhIjKlMnOpQrStUvWxYz0123";
        let slack_xoxe = "xoxe-1234567890-abcdef";
        let slack_xoxo = "xoxo-1234567890-abcdef";
        let jwt = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c";

        for (label, secret) in [
            ("github_pat", gh_pat),
            ("aws_abia", aws_abia),
            ("aws_acca", aws_acca),
            ("hf", hf_tok),
            ("pypi", pypi_tok),
            ("npm", npm_tok),
            ("sk_proj", sk_proj),
            ("sk_ant", sk_ant),
            ("slack_xoxe", slack_xoxe),
            ("slack_xoxo", slack_xoxo),
            ("jwt", jwt),
        ] {
            let input = format!("leaked {label} value: {secret} end");
            let first = redactor.redact(&input);
            assert!(
                first.contains_secrets,
                "expected {label} to be detected as secret"
            );
            assert!(
                !first.redacted_text.contains(secret),
                "expected {label} secret redacted from output: {}",
                first.redacted_text
            );
            assert!(!first.entries.is_empty(), "expected entries for {label}");

            let second = redactor.redact(&first.redacted_text);
            assert_eq!(
                second.redacted_text, first.redacted_text,
                "idempotency failed for {label}"
            );
            assert!(
                !second.contains_secrets,
                "second pass reported secrets for {label}: {:?}",
                second
            );
            assert!(
                second.entries.is_empty(),
                "second pass returned entries for {label}: {:?}",
                second.entries
            );
        }

        // URL query-string secret parameters preserve query keys while redacting values.
        let url = "https://api.example.com/v1/export?token=supersecretvalue123&X-Amz-Signature=abcdef0123456789";
        let first_url = redactor.redact(url);
        assert!(first_url.contains_secrets);
        assert!(!first_url.redacted_text.contains("supersecretvalue123"));
        assert!(!first_url.redacted_text.contains("abcdef0123456789"));
        assert!(
            first_url.redacted_text.contains("?token=<SECRET:"),
            "unexpected redacted URL: {}",
            first_url.redacted_text
        );
        assert!(
            first_url.redacted_text.contains("&X-Amz-Signature=<SECRET:"),
            "unexpected redacted URL: {}",
            first_url.redacted_text
        );
        assert_eq!(first_url.entries.len(), 2);

        let second_url = redactor.redact(&first_url.redacted_text);
        assert_eq!(second_url.redacted_text, first_url.redacted_text);
        assert!(!second_url.contains_secrets);
        assert!(second_url.entries.is_empty());
    }

    #[test]
    fn redacts_additional_query_string_secret_keys_and_preserves_keys() {
        let policy = GuardPolicy::default().redaction;
        let redactor = Redactor::new(b"session-key-query".to_vec(), policy);

        for (key, val) in [
            ("api_key", "k1234567890"),
            ("api-key", "k0987654321"),
            ("apikey", "kabcdef1234"),
            ("access_token", "at_secret_value"),
            ("secret", "sec_val_99"),
            ("password", "pw_val_88"),
            ("passwd", "pwd_val_77"),
            ("sig", "sig_val_66"),
        ] {
            let input = format!("GET https://example.com/items?{key}={val}&page=1");
            let res = redactor.redact(&input);
            assert!(res.contains_secrets, "expected {key} query secret detected");
            assert!(
                !res.redacted_text.contains(val),
                "expected value for {key} redacted: {}",
                res.redacted_text
            );
            assert!(
                res.redacted_text.contains(&format!("?{key}=<SECRET:")),
                "expected query key {key} preserved: {}",
                res.redacted_text
            );
            assert!(res.redacted_text.contains("&page=1"));

            let again = redactor.redact(&res.redacted_text);
            assert_eq!(again.redacted_text, res.redacted_text);
            assert!(!again.contains_secrets);
            assert!(again.entries.is_empty());
        }
    }

    #[test]
    fn overlaps_or_inside_placeholder_binary_search_matches_expected_bounds() {
        let ranges = vec![(10, 35), (50, 75), (100, 125)];

        // Before / between / after all ranges
        assert!(!overlaps_or_inside_placeholder(0, 5, &ranges));
        assert!(!overlaps_or_inside_placeholder(0, 10, &ranges));
        assert!(!overlaps_or_inside_placeholder(35, 50, &ranges));
        assert!(!overlaps_or_inside_placeholder(75, 100, &ranges));
        assert!(!overlaps_or_inside_placeholder(125, 140, &ranges));

        // Exact match and strict interior
        assert!(overlaps_or_inside_placeholder(10, 35, &ranges));
        assert!(overlaps_or_inside_placeholder(10, 34, &ranges));
        assert!(overlaps_or_inside_placeholder(15, 30, &ranges));
        assert!(overlaps_or_inside_placeholder(50, 75, &ranges));
        assert!(overlaps_or_inside_placeholder(60, 80, &ranges));
        assert!(overlaps_or_inside_placeholder(101, 130, &ranges));

        // Starting before or spanning past start boundary are not skipped
        assert!(!overlaps_or_inside_placeholder(5, 20, &ranges));
        assert!(!overlaps_or_inside_placeholder(10, 36, &ranges));
        assert!(!overlaps_or_inside_placeholder(45, 75, &ranges));
    }

    #[test]
    fn fast_path_skips_plain_text_and_catches_case_insensitive_markers_and_kv() {
        let policy = GuardPolicy::default().redaction;
        let redactor = Redactor::new(b"session-key-fast-path".to_vec(), policy);

        let plain = "All workers healthy across region us-east with steady throughput and zero errors.";
        assert!(!redactor.marker_ac.is_match(plain));
        assert!(!plain.as_bytes().iter().any(|&b| b == b'=' || b == b':'));
        let plain_res = redactor.redact(plain);
        assert!(!plain_res.contains_secrets);
        assert!(plain_res.entries.is_empty());
        assert_eq!(plain_res.redacted_text, plain);

        for (label, input, secret) in [
            ("uppercase BEARER", "BEARER my_opaque_token_1234", "my_opaque_token_1234"),
            ("uppercase BASIC", "AUTHORIZATION: BASIC dXNlcjpwYXNz", "dXNlcjpwYXNz"),
            ("uppercase POSTGRES DSN", "POSTGRES://admin:s3cr3tpass@db.internal/app", "s3cr3tpass"),
            ("uppercase GITHUB_PAT_", "token is GITHUB_PAT_11ABCDEFG0123456789_abcdefghijklmnop", "GITHUB_PAT_11ABCDEFG0123456789_abcdefghijklmnop"),
            ("lowercase github_pat_", "token is github_pat_11ABCDEFG0123456789_abcdefghijklmnop", "github_pat_11ABCDEFG0123456789_abcdefghijklmnop"),
            ("lowercase kv password", "db_password=hunter2_secret", "hunter2_secret"),
            ("mixed-case kv Secret", r#"Secret: "TopSecretValue99""#, "TopSecretValue99"),
            ("mixed-case kv PassPhrase", "PassPhrase=correct horse battery", "correct horse battery"),
            ("mixed-case kv Api_Key", "Api_Key=abc123def456", "abc123def456"),
        ] {
            let res = redactor.redact(input);
            assert!(
                res.contains_secrets,
                "expected {label} to be detected: {input}"
            );
            assert!(
                !res.redacted_text.contains(secret),
                "expected {label} secret '{secret}' redacted, got: {}",
                res.redacted_text
            );
            assert!(
                res.redacted_text.contains("<SECRET:"),
                "expected placeholder for {label}, got: {}",
                res.redacted_text
            );
        }
    }

    #[test]
    fn multibyte_utf8_cjk_and_emoji_surrounding_secrets_are_boundary_safe() {
        let policy = GuardPolicy::default().redaction;
        let redactor = Redactor::new(b"session-key-utf8-bounds".to_vec(), policy);

        let gh_pat = "ghp_0123456789abcdef0123456789abcdef0123";
        let gh_fine = "github_pat_11ABCDEFG0123456789_abcdefghijklmnop";
        let jwt = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c";
        let aws_key = "AKIAIOSFODNN7EXAMPLE";
        let sk_proj = "sk-proj-AbCdEfGhIjKlMnOpQrStUvWxYz012345";
        let api_key_val = "k_utf8_secret_987654321";

        let cases = [
            (
                "github_pat_cjk",
                format!("密钥{gh_pat}结束"),
                gh_pat,
                Some(("密钥", "结束")),
            ),
            (
                "github_pat_emoji",
                format!("🔐{gh_pat}🔥"),
                gh_pat,
                Some(("🔐", "🔥")),
            ),
            (
                "github_fine_cjk",
                format!("令牌{gh_fine}完毕"),
                gh_fine,
                Some(("令牌", "完毕")),
            ),
            (
                "jwt_cjk",
                format!("中文前缀{jwt}中文后缀"),
                jwt,
                Some(("中文前缀", "中文后缀")),
            ),
            (
                "jwt_emoji",
                format!("🚀{jwt}✅"),
                jwt,
                Some(("🚀", "✅")),
            ),
            (
                "aws_cjk",
                format!("密钥{aws_key}结束"),
                aws_key,
                Some(("密钥", "结束")),
            ),
            (
                "aws_emoji",
                format!("⚠️{aws_key}🛡️"),
                aws_key,
                Some(("⚠️", "🛡️")),
            ),
            (
                "sk_proj_cjk",
                format!("凭证{sk_proj}完成"),
                sk_proj,
                Some(("凭证", "完成")),
            ),
            (
                "sk_proj_emoji",
                format!("🔑{sk_proj}✨"),
                sk_proj,
                Some(("🔑", "✨")),
            ),
            (
                "bearer_cjk",
                "头Bearer my_opaque_token_1234尾".to_string(),
                "my_opaque_token_1234",
                Some(("头Bearer ", "尾")),
            ),
            (
                "basic_auth_cjk",
                "认证Authorization: Basic dXNlcjpwYXNz尾".to_string(),
                "dXNlcjpwYXNz",
                Some(("认证Authorization: Basic ", "尾")),
            ),
            (
                "url_query_cjk",
                format!("请求https://api.example.com/v1?api_key={api_key_val} 结束"),
                api_key_val,
                Some(("请求https://api.example.com/v1?api_key=", " 结束")),
            ),
            (
                "url_query_cjk_adjacent",
                format!("请求https://api.example.com/v1?api_key={api_key_val}结束"),
                api_key_val,
                None,
            ),
            (
                "url_query_emoji_adjacent",
                format!("🔍https://api.example.com/v1?api_key={api_key_val}🔥"),
                api_key_val,
                None,
            ),
        ];

        for (label, input, secret, expected_edges) in cases {
            let res = redactor.redact(&input);
            assert!(
                std::str::from_utf8(res.redacted_text.as_bytes()).is_ok(),
                "invalid UTF-8 output for {label}"
            );
            assert!(res.contains_secrets, "expected {label} to detect secret");
            assert!(
                !res.redacted_text.contains(secret),
                "raw secret leaked for {label}: {}",
                res.redacted_text
            );
            assert!(
                res.redacted_text.contains("<SECRET:"),
                "missing placeholder for {label}: {}",
                res.redacted_text
            );
            if let Some((prefix, suffix)) = expected_edges {
                assert!(
                    res.redacted_text.starts_with(prefix),
                    "prefix lost for {label}: expected start '{prefix}', got '{}'",
                    res.redacted_text
                );
                assert!(
                    res.redacted_text.ends_with(suffix),
                    "suffix lost for {label}: expected end '{suffix}', got '{}'",
                    res.redacted_text
                );
            }

            let second = redactor.redact(&res.redacted_text);
            assert_eq!(
                second.redacted_text, res.redacted_text,
                "idempotency failed for {label}"
            );
            assert!(!second.contains_secrets, "second pass flagged {label}");
        }
    }

    #[test]
    fn adjacent_and_overlapping_secrets_in_single_line() {
        let policy = GuardPolicy::default().redaction;
        let jwt = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c";
        let api_key = "sk-proj-AbCdEfGhIjKlMnOpQrStUvWxYz012345";
        let query_sig = "sig_adjacent_99887766";
        let known_overlap = "AbCdEfGhIjKlMnOpQrStUvWxYz012345";

        let redactor = Redactor::with_known_secrets(
            b"session-key-adjacent".to_vec(),
            policy,
            &[known_overlap],
        );

        let line = format!(
            "Authorization: Bearer {jwt} https://api.example.com/v1?api_key={api_key}&sig={query_sig}"
        );
        let res = redactor.redact(&line);
        assert!(res.contains_secrets);
        assert!(!res.redacted_text.contains(jwt));
        assert!(!res.redacted_text.contains(api_key));
        assert!(!res.redacted_text.contains(known_overlap));
        assert!(!res.redacted_text.contains(query_sig));
        assert!(res.redacted_text.contains("Authorization: Bearer <SECRET:"));
        assert!(res.redacted_text.contains("?api_key=<SECRET:"));
        assert!(res.redacted_text.contains("&sig=<SECRET:"));
        assert_eq!(res.entries.len(), 3);
        // Overlapping known secret + policy pattern merges under higher priority `hmac_secret`.
        assert!(res.entries.iter().any(|e| e.category == "hmac_secret"));

        // Direct `&` boundary between Bearer JWT and query param without whitespace.
        let tight = format!("Bearer {jwt}&api_key={query_sig}&token={api_key}");
        let tight_res = redactor.redact(&tight);
        assert!(tight_res.contains_secrets);
        assert!(!tight_res.redacted_text.contains(jwt));
        assert!(!tight_res.redacted_text.contains(query_sig));
        assert!(!tight_res.redacted_text.contains(api_key));
        assert_eq!(tight_res.entries.len(), 3);

        let again = redactor.redact(&res.redacted_text);
        assert_eq!(again.redacted_text, res.redacted_text);
        assert!(!again.contains_secrets);
    }

    #[test]
    fn empty_hmac_key_redacts_deterministically_without_panicking() {
        let policy = GuardPolicy::default().redaction;
        let redactor = Redactor::new(Vec::new(), policy.clone());
        let secret = "AKIAIOSFODNN7EXAMPLE";
        let input = format!("key={secret}");

        let first = redactor.redact(&input);
        let second = redact_text(&input, &[], &policy);

        assert!(first.contains_secrets);
        assert!(!first.redacted_text.contains(secret));
        assert_eq!(first.redacted_text, second.redacted_text);
        assert_eq!(first.entries, second.entries);
        assert_eq!(first.entries.len(), 1);
        assert!(redactor.is_valid_placeholder(&first.entries[0].placeholder));

        let idempotent = redactor.redact(&first.redacted_text);
        assert_eq!(idempotent.redacted_text, first.redacted_text);
        assert!(!idempotent.contains_secrets);
    }

    #[test]
    fn benign_unix_paths_are_not_high_entropy_flagged_while_base64_and_sensitive_paths_are() {
        let policy = GuardPolicy::default().redaction;
        let redactor = Redactor::new(b"session-key-unix-paths".to_vec(), policy);

        // Benign POSIX filesystem paths from production logs must NOT trigger high-entropy FP.
        for path in [
            "/mnt/hadoop/dfs/data/current/subdir5/blk_1781953582842324563",
            "/mnt/hadoop/dfs/data/current/subdir18/blk_-8898274302731129139",
            "/var/lib/nova/instances/0673dd71-34c5-4fbb-86c4-40623fbe45b4_del",
            "/var/lib/nova/instances/_base/a489c868f0c37da93b76227c91bb03908ac0e742",
            "/usr/local/lib/python3.11/site-packages/pkg_98a7b6c5d4e3f2a1",
            "/opt/intermind/releases/20261228T074135Z/bin/agent-x86_64",
            "/tmp/build-cache/artifact-9a8b7c6d-5e4f-3a2b-1c0d",
            "/home/deploy/apps/service-v12/logs/worker-04a9f2",
            "/srv/data/cluster-01/shard-29/segment_00019482736",
            "/data/warehouse/events/2026/12/28/part-00019-f4a2c9e1",
            "/lib/x86_64-linux-gnu/libc-2.36.so.64bit.rev9a",
            "/run/systemd/units/invocation:svc-4f8a2b1c9d0e3f7a",
        ] {
            let line = format!("opened file {path} ok");
            let res = redactor.redact(&line);
            assert!(
                !res.contains_secrets,
                "benign POSIX path falsely flagged: {line} -> {:?}",
                res.entries
            );
            assert_eq!(res.redacted_text, line);
        }

        // Raw base64 / high-entropy secrets containing `/`, `+`, `=`, or random prefixes MUST still be redacted.
        for (label, secret) in [
            ("base64_with_slash_plus_eq", "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY=="),
            ("base64_with_slash_no_eq", "wJalrXUtnFEMI/K7MDENG/bPxRfiCY9876543210"),
            ("base64_starting_with_slash", "/A1b2C3d4E5f6G7h8I9j0K1l2/M3n4O5p6Q7r8"),
            ("base64_tmp_prefix_with_eq", "/tmp/AbCdEf1234567890+/GhIjKl=="),
            ("base64_var_prefix_with_plus", "/var/AbCdEf1234567890+GhIjKlMnOpQr"),
        ] {
            let line = format!("blob {secret} end");
            let res = redactor.redact(&line);
            assert!(
                res.contains_secrets,
                "missed high-entropy base64 secret {label}: {line}"
            );
            assert!(
                !res.redacted_text.contains(secret),
                "raw secret leaked for {label}: {}",
                res.redacted_text
            );
        }

        // Structured secrets inside Unix paths AND sensitive secret paths MUST still be caught.
        let sensitive_cases = [
            (
                "aws_key_in_var_path",
                "/var/lib/app/AKIAIOSFODNN7EXAMPLE",
                "AKIAIOSFODNN7EXAMPLE",
            ),
            (
                "sk_proj_in_tmp_path",
                "/tmp/cache/sk-proj-AbCdEfGhIjKlMnOpQrStUvWxYz012345",
                "sk-proj-AbCdEfGhIjKlMnOpQrStUvWxYz012345",
            ),
            (
                "ssh_key_path",
                "/home/alice/.ssh/id_rsa_A1b2C3d4E5f6G7h8I9j0",
                "/home/alice/.ssh/id_rsa_A1b2C3d4E5f6G7h8I9j0",
            ),
            (
                "secret_filename_in_tmp",
                "/tmp/runtime/my_secret_A1b2C3d4E5f6G7h8I9j0",
                "/tmp/runtime/my_secret_A1b2C3d4E5f6G7h8I9j0",
            ),
        ];
        for (label, line, must_hide) in sensitive_cases {
            let res = redactor.redact(line);
            assert!(
                res.contains_secrets,
                "expected sensitive path/secret {label} to be flagged: {line}"
            );
            assert!(
                !res.redacted_text.contains(must_hide),
                "expected {label} to redact '{must_hide}', got: {}",
                res.redacted_text
            );
        }
    }

    #[test]
    fn benign_struct_headers_port_paths_and_segmented_ids_preserve_secret_recall() {
        let policy = GuardPolicy::default().redaction;
        let redactor = Redactor::new(b"session-key-hadoop-fp".to_vec(), policy);

        // Benign log shapes must not false-positive.
        for line in [
            "Token: Token { kind: ContainerToken, service: 172.22.149.145:28345 }",
            "remote FS is hdfs://msra-sa-41:9000/tmp/hadoop-yarn/staging/msrabi/.staging/job_1445144423722_0020/job.jar",
            "Created client DFSClient_NONMAPREDUCE_1537864556_1",
        ] {
            let res = redactor.redact(line);
            assert!(
                !res.contains_secrets,
                "unexpected false positive on benign line: {line} -> {:?}",
                res.entries
            );
        }

        // Real secrets sharing similar shapes MUST still be redacted.
        for (line, must_hide) in [
            ("Token: tok_live_9876543210abcdef { kind: Real }", "tok_live_9876543210abcdef"),
            ("hdfs://host:9000/tmp/app/AKIAIOSFODNN7EXAMPLE", "AKIAIOSFODNN7EXAMPLE"),
            ("hdfs://host:9000/etc/shadow/A1b2C3d4E5f6G7h8I9j0", "A1b2C3d4E5f6G7h8I9j0"),
            ("id=MY_SECRET_QWXJKLPVBMNZ_0192837465_99", "MY_SECRET_QWXJKLPVBMNZ_0192837465_99"),
            ("val=AbCd_EfGhIjKlMnOpQrSt_0192837465_1", "AbCd_EfGhIjKlMnOpQrSt_0192837465_1"),
            ("val=Client_A1b2C3d4E5f6G7h8I9j0_99", "Client_A1b2C3d4E5f6G7h8I9j0_99"),
        ] {
            let res = redactor.redact(line);
            assert!(res.contains_secrets, "expected secret detected in: {line}");
            assert!(
                !res.redacted_text.contains(must_hide),
                "expected '{must_hide}' redacted in: {}",
                res.redacted_text
            );
        }
        let pw_res = redactor.redact("password: password { note: ok }");
        assert!(pw_res.contains_secrets);
        assert!(pw_res.redacted_text.contains("password: <SECRET:"));
    }
}
