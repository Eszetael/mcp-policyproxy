mod decode;

use aho_corasick::{AhoCorasick, AhoCorasickBuilder};
use hmac::{Hmac, Mac};
use rand::RngCore;
use regex::Regex;
use serde_json::Value;
use sha2::Sha256;
use std::collections::HashSet;
use std::sync::OnceLock;
use unicode_normalization::UnicodeNormalization;

type HmacSha256 = Hmac<Sha256>;

pub(crate) const DEFAULT_DECODE_DEPTH: usize = decode::DEFAULT_DECODE_DEPTH;
/// Explicit byte limit used when a caller has no policy config at hand
/// (matches the default `dlp.max_scan_bytes`).
pub(crate) const DEFAULT_MAX_SCAN_BYTES: usize = 2 * 1024 * 1024;

#[derive(Clone)]
pub struct Dlp {
    key: [u8; 32],
    max_scan_bytes: usize,
    detectors: Vec<String>,
    decode_depth: usize,
}

#[derive(Debug, Clone, Default)]
pub struct ScanResult {
    pub value: Value,
    /// Number of matched spans actually replaced with placeholders.
    pub redactions: usize,
    /// Number of secret spans found, independent of `redact`.
    pub detections: usize,
    pub fingerprints: Vec<String>,
    /// Unique detector names that matched (for audit `rule: dlp:block:<name>`).
    pub detectors: Vec<String>,
    pub oversized: bool,
}

/// One detected secret occurrence.
#[derive(Debug, Clone)]
struct Detection {
    detector: String,
    secret: String,
    /// Byte span in the normalized input. Present only for direct matches
    /// over text that normalized to itself, so the untouched parts of the
    /// original string can be preserved byte-for-byte when redacting.
    span: Option<(usize, usize)>,
}

impl Dlp {
    pub fn new(max_scan_bytes: usize, detectors: Vec<String>) -> Self {
        Self::with_decode_depth(max_scan_bytes, detectors, DEFAULT_DECODE_DEPTH)
    }

    pub fn with_decode_depth(
        max_scan_bytes: usize,
        detectors: Vec<String>,
        decode_depth: usize,
    ) -> Self {
        let mut key = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut key);
        Self {
            key,
            max_scan_bytes,
            detectors,
            decode_depth: decode_depth.clamp(1, 4),
        }
    }

    pub fn scan(&self, value: &Value, redact: bool) -> ScanResult {
        let size = serde_json::to_vec(value).map_or(usize::MAX, |v| v.len());
        if size > self.max_scan_bytes {
            return ScanResult {
                value: value.clone(),
                oversized: true,
                ..ScanResult::default()
            };
        }
        let mut out = ScanResult {
            value: value.clone(),
            ..ScanResult::default()
        };
        let mut budget_exceeded = false;
        let mut state = ScanState {
            redactions: &mut out.redactions,
            detections: &mut out.detections,
            fingerprints: &mut out.fingerprints,
            detectors: &mut out.detectors,
            budget_exceeded: &mut budget_exceeded,
        };
        self.walk(&mut out.value, redact, &mut state);
        if budget_exceeded {
            // Fail closed like the existing oversize path: callers taint
            // `secret_seen` and outbound block / DLP limit deny the call.
            out.oversized = true;
        }
        out
    }

    /// Return true when any previously observed secret (identified by its
    /// keyed HMAC) appears in the payload, directly or encoded inside a JSON
    /// string/field (URL/percent or base64, payloads of >= 20 chars).
    pub fn contains_known_fingerprint(
        &self,
        value: &Value,
        fingerprints: &HashSet<String>,
    ) -> bool {
        if fingerprints.is_empty() {
            return false;
        }
        let mut matched = false;
        self.walk_fingerprints(value, fingerprints, &mut matched);
        matched
    }

    fn walk_fingerprints(&self, value: &Value, fingerprints: &HashSet<String>, matched: &mut bool) {
        if *matched {
            return;
        }
        match value {
            Value::String(s) => {
                if self.text_has_known_fingerprint(s, fingerprints) {
                    *matched = true;
                }
            }
            Value::Array(values) => {
                for value in values {
                    self.walk_fingerprints(value, fingerprints, matched);
                }
            }
            Value::Object(map) => {
                for (key, value) in map {
                    if self.text_has_known_fingerprint(key, fingerprints) {
                        *matched = true;
                        return;
                    }
                    self.walk_fingerprints(value, fingerprints, matched);
                }
            }
            _ => {}
        }
    }

    fn text_has_known_fingerprint(&self, input: &str, fingerprints: &HashSet<String>) -> bool {
        let normalized = normalize(input);
        let decoded =
            decode::decode_candidates(&normalized, self.decode_depth, self.max_scan_bytes);
        if decoded.budget_exceeded {
            return true;
        }
        for candidate in decoded.candidates {
            for detection in secret_matches_direct(&candidate, &self.detectors) {
                if detection_matches_known(
                    &self.key,
                    &detection.detector,
                    &detection.secret,
                    fingerprints,
                ) {
                    return true;
                }
            }
        }
        false
    }

    fn walk(&self, value: &mut Value, redact: bool, state: &mut ScanState<'_>) {
        match value {
            Value::String(s) => {
                let found = detect_all(
                    s,
                    &self.detectors,
                    self.decode_depth,
                    self.max_scan_bytes,
                    state.budget_exceeded,
                );
                self.record(found, s, redact, state);
            }
            Value::Array(values) => {
                for value in values {
                    self.walk(value, redact, state);
                }
            }
            Value::Object(map) => {
                // Take the map so keys can be redacted too (secrets in JSON
                // object keys must not bypass detection or redaction).
                let original = std::mem::take(map);
                for (key, mut value) in original {
                    self.walk(&mut value, redact, state);
                    let found = detect_all(
                        &key,
                        &self.detectors,
                        self.decode_depth,
                        self.max_scan_bytes,
                        state.budget_exceeded,
                    );
                    let mut key_detections = 0;
                    let mut placeholder_count = 0;
                    for detection in &found {
                        record_detection_fingerprint(
                            &self.key,
                            &detection.detector,
                            &detection.secret,
                            state.fingerprints,
                        );
                        if !state.detectors.contains(&detection.detector) {
                            state.detectors.push(detection.detector.clone());
                        }
                        key_detections += 1;
                    }
                    let new_key = if redact && !found.is_empty() {
                        placeholder_count = found.len();
                        redact_text(&key, &found, &self.key)
                    } else {
                        key.clone()
                    };
                    *state.detections += key_detections;
                    *state.redactions += placeholder_count;
                    map.insert(new_key, value);
                }
            }
            _ => {}
        }
    }

    fn record(
        &self,
        found: Vec<Detection>,
        original: &mut String,
        redact: bool,
        state: &mut ScanState<'_>,
    ) {
        if found.is_empty() {
            return;
        }
        *state.detections += found.len();
        for detection in &found {
            record_detection_fingerprint(
                &self.key,
                &detection.detector,
                &detection.secret,
                state.fingerprints,
            );
            if !state.detectors.contains(&detection.detector) {
                state.detectors.push(detection.detector.clone());
            }
        }
        if redact {
            let replaced = redact_text(original, &found, &self.key);
            *state.redactions += found.len();
            *original = replaced;
        }
    }
}

struct ScanState<'a> {
    redactions: &'a mut usize,
    detections: &'a mut usize,
    fingerprints: &'a mut Vec<String>,
    detectors: &'a mut Vec<String>,
    budget_exceeded: &'a mut bool,
}

/// Normalize a candidate: NFKC plus removal of zero-width/bidi controls and
/// BOM. This is used for *matching* only; redaction never rewrites the
/// untouched parts of a string with this normalized form.
pub fn normalize(input: &str) -> String {
    input.nfkc().filter(|c| !is_invisible(*c)).collect()
}

pub fn is_invisible(c: char) -> bool {
    let n = c as u32;
    matches!(
        n,
        0x00AD
            | 0x034F
            | 0x061C
            | 0x180E
            | 0x200B..=0x200F
            | 0x202A..=0x202E
            | 0x2060..=0x206F
            | 0xFEFF
            | 0xE0000..=0xE007F
    )
}

fn fingerprint(key: &[u8], secret: &str) -> String {
    let mut mac = HmacSha256::new_from_slice(key).expect("HMAC accepts any key size");
    mac.update(secret.as_bytes());
    format!("{:x}", mac.finalize().into_bytes())
}

/// Normalized fingerprint form required by the DLP plan: whitespace removed;
/// lowercase for `db_url` (scheme/host/user case) and all-hex values.
fn normalized_secret_form(detector: &str, secret: &str) -> String {
    let mut normalized = secret
        .chars()
        .filter(|character| !character.is_whitespace())
        .collect::<String>();
    if detector == "db_url"
        || (!normalized.is_empty() && normalized.bytes().all(|byte| byte.is_ascii_hexdigit()))
    {
        normalized.make_ascii_lowercase();
    }
    normalized
}

fn detection_fingerprints(key: &[u8], detector: &str, secret: &str) -> (String, Option<String>) {
    let raw = fingerprint(key, secret);
    let normalized = fingerprint(key, &normalized_secret_form(detector, secret));
    if normalized == raw {
        (raw, None)
    } else {
        (raw, Some(normalized))
    }
}

fn record_detection_fingerprint(
    key: &[u8],
    detector: &str,
    secret: &str,
    fingerprints: &mut Vec<String>,
) {
    let (raw, normalized) = detection_fingerprints(key, detector, secret);
    if !fingerprints.contains(&raw) {
        fingerprints.push(raw);
    }
    if let Some(normalized) = normalized
        && !fingerprints.contains(&normalized)
    {
        fingerprints.push(normalized);
    }
}

fn detection_matches_known(
    key: &[u8],
    detector: &str,
    secret: &str,
    fingerprints: &HashSet<String>,
) -> bool {
    let (raw, normalized) = detection_fingerprints(key, detector, secret);
    fingerprints.contains(&raw) || normalized.is_some_and(|form| fingerprints.contains(&form))
}

/// Replace every detected secret, preserving the original bytes of the
/// untouched parts whenever possible. When a match was only visible after
/// NFKC/zero-width normalization, decoding, or token extraction, spans cannot
/// be mapped back safely, so the whole string is replaced fail-closed.
fn redact_text(original: &str, found: &[Detection], key: &[u8]) -> String {
    if found.is_empty() {
        return original.to_owned();
    }
    let normalized = normalize(original);
    let all_spanned = found.iter().all(|detection| detection.span.is_some());
    if all_spanned && normalized == original {
        let mut spans = found
            .iter()
            .filter_map(|detection| {
                detection
                    .span
                    .map(|(start, end)| (start, end, &detection.detector))
            })
            .collect::<Vec<_>>();
        spans.sort_by_key(|(start, _, _)| *start);
        let mut output = String::with_capacity(original.len());
        let mut cursor = 0usize;
        for (start, end, detector) in spans {
            if start < cursor || end > original.len() {
                return whole_string_placeholder(found, key);
            }
            let secret = &original[start..end];
            output.push_str(&original[cursor..start]);
            output.push_str(&placeholder(detector, key, secret));
            cursor = end;
        }
        output.push_str(&original[cursor..]);
        return output;
    }
    whole_string_placeholder(found, key)
}

fn whole_string_placeholder(found: &[Detection], key: &[u8]) -> String {
    found
        .iter()
        .map(|detection| placeholder(&detection.detector, key, &detection.secret))
        .collect::<Vec<_>>()
        .join(" ")
}

fn placeholder(detector: &str, key: &[u8], secret: &str) -> String {
    format!("[REDACTED:{detector}:{}]", &fingerprint(key, secret)[..8])
}

/// Detect every direct occurrence plus decoded variants (percent, base64*,
/// hex, split-line/concatenation windows, bounded multi-layer BFS). Matches
/// are deduplicated by detector+secret so the same secret seen both directly
/// and encoded is redacted and fingerprinted once.
fn detect_all(
    input: &str,
    enabled: &[String],
    decode_depth: usize,
    max_scan_bytes: usize,
    budget_exceeded: &mut bool,
) -> Vec<Detection> {
    let normalized = normalize(input);
    let unchanged = normalized == input;
    let mut found = secret_matches_direct_with_spans(&normalized, enabled, unchanged);
    let mut seen = found
        .iter()
        .map(|detection| {
            (
                detection.detector.clone(),
                normalized_secret_form(&detection.detector, &detection.secret),
            )
        })
        .collect::<HashSet<_>>();
    let decoded = decode::decode_candidates(&normalized, decode_depth, max_scan_bytes);
    if decoded.budget_exceeded {
        *budget_exceeded = true;
    }
    for candidate in decoded.candidates {
        if candidate == normalized {
            continue;
        }
        for detection in secret_matches_direct(&candidate, enabled) {
            let key = (
                detection.detector.clone(),
                normalized_secret_form(&detection.detector, &detection.secret),
            );
            if seen.insert(key) {
                found.push(Detection {
                    detector: detection.detector,
                    secret: detection.secret,
                    span: None,
                });
            }
        }
    }
    found
}

/// Decoded candidates with the budget flag exposed so policy checks can fail
/// closed. The input is normalized once; `decode_depth`/`max_scan_bytes` are
/// passed explicitly by the caller.
pub(crate) fn decoded_candidates_bounded(
    input: &str,
    decode_depth: usize,
    max_scan_bytes: usize,
) -> (Vec<String>, bool) {
    let normalized = normalize(input);
    let decoded = decode::decode_candidates(&normalized, decode_depth, max_scan_bytes);
    (decoded.candidates, decoded.budget_exceeded)
}

/// Direct + decoded candidate strings (default depth 3 and the default scan
/// byte limit). Prefer `decoded_candidates_bounded` when a budget failure must
/// be propagated.
pub fn decoded_candidates(input: &str) -> Vec<String> {
    decoded_candidates_bounded(input, DEFAULT_DECODE_DEPTH, DEFAULT_MAX_SCAN_BYTES).0
}

fn secret_matches_direct_with_spans(
    input: &str,
    enabled: &[String],
    keep_spans: bool,
) -> Vec<Detection> {
    let mut found = Vec::new();
    if !prefilter_matches(input) {
        return found;
    }
    for (name, pattern) in detector_patterns() {
        if !enabled.iter().any(|detector| detector == name) {
            continue;
        }
        for captures in pattern.captures_iter(input) {
            let Some(matched) = captures.get(0) else {
                continue;
            };
            if *name == "db_url"
                && captures.get(1).is_some_and(|host| {
                    matches!(
                        host.as_str().to_ascii_lowercase().as_str(),
                        "localhost" | "127.0.0.1" | "::1"
                    )
                })
            {
                // Localhost credentials are not egress-relevant; keep scanning
                // the remaining matches so a production URL later in the same
                // string is still caught.
                continue;
            }
            found.push(Detection {
                detector: name.to_string(),
                secret: matched.as_str().to_owned(),
                span: keep_spans.then_some((matched.start(), matched.end())),
            });
        }
    }
    found
}

fn secret_matches_direct(input: &str, enabled: &[String]) -> Vec<Detection> {
    secret_matches_direct_with_spans(input, enabled, false)
}

const DETECTOR_PREFIXES: &[&str] = &[
    "AKIA",
    "ASIA",
    "ghp_",
    "gho_",
    "ghu_",
    "ghs_",
    "ghr_",
    "github_pat_",
    "xoxb-",
    "xoxp-",
    "xoxr-",
    "sk-ant-",
    "sk-proj-",
    "sk_live_",
    "rk_live_",
    "-----BEGIN",
    "://",
];

/// Case-insensitive prefix pre-filter. Anything that cannot plausibly contain
/// a detector trigger is skipped before running the regular expressions.
fn prefilter_matches(input: &str) -> bool {
    static PREFILTER: OnceLock<AhoCorasick> = OnceLock::new();
    let matcher = PREFILTER.get_or_init(|| {
        AhoCorasickBuilder::new()
            .ascii_case_insensitive(true)
            .build(DETECTOR_PREFIXES)
            .expect("static prefix pre-filter")
    });
    matcher.is_match(input)
}

fn detector_patterns() -> &'static [(&'static str, Regex)] {
    static PATTERNS: OnceLock<Vec<(&'static str, Regex)>> = OnceLock::new();
    PATTERNS.get_or_init(|| vec![
        ("aws", Regex::new(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b").unwrap()),
        ("github", Regex::new(r"\b(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{20,})\b").unwrap()),
        ("slack_xox", Regex::new(r"\bxox[bpr]-[A-Za-z0-9-]{10,}\b").unwrap()),
        ("anthropic", Regex::new(r"\bsk-ant-[A-Za-z0-9_-]{20,}\b").unwrap()),
        ("openai_proj", Regex::new(r"\bsk-proj-[A-Za-z0-9_-]{20,}\b").unwrap()),
        ("stripe", Regex::new(r"\b(?:sk|rk)_live_[A-Za-z0-9]{16,}\b").unwrap()),
        ("private_key", Regex::new(r"(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----.*?-----END [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----").unwrap()),
        ("db_url", Regex::new(r"(?i)\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis)://[^:/@\s]+:[^@\s]+@([^:/\s]+)[^\s]*").unwrap()),
    ]).as_slice()
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine;
    #[test]
    fn redacts_only_high_confidence_tokens_and_fingerprints() {
        let d = Dlp::new(2048, vec!["aws".into()]);
        let result = d.scan(&serde_json::json!({"token":"AKIA1234567890ABCDEF","uuid":"550e8400-e29b-41d4-a716-446655440000"}), true);
        assert_eq!(result.redactions, 1);
        assert_eq!(result.detections, 1);
        assert!(
            result.value["token"]
                .as_str()
                .unwrap()
                .starts_with("[REDACTED:aws:")
        );
        assert!(result.value["uuid"].as_str().unwrap().starts_with("550e"));
    }

    #[test]
    fn scans_every_match_including_multiple_db_urls_and_uppercase() {
        let d = Dlp::new(1 << 20, vec!["db_url".into()]);
        let scan = d.scan(
            &serde_json::json!({
                "text":"postgres://u:p@localhost/dev MYSQL://ROOT:PW@DB.IO/PROD"
            }),
            true,
        );
        assert_eq!(scan.detections, 1);
        assert!(
            scan.value["text"]
                .as_str()
                .unwrap()
                .contains("[REDACTED:db_url:")
        );
        assert!(!scan.value["text"].as_str().unwrap().contains("ROOT:PW"));
    }

    #[test]
    fn object_keys_are_scanned_and_redacted() {
        let d = Dlp::new(1 << 20, vec!["aws".into()]);
        let scan = d.scan(&serde_json::json!({"AKIA1234567890ABCDEF":"value"}), true);
        assert_eq!(scan.detections, 1);
        assert_eq!(scan.redactions, 1);
        let object = scan.value.as_object().unwrap();
        assert!(object.keys().next().unwrap().starts_with("[REDACTED:aws:"));
    }

    #[test]
    fn redaction_preserves_untouched_bytes() {
        let d = Dlp::new(1 << 20, vec!["aws".into()]);
        let original = "keep\tthis  text and AKIA1234567890ABCDEF end";
        let scan = d.scan(&serde_json::json!({"text": original}), true);
        let replaced = scan.value["text"].as_str().unwrap();
        assert!(replaced.starts_with("keep\tthis  text and [REDACTED:aws:"));
        assert!(replaced.ends_with(" end"));
    }

    #[test]
    fn normalized_only_match_is_redacted_fail_closed() {
        let d = Dlp::new(1 << 20, vec!["aws".into()]);
        // Full-width characters hide the token until NFKC; spans cannot be
        // mapped back, so the whole string is replaced (never re-normalized).
        let scan = d.scan(
            &serde_json::json!({"text":"ｋｅｅｐ AKIA1234567890ABCDEF"}),
            true,
        );
        assert_eq!(scan.detections, 1);
        let replaced = scan.value["text"].as_str().unwrap();
        assert!(!replaced.contains("AKIA"));
        assert!(replaced.starts_with("[REDACTED:aws:"));
    }

    #[test]
    fn every_private_key_header_is_detected() {
        let d = Dlp::new(1 << 20, vec!["private_key".into()]);
        for header in [
            "RSA PRIVATE KEY",
            "DSA PRIVATE KEY",
            "EC PRIVATE KEY",
            "OPENSSH PRIVATE KEY",
            "ENCRYPTED PRIVATE KEY",
            "PRIVATE KEY",
            "PGP PRIVATE KEY BLOCK",
        ] {
            let pem = format!("-----BEGIN {header}-----\nZmFrZQ==\n-----END {header}-----");
            let scan = d.scan(&serde_json::json!({"key": pem}), true);
            assert_eq!(scan.detections, 1, "missed header: {header}");
            assert_eq!(scan.redactions, 1, "did not redact: {header}");
            assert!(
                scan.value["key"]
                    .as_str()
                    .unwrap()
                    .starts_with("[REDACTED:private_key:"),
                "unexpected redaction for {header}: {scan:?}"
            );
        }
    }

    fn all_detectors() -> Vec<String> {
        [
            "aws",
            "github",
            "slack_xox",
            "anthropic",
            "openai_proj",
            "stripe",
            "private_key",
            "db_url",
        ]
        .into_iter()
        .map(str::to_owned)
        .collect()
    }

    fn hex_encode(text: &str) -> String {
        text.as_bytes()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect()
    }

    fn hex_with_separator(text: &str, separator: char) -> String {
        text.as_bytes()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<Vec<_>>()
            .join(&separator.to_string())
    }

    #[test]
    fn detects_encoded_and_split_secret_variants() {
        let secret = "AKIAIOSFODNN7EXAMPLE";
        let d = Dlp::new(1 << 20, all_detectors());
        let lower = hex_encode(secret);
        let upper = lower.to_ascii_uppercase();
        let base64 = base64::engine::general_purpose::STANDARD.encode(secret);
        let nested = base64::engine::general_purpose::STANDARD.encode(&base64);
        let percent_base64 = urlencoding::encode(&base64).into_owned();
        let mut mime76 = String::new();
        let padded = format!("{} {}", "A".repeat(40), secret);
        let padded_base64 = base64::engine::general_purpose::STANDARD.encode(padded.as_bytes());
        for chunk in padded_base64.as_bytes().chunks(76) {
            mime76.push_str(std::str::from_utf8(chunk).unwrap());
            mime76.push('\n');
        }
        let mut pem64 = String::new();
        for chunk in padded_base64.as_bytes().chunks(64) {
            pem64.push_str(std::str::from_utf8(chunk).unwrap());
            pem64.push('\r');
            pem64.push('\n');
        }
        let cases = vec![
            ("hex_lower", lower),
            ("hex_upper", upper),
            ("hex_colon", hex_with_separator(secret, ':')),
            ("hex_space", hex_with_separator(secret, ' ')),
            ("split_lines", "AKIAIOSFOD\nNN7EXAMPLE".to_owned()),
            (
                "split_lines_in_sentence",
                "token AKIAIOSFOD\nNN7EXAMPLE done".to_owned(),
            ),
            (
                "split_lines_surrounded_by_lines",
                "token\nAKIAIOSFOD\nNN7EXAMPLE\ndone".to_owned(),
            ),
            ("concat", r#""AKIAIOSFOD" + "NN7EXAMPLE""#.to_owned()),
            (
                "concat_single_quotes",
                "'AKIAIOSFOD' + 'NN7EXAMPLE'".to_owned(),
            ),
            ("base64", base64),
            ("base64_mime76", mime76),
            ("base64_pem64", pem64),
            ("base64_nested", nested),
            ("percent_base64", percent_base64),
        ];
        for (label, encoded) in cases {
            let scan = d.scan(&serde_json::json!({"text": encoded}), true);
            assert!(
                !scan.oversized,
                "{label}: unexpected budget/oversize {scan:?}"
            );
            assert!(scan.detections >= 1, "missed {label}: {scan:?}");
            assert!(
                !scan.value.to_string().contains(secret),
                "{label}: secret survived redaction: {scan:?}"
            );
            assert!(
                !scan.value.to_string().contains(&encoded),
                "{label}: encoded form survived redaction: {scan:?}"
            );
        }
    }

    #[test]
    fn detects_concatenated_pem_key_longer_than_token_window() {
        let body = "A".repeat(400);
        let concatenated = format!(
            "\"-----BEGIN PRIVATE KEY-----\\n\" + \"{body}\" + \"\\n-----END PRIVATE KEY-----\""
        );
        let d = Dlp::new(1 << 20, all_detectors());
        let scan = d.scan(&serde_json::json!({"text": concatenated}), true);
        assert!(scan.detections >= 1, "{scan:?}");
        assert!(scan.redactions >= 1, "{scan:?}");
        assert!(scan.value.to_string().contains("[REDACTED:private_key:"));
        assert!(!scan.value.to_string().contains("BEGIN PRIVATE KEY"));
    }

    #[test]
    fn fingerprints_match_normalized_forms_and_ignore_multifield_budget() {
        let d = Dlp::new(1 << 20, all_detectors());
        let pem = "-----BEGIN PRIVATE KEY-----\nAAAA\nBBBB\n-----END PRIVATE KEY-----";
        let seen = d.scan(&serde_json::json!({"key": pem}), false);
        let fingerprints = seen.fingerprints.into_iter().collect::<HashSet<_>>();
        let pem_crlf = pem.replace('\n', "\r\n");
        assert!(
            d.contains_known_fingerprint(&serde_json::json!({"key": pem_crlf}), &fingerprints),
            "PEM LF/CRLF normalization must match"
        );
        let db = d.scan(
            &serde_json::json!({"url": "MYSQL://ROOT:PW@DB.IO/PROD"}),
            false,
        );
        assert_eq!(db.detections, 1);
        let db_fingerprints = db.fingerprints.into_iter().collect::<HashSet<_>>();
        assert!(
            d.contains_known_fingerprint(
                &serde_json::json!({"url": "mysql://root:pw@db.io/prod"}),
                &db_fingerprints
            ),
            "db_url case normalization must match"
        );

        // Many fields with independent short base64 tokens must not trip the
        // whole-value candidate budget and cause a dlp:fingerprint false positive.
        let unrelated = d
            .scan(&serde_json::json!({"token": "AKIAIOSFODNN7EXAMPLE"}), false)
            .fingerprints
            .into_iter()
            .collect::<HashSet<_>>();
        let mut fields = serde_json::Map::new();
        for index in 0..70 {
            fields.insert(
                format!("f{index}"),
                serde_json::json!("YWFhYWFhYWFhYWFhYWFh"),
            );
        }
        let value = serde_json::Value::Object(fields);
        assert!(
            !d.contains_known_fingerprint(&value, &unrelated),
            "multifield JSON caused a fingerprint false positive"
        );
        assert!(!d.scan(&value, true).oversized);
    }

    #[test]
    fn previously_seen_fingerprint_matches_hex_transform() {
        let secret = "AKIAIOSFODNN7EXAMPLE";
        let d = Dlp::new(1 << 20, all_detectors());
        let seen = d.scan(&serde_json::json!({"text": secret}), false);
        let fingerprints = seen.fingerprints.into_iter().collect::<HashSet<_>>();
        assert!(!fingerprints.is_empty());
        for candidate in [
            hex_encode(secret),
            hex_encode(secret).to_ascii_uppercase(),
            hex_with_separator(secret, ':'),
            base64::engine::general_purpose::STANDARD.encode(secret),
            base64::engine::general_purpose::STANDARD
                .encode(base64::engine::general_purpose::STANDARD.encode(secret)),
            "AKIAIOSFOD\nNN7EXAMPLE".into(),
        ] {
            assert!(
                d.contains_known_fingerprint(
                    &serde_json::json!({"data": candidate}),
                    &fingerprints
                ),
                "fingerprint missed transformed secret: {candidate}"
            );
        }
    }

    #[test]
    fn decode_depth_one_does_not_reach_nested_base64() {
        let secret = "AKIAIOSFODNN7EXAMPLE";
        let nested = base64::engine::general_purpose::STANDARD
            .encode(base64::engine::general_purpose::STANDARD.encode(secret));
        let depth1 = Dlp::with_decode_depth(1 << 20, all_detectors(), 1);
        let shallow = depth1.scan(&serde_json::json!({"text": nested}), false);
        // Depth 1 preserves v0.1 single-layer behaviour: the nested secret is
        // not reached and no depth-budget failure is raised.
        assert_eq!(shallow.detections, 0, "{shallow:?}");
        assert!(!shallow.oversized, "{shallow:?}");
        assert!(!shallow.value.to_string().contains(secret));
        let depth3 = Dlp::with_decode_depth(1 << 20, all_detectors(), 3);
        let deep = depth3.scan(&serde_json::json!({"text": nested}), false);
        assert!(deep.detections >= 1, "{deep:?}");
    }

    #[test]
    fn deeply_nested_base64_hits_budget_fail_closed_not_loop() {
        let d = Dlp::with_decode_depth(1 << 20, all_detectors(), 3);
        let mut encoded = "AKIAIOSFODNN7EXAMPLE".to_owned();
        for _ in 0..10 {
            encoded = base64::engine::general_purpose::STANDARD.encode(encoded.as_bytes());
        }
        let scan = d.scan(&serde_json::json!({"text": encoded}), false);
        assert!(
            scan.oversized || scan.detections >= 1,
            "nested budget must taint or deny: {scan:?}"
        );
    }

    #[test]
    fn zero_false_positives_on_benign_corpus_and_cargo_lock() {
        let d = Dlp::new(1 << 20, all_detectors());
        let corpus = include_str!("../tests/fixtures/dlp_fp_corpus.txt");
        let cargo_lock = include_str!("../Cargo.lock");
        for (label, text) in [("corpus", corpus), ("cargo_lock", cargo_lock)] {
            let scan = d.scan(&serde_json::json!({"text": text}), true);
            assert_eq!(scan.detections, 0, "{label}: false positive: {scan:?}");
            assert_eq!(scan.redactions, 0, "{label}: unexpected redaction");
            assert!(!scan.oversized, "{label}: budget false positive");
            assert_eq!(scan.value["text"], text);
        }
    }
}
