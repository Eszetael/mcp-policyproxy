use aho_corasick::{AhoCorasick, AhoCorasickBuilder};
use hmac::{Hmac, Mac};
use rand::RngCore;
use regex::Regex;
use serde_json::Value;
use sha2::Sha256;
use std::borrow::Cow;
use std::collections::HashSet;
use std::sync::OnceLock;
use unicode_normalization::UnicodeNormalization;

type HmacSha256 = Hmac<Sha256>;

#[derive(Clone)]
pub struct Dlp {
    key: [u8; 32],
    max_scan_bytes: usize,
    detectors: Vec<String>,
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
        let mut key = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut key);
        Self {
            key,
            max_scan_bytes,
            detectors,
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
        let mut state = ScanState {
            redactions: &mut out.redactions,
            detections: &mut out.detections,
            fingerprints: &mut out.fingerprints,
            detectors: &mut out.detectors,
        };
        self.walk(&mut out.value, redact, &mut state);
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
        if matched {
            return true;
        }
        // The whole serialized blob can itself be base64 or URL encoded
        // (e.g. an opaque resource cover), so check it as one candidate.
        let blob = value.to_string();
        self.text_has_known_fingerprint(&blob, fingerprints)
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
        for candidate in decoded_candidates(input) {
            for detection in secret_matches_direct(&candidate, &self.detectors) {
                if fingerprints.contains(&fingerprint(&self.key, &detection.secret)) {
                    return true;
                }
            }
        }
        false
    }

    fn walk(&self, value: &mut Value, redact: bool, state: &mut ScanState<'_>) {
        match value {
            Value::String(s) => {
                let found = detect_all(s, &self.detectors);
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
                    let found = detect_all(&key, &self.detectors);
                    let mut key_detections = 0;
                    let mut placeholder_count = 0;
                    for detection in &found {
                        state
                            .fingerprints
                            .push(fingerprint(&self.key, &detection.secret));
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
            state
                .fingerprints
                .push(fingerprint(&self.key, &detection.secret));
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

/// Detect every direct occurrence plus URL/base64 decoded variants. Matches
/// are deduplicated by detector+secret so the same secret seen both directly
/// and encoded is redacted and fingerprinted once.
fn detect_all(input: &str, enabled: &[String]) -> Vec<Detection> {
    let normalized = normalize(input);
    let unchanged = normalized == input;
    let mut found = secret_matches_direct_with_spans(&normalized, enabled, unchanged);
    let mut seen = found
        .iter()
        .map(|detection| (detection.detector.clone(), detection.secret.clone()))
        .collect::<HashSet<_>>();
    for candidate in decoded_candidates(input) {
        if candidate == normalized {
            continue;
        }
        for detection in secret_matches_direct(&candidate, enabled) {
            let key = (detection.detector.clone(), detection.secret.clone());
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

/// Direct + decoded candidate strings. The first entry is always the
/// normalized original; later entries are whole-string URL/base64 decodes and
/// long base64-looking tokens (for JSON fields such as `{"data":"..."}`).
pub fn decoded_candidates(input: &str) -> Vec<String> {
    use std::collections::HashSet;

    let mut candidates = Vec::new();
    let mut seen = HashSet::<String>::new();
    let normalized = normalize(input);
    seen.insert(normalized.clone());
    candidates.push(normalized);
    let mut push = |candidate: String| {
        if seen.insert(candidate.clone()) {
            candidates.push(candidate);
        }
    };
    let percent_decoded = urlencoding::decode(input).unwrap_or(Cow::Borrowed(input));
    push(normalize(&percent_decoded));
    if input.len() >= 20 {
        use base64::Engine;
        for engine in [
            &base64::engine::general_purpose::STANDARD,
            &base64::engine::general_purpose::STANDARD_NO_PAD,
            &base64::engine::general_purpose::URL_SAFE,
            &base64::engine::general_purpose::URL_SAFE_NO_PAD,
        ] {
            if let Ok(bytes) = engine.decode(input)
                && let Ok(text) = std::str::from_utf8(&bytes)
            {
                push(normalize(text));
                break;
            }
        }
    }
    for token in base64_tokens(input) {
        use base64::Engine;
        for engine in [
            &base64::engine::general_purpose::STANDARD,
            &base64::engine::general_purpose::STANDARD_NO_PAD,
            &base64::engine::general_purpose::URL_SAFE,
            &base64::engine::general_purpose::URL_SAFE_NO_PAD,
        ] {
            if let Ok(bytes) = engine.decode(token)
                && let Ok(text) = std::str::from_utf8(&bytes)
            {
                push(normalize(text));
                break;
            }
        }
    }
    candidates
}

/// Long base64-looking substrings inside a larger text (e.g. JSON fields).
fn base64_tokens(input: &str) -> Vec<&str> {
    static TOKENS: OnceLock<Regex> = OnceLock::new();
    let pattern = TOKENS.get_or_init(|| {
        Regex::new(r"[A-Za-z0-9_+/\-]{20,}={0,2}").expect("static base64 token regex")
    });
    pattern
        .find_iter(input)
        .map(|found| found.as_str())
        .filter(|token| token.len() >= 20)
        .collect()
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

/// Case-insensitive prefix pre-filter. Anything that cannot plausibly contain
/// a detector trigger is skipped before running the regular expressions.
fn prefilter_matches(input: &str) -> bool {
    static PREFILTER: OnceLock<AhoCorasick> = OnceLock::new();
    let matcher = PREFILTER.get_or_init(|| {
        AhoCorasickBuilder::new()
            .ascii_case_insensitive(true)
            .build([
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
            ])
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
}
