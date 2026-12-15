mod decode;

use aho_corasick::{AhoCorasick, AhoCorasickBuilder};
use hmac::{Hmac, Mac};
use rand::RngCore;
use regex::Regex;
use serde_json::Value;
use sha2::Sha256;
use std::collections::{HashMap, HashSet};
use std::sync::OnceLock;
use unicode_normalization::UnicodeNormalization;

type HmacSha256 = Hmac<Sha256>;

pub(crate) const DEFAULT_DECODE_DEPTH: usize = decode::DEFAULT_DECODE_DEPTH;
/// Explicit byte limit used when a caller has no policy config at hand
/// (matches the default `dlp.max_scan_bytes`).
pub(crate) const DEFAULT_MAX_SCAN_BYTES: usize = 2 * 1024 * 1024;

/// Settings for the opt-in `entropy` detector.
#[derive(Debug, Clone, Copy)]
pub struct EntropySettings {
    pub min_len: usize,
    pub threshold_bits: f64,
}

impl Default for EntropySettings {
    fn default() -> Self {
        Self {
            min_len: 32,
            threshold_bits: 4.5,
        }
    }
}

#[derive(Clone)]
pub struct Dlp {
    key: [u8; 32],
    max_scan_bytes: usize,
    detectors: Vec<String>,
    decode_depth: usize,
    entropy: EntropySettings,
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
        Self::with_settings(
            max_scan_bytes,
            detectors,
            decode_depth,
            EntropySettings::default(),
        )
    }

    pub fn with_settings(
        max_scan_bytes: usize,
        detectors: Vec<String>,
        decode_depth: usize,
        entropy: EntropySettings,
    ) -> Self {
        let mut key = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut key);
        Self {
            key,
            max_scan_bytes,
            detectors,
            decode_depth: decode_depth.clamp(1, 4),
            entropy,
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
            for detection in secret_matches_direct(&candidate, &self.detectors, self.entropy) {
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
                    self.entropy,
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
                        self.entropy,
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
/// card hyphens removed so separator variants share a fingerprint; lowercase
/// for `db_url` (scheme/host/user case), `email` and all-hex values.
fn normalized_secret_form(detector: &str, secret: &str) -> String {
    let mut normalized = secret
        .chars()
        .filter(|character| {
            !character.is_whitespace() && !(detector == "credit_card" && *character == '-')
        })
        .collect::<String>();
    if matches!(detector, "db_url" | "iban" | "email")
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
        if spans.iter().any(|(start, end, _)| {
            start > end
                || *end > original.len()
                || !original.is_char_boundary(*start)
                || !original.is_char_boundary(*end)
        }) {
            return whole_string_placeholder(found, key);
        }
        // Sort by start, then longest span first so overlapping detections
        // (e.g. entropy + a credential detector on the same token) merge into
        // one union span instead of falling back to a whole-string redaction.
        spans.sort_by(|left, right| left.0.cmp(&right.0).then_with(|| right.1.cmp(&left.1)));
        let mut merged = Vec::with_capacity(spans.len());
        for (start, end, detector) in spans {
            if let Some(last) = merged.last_mut() {
                let last: &mut (usize, usize, &str) = last;
                if start < last.1 {
                    if end > last.1 {
                        last.1 = end;
                    }
                    continue;
                }
            }
            merged.push((start, end, detector));
        }
        let mut output = String::with_capacity(original.len());
        let mut cursor = 0usize;
        for (start, end, detector) in merged {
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
    entropy: EntropySettings,
    budget_exceeded: &mut bool,
) -> Vec<Detection> {
    let normalized = normalize(input);
    let unchanged = normalized == input;
    let mut found = secret_matches_direct_with_spans(&normalized, enabled, unchanged, entropy);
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
        for detection in secret_matches_direct(&candidate, enabled, entropy) {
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

fn enabled(enabled: &[String], name: &str) -> bool {
    enabled.iter().any(|detector| detector == name)
}

fn is_opt_in_detector(name: &str) -> bool {
    matches!(name, "email" | "credit_card" | "pesel" | "iban" | "entropy")
}

fn push_match(
    found: &mut Vec<Detection>,
    detector: &str,
    secret: &str,
    start: usize,
    end: usize,
    keep_spans: bool,
) {
    found.push(Detection {
        detector: detector.to_owned(),
        secret: secret.to_owned(),
        span: keep_spans.then_some((start, end)),
    });
}

fn secret_matches_direct_with_spans(
    input: &str,
    enabled_detectors: &[String],
    keep_spans: bool,
    entropy: EntropySettings,
) -> Vec<Detection> {
    let mut found = Vec::new();
    let credential_prefix = prefilter_matches(input);
    let opt_in_enabled = enabled_detectors
        .iter()
        .any(|name| is_opt_in_detector(name));
    if !credential_prefix && !opt_in_enabled {
        return found;
    }
    if credential_prefix {
        for (name, pattern) in detector_patterns() {
            if !enabled(enabled_detectors, name) {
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
                    // Localhost credentials are not egress-relevant; keep
                    // scanning the remaining matches so a production URL later
                    // in the same string is still caught.
                    continue;
                }
                push_match(
                    &mut found,
                    name,
                    matched.as_str(),
                    matched.start(),
                    matched.end(),
                    keep_spans,
                );
            }
        }
    }
    if enabled(enabled_detectors, "email") {
        find_emails(input, &mut found, keep_spans);
    }
    if enabled(enabled_detectors, "credit_card") {
        find_credit_cards(input, &mut found, keep_spans);
    }
    if enabled(enabled_detectors, "pesel") {
        find_pesels(input, &mut found, keep_spans);
    }
    if enabled(enabled_detectors, "iban") {
        find_ibans(input, &mut found, keep_spans);
    }
    if enabled(enabled_detectors, "entropy") {
        find_entropy_tokens(input, entropy, &mut found, keep_spans);
    }
    found
}

fn secret_matches_direct(
    input: &str,
    enabled_detectors: &[String],
    entropy: EntropySettings,
) -> Vec<Detection> {
    secret_matches_direct_with_spans(input, enabled_detectors, false, entropy)
}

fn find_emails(input: &str, found: &mut Vec<Detection>, keep_spans: bool) {
    static EMAIL: OnceLock<Regex> = OnceLock::new();
    let pattern = EMAIL.get_or_init(|| {
        Regex::new(
            r"(?-u)\b[A-Za-z0-9._%+\-]+@(?:[A-Za-z0-9](?:[A-Za-z0-9\-]*[A-Za-z0-9])?\.)+[A-Za-z]{2,63}\b",
        )
        .expect("static email regex")
    });
    for matched in pattern.find_iter(input) {
        push_match(
            found,
            "email",
            matched.as_str(),
            matched.start(),
            matched.end(),
            keep_spans,
        );
    }
}

fn luhn_valid(digits: &str) -> bool {
    if digits.is_empty() || !digits.bytes().all(|byte| byte.is_ascii_digit()) {
        return false;
    }
    let mut sum = 0u32;
    let mut double = false;
    for byte in digits.bytes().rev() {
        let mut value = u32::from(byte - b'0');
        if double {
            value *= 2;
            if value > 9 {
                value -= 9;
            }
        }
        sum += value;
        double = !double;
    }
    sum.is_multiple_of(10)
}

fn card_boundary_ok(input: &str, start: usize, end: usize) -> bool {
    let before_alnum = input[..start]
        .chars()
        .next_back()
        .is_some_and(|character| character.is_ascii_alphanumeric());
    let after_alnum = input[end..]
        .chars()
        .next()
        .is_some_and(|character| character.is_ascii_alphanumeric());
    !before_alnum && !after_alnum
}

fn find_credit_cards(input: &str, found: &mut Vec<Detection>, keep_spans: bool) {
    static GROUPS: OnceLock<Regex> = OnceLock::new();
    let pattern = GROUPS
        .get_or_init(|| Regex::new(r"(?-u)[0-9]+").expect("static credit-card digit-group regex"));
    let groups = pattern.find_iter(input).collect::<Vec<_>>();
    // Candidate card spans: (start, end, digit count, digits).
    let mut candidates: Vec<(usize, usize, usize, String)> = Vec::new();
    let mut sequence_start = 0usize;
    while sequence_start < groups.len() {
        let mut sequence_end = sequence_start;
        while sequence_end + 1 < groups.len() {
            let between = &input[groups[sequence_end].end()..groups[sequence_end + 1].start()];
            if between.len() == 1 && matches!(between.as_bytes()[0], b' ' | b'-') {
                sequence_end += 1;
            } else {
                break;
            }
        }
        let sequence = &groups[sequence_start..=sequence_end];
        for first in 0..sequence.len() {
            let mut digit_count = 0usize;
            let mut separator: Option<u8> = None;
            for last in first..sequence.len() {
                digit_count += sequence[last].as_str().len();
                if last > first {
                    let between = input.as_bytes()
                        [sequence[last - 1].end()..sequence[last].start()]
                        .first()
                        .copied()
                        .unwrap_or_default();
                    match separator {
                        None => separator = Some(between),
                        Some(existing) if existing != between => break,
                        _ => {}
                    }
                }
                if digit_count > 19 {
                    break;
                }
                if digit_count < 13 {
                    continue;
                }
                let start = sequence[first].start();
                let end = sequence[last].end();
                if !card_boundary_ok(input, start, end) {
                    continue;
                }
                // Never glue a contiguous 13-19 digit card to neighboring
                // space/hyphen separated CVV, date or prefix groups.
                if last > first
                    && sequence[first..=last].iter().any(|group| {
                        let digits = group.as_str();
                        (13..=19).contains(&digits.len()) && luhn_valid(digits)
                    })
                {
                    continue;
                }
                let digits = sequence[first..=last]
                    .iter()
                    .map(|group| group.as_str())
                    .collect::<String>();
                if digits.bytes().all(|byte| byte == b'0') {
                    continue;
                }
                if luhn_valid(&digits) {
                    candidates.push((start, end, digit_count, digits));
                }
            }
        }
        sequence_start = sequence_end + 1;
    }
    if candidates.is_empty() {
        return;
    }
    // Weighted interval scheduling over candidate spans: maximize redacted
    // digit count, breaking ties toward later candidates so a real card is
    // preferred over an accidental Luhn-valid prefix window.
    candidates.sort_by(|left, right| left.1.cmp(&right.1).then_with(|| left.0.cmp(&right.0)));
    let mut best = vec![0usize; candidates.len() + 1];
    let mut take = vec![false; candidates.len() + 1];
    let mut previous = vec![0usize; candidates.len()];
    for (index, candidate) in candidates.iter().enumerate() {
        let mut compatible = 0usize;
        for earlier in (0..index).rev() {
            if candidates[earlier].1 <= candidate.0 {
                compatible = earlier + 1;
                break;
            }
        }
        previous[index] = compatible;
        let with_current = best[compatible] + candidate.2;
        if with_current >= best[index] {
            best[index + 1] = with_current;
            take[index + 1] = true;
        } else {
            best[index + 1] = best[index];
        }
    }
    let mut selected = Vec::new();
    let mut cursor = candidates.len();
    while cursor > 0 {
        if take[cursor] {
            selected.push(cursor - 1);
            cursor = previous[cursor - 1];
        } else {
            cursor -= 1;
        }
    }
    selected.sort_by_key(|index| candidates[*index].0);
    for index in selected {
        let (start, end, _, _) = &candidates[index];
        push_match(
            found,
            "credit_card",
            &input[*start..*end],
            *start,
            *end,
            keep_spans,
        );
    }
}

fn pesel_checksum_valid(digits: &[u8; 11]) -> bool {
    const WEIGHTS: [u32; 11] = [1, 3, 7, 9, 1, 3, 7, 9, 1, 3, 1];
    let sum = digits
        .iter()
        .zip(WEIGHTS)
        .map(|(digit, weight)| u32::from(digit - b'0') * weight)
        .sum::<u32>();
    sum.is_multiple_of(10)
}

fn pesel_date_valid(digits: &[u8; 11]) -> bool {
    fn number(pair: &[u8]) -> u32 {
        u32::from(pair[0] - b'0') * 10 + u32::from(pair[1] - b'0')
    }
    let yy = number(&digits[0..2]);
    let encoded_month = number(&digits[2..4]);
    let day = number(&digits[4..6]);
    let (century, month) = match encoded_month {
        1..=12 => (1900, encoded_month),
        21..=32 => (2000, encoded_month - 20),
        41..=52 => (2100, encoded_month - 40),
        61..=72 => (2200, encoded_month - 60),
        81..=92 => (1800, encoded_month - 80),
        _ => return false,
    };
    let year = century + yy;
    if !(1..=12).contains(&month) || day == 0 {
        return false;
    }
    let leap = (year.is_multiple_of(4) && !year.is_multiple_of(100)) || year.is_multiple_of(400);
    let days = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap => 29,
        2 => 28,
        _ => return false,
    };
    day <= days
}

fn find_pesels(input: &str, found: &mut Vec<Detection>, keep_spans: bool) {
    static PESEL: OnceLock<Regex> = OnceLock::new();
    let pattern = PESEL.get_or_init(|| Regex::new(r"\b[0-9]{11}\b").expect("static PESEL regex"));
    for matched in pattern.find_iter(input) {
        let bytes = matched.as_str().as_bytes();
        if bytes.len() != 11 {
            continue;
        }
        let digits: [u8; 11] = bytes.try_into().expect("11-byte PESEL");
        if pesel_checksum_valid(&digits) && pesel_date_valid(&digits) {
            push_match(
                found,
                "pesel",
                matched.as_str(),
                matched.start(),
                matched.end(),
                keep_spans,
            );
        }
    }
}

fn iban_country_length(country: &str) -> Option<usize> {
    const LENGTHS: &[(&str, usize)] = &[
        ("AD", 24),
        ("AT", 20),
        ("BE", 16),
        ("BG", 22),
        ("CH", 21),
        ("CY", 28),
        ("CZ", 24),
        ("DE", 22),
        ("DK", 18),
        ("EE", 20),
        ("ES", 24),
        ("FI", 18),
        ("FR", 27),
        ("GB", 22),
        ("GR", 27),
        ("HR", 21),
        ("HU", 28),
        ("IE", 22),
        ("IS", 26),
        ("IT", 27),
        ("LI", 21),
        ("LT", 20),
        ("LU", 20),
        ("LV", 21),
        ("MC", 27),
        ("MT", 31),
        ("NL", 18),
        ("NO", 15),
        ("PL", 28),
        ("PT", 25),
        ("RO", 24),
        ("SE", 24),
        ("SI", 19),
        ("SK", 24),
    ];
    LENGTHS
        .iter()
        .find(|(code, _)| *code == country)
        .map(|(_, length)| *length)
}

fn iban_mod97_valid(iban: &str) -> bool {
    let mut remainder = 0u32;
    for character in iban.chars() {
        if character.is_ascii_digit() {
            remainder = (remainder * 10 + character.to_digit(10).unwrap_or(0)) % 97;
        } else if character.is_ascii_uppercase() {
            let value = character as u32 - 'A' as u32 + 10;
            remainder = (remainder * 100 + value) % 97;
        } else {
            return false;
        }
    }
    remainder == 1
}

fn find_ibans(input: &str, found: &mut Vec<Detection>, keep_spans: bool) {
    static IBAN_START: OnceLock<Regex> = OnceLock::new();
    let pattern = IBAN_START.get_or_init(|| {
        Regex::new(r"(?-u)\b[A-Za-z]{2}[0-9]{2}").expect("static IBAN start regex")
    });
    for matched in pattern.find_iter(input) {
        let start = matched.start();
        let country = matched.as_str()[..2].to_ascii_uppercase();
        let Some(expected) = iban_country_length(&country) else {
            continue;
        };
        // Collect exactly the expected number of alphanumeric characters
        // starting at this candidate. At most one space is allowed between
        // alphanumeric characters; anything else aborts this candidate only,
        // so a false prefix such as "AB12" cannot swallow a later real IBAN.
        let mut compact = String::with_capacity(expected);
        let mut end = start;
        let mut pending_space = false;
        let mut invalid = false;
        for (offset, character) in input[start..].char_indices() {
            if compact.len() == expected {
                break;
            }
            if character.is_ascii_alphanumeric() {
                compact.push(character.to_ascii_uppercase());
                pending_space = false;
                end = start + offset + character.len_utf8();
            } else if character == ' ' && !pending_space && !compact.is_empty() {
                pending_space = true;
            } else {
                invalid = true;
                break;
            }
        }
        if invalid || compact.len() != expected {
            continue;
        }
        if input[end..]
            .chars()
            .next()
            .is_some_and(|character| character.is_ascii_alphanumeric())
        {
            continue;
        }
        if iban_country_length(&compact[..2]) != Some(compact.len()) {
            continue;
        }
        let rearranged = format!("{}{}", &compact[4..], &compact[..4]);
        if iban_mod97_valid(&rearranged) {
            push_match(found, "iban", &input[start..end], start, end, keep_spans);
        }
    }
}

fn shannon_entropy_bits(token: &str) -> f64 {
    let chars = token.chars().collect::<Vec<_>>();
    if chars.is_empty() {
        return 0.0;
    }
    let mut counts = HashMap::<char, usize>::new();
    for character in chars.iter() {
        *counts.entry(*character).or_insert(0) += 1;
    }
    let length = chars.len() as f64;
    counts
        .values()
        .map(|count| {
            let probability = *count as f64 / length;
            -probability * probability.log2()
        })
        .sum()
}

fn looks_like_uuid(token: &str) -> bool {
    let bytes = token.as_bytes();
    if bytes.len() != 36 {
        return false;
    }
    for (index, byte) in bytes.iter().enumerate() {
        match index {
            8 | 13 | 18 | 23 => {
                if *byte != b'-' {
                    return false;
                }
            }
            _ => {
                if !byte.is_ascii_hexdigit() {
                    return false;
                }
            }
        }
    }
    true
}

fn find_entropy_tokens(
    input: &str,
    settings: EntropySettings,
    found: &mut Vec<Detection>,
    keep_spans: bool,
) {
    static TOKENS: OnceLock<Regex> = OnceLock::new();
    let pattern = TOKENS.get_or_init(|| Regex::new(r"\S+").expect("static entropy token regex"));
    let min_len = settings.min_len.max(32);
    let threshold = if settings.threshold_bits.is_finite()
        && settings.threshold_bits > 0.0
        && settings.threshold_bits <= 8.0
    {
        settings.threshold_bits
    } else {
        EntropySettings::default().threshold_bits
    };
    for matched in pattern.find_iter(input) {
        let token = matched.as_str();
        if token.chars().count() < min_len {
            continue;
        }
        if token.bytes().all(|byte| byte.is_ascii_hexdigit()) || looks_like_uuid(token) {
            continue;
        }
        if shannon_entropy_bits(token) >= threshold {
            push_match(
                found,
                "entropy",
                token,
                matched.start(),
                matched.end(),
                keep_spans,
            );
        }
    }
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

    fn opt_in_detectors() -> Vec<String> {
        ["email", "credit_card", "pesel", "iban", "entropy"]
            .into_iter()
            .map(str::to_owned)
            .collect()
    }

    fn pesel_with_checksum(prefix: &str) -> String {
        assert_eq!(prefix.len(), 10);
        let weights = [1u32, 3, 7, 9, 1, 3, 7, 9, 1, 3];
        let sum = prefix
            .bytes()
            .zip(weights)
            .map(|(byte, weight)| u32::from(byte - b'0') * weight)
            .sum::<u32>();
        let check = (10 - sum % 10) % 10;
        format!("{prefix}{check}")
    }

    #[test]
    fn opt_in_detectors_are_disabled_by_default_and_explicitly_enabled() {
        let sample = serde_json::json!({
            "email":"alice@example.com",
            "card":"4111 1111 1111 1111",
            "pesel":"44051401359",
            "iban":"GB82WEST12345698765432",
            "token":"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
        });
        let default = Dlp::new(1 << 20, all_detectors());
        let scan = default.scan(&sample, true);
        assert_eq!(scan.detections, 0, "{scan:?}");
        assert_eq!(scan.redactions, 0, "{scan:?}");

        let explicit = Dlp::new(1 << 20, opt_in_detectors());
        let scan = explicit.scan(&sample, true);
        for detector in ["email", "credit_card", "pesel", "iban", "entropy"] {
            assert!(
                scan.detectors.iter().any(|name| name == detector),
                "detector {detector} did not fire: {scan:?}"
            );
        }
    }

    #[test]
    fn luhn_credit_card_validator_vectors() {
        let d = Dlp::new(1 << 20, vec!["credit_card".into()]);
        for valid in [
            "4111111111111111",
            "4242424242424242",
            "5555555555554444",
            "378282246310005",
            "6011111111111117",
            "4111 1111 1111 1111",
            "4111-1111-1111-1111",
            "4222222222222",
        ] {
            let scan = d.scan(&serde_json::json!({"card": valid}), true);
            assert_eq!(scan.detections, 1, "missed valid card {valid}: {scan:?}");
            let redacted = scan.value["card"].as_str().unwrap();
            assert!(
                redacted.starts_with("[REDACTED:credit_card:"),
                "{valid}: {redacted}"
            );
        }
        for invalid in [
            "4111111111111112",
            "4242424242424241",
            "1234567890123",
            "12345678901234567890",
        ] {
            let scan = d.scan(&serde_json::json!({"card": invalid}), true);
            assert_eq!(scan.detections, 0, "accepted invalid card {invalid}");
        }
    }

    #[test]
    fn credit_card_detected_next_to_cvv_date_and_prefix_groups() {
        let d = Dlp::new(1 << 20, vec!["credit_card".into()]);
        for (text, expected) in [
            ("4111 1111 1111 1111 123", "4111 1111 1111 1111 123"),
            ("4111111111111111 123", "4111111111111111 123"),
            ("4111 1111 1111 1111 12/28", "4111 1111 1111 1111 12/28"),
            ("1 4111 1111 1111 1111", "1 4111 1111 1111 1111"),
            (
                "order 1234 4111 1111 1111 1111",
                "order 1234 4111 1111 1111 1111",
            ),
            ("4111-1111-1111-1111 123", "4111-1111-1111-1111 123"),
        ] {
            let scan = d.scan(&serde_json::json!({"text": text}), true);
            assert_eq!(scan.detections, 1, "missed card in {expected:?}: {scan:?}");
            let redacted = scan.value["text"].as_str().unwrap();
            assert!(redacted.contains("[REDACTED:credit_card:"), "{redacted}");
            assert!(!redacted.contains("4111"), "{redacted}");
        }
        // Trivial all-zero digit string must not pass as a card.
        let zeros = d.scan(&serde_json::json!({"text":"0000 0000 0000 0000"}), true);
        assert_eq!(zeros.detections, 0, "{zeros:?}");
    }

    #[test]
    fn normalized_fingerprints_share_card_separators_and_email_case() {
        let card = Dlp::new(1 << 20, vec!["credit_card".into()]);
        let seen = card.scan(&serde_json::json!({"card":"4111-1111-1111-1111"}), false);
        let fingerprints = seen.fingerprints.into_iter().collect::<HashSet<_>>();
        for variant in [
            "4111-1111-1111-1111",
            "4111 1111 1111 1111",
            "4111111111111111",
        ] {
            assert!(
                card.contains_known_fingerprint(
                    &serde_json::json!({"data": variant}),
                    &fingerprints
                ),
                "card fingerprint missed separator variant {variant}"
            );
        }
        let email = Dlp::new(1 << 20, vec!["email".into()]);
        let seen = email.scan(&serde_json::json!({"mail":"Alice@Example.com"}), false);
        let fingerprints = seen.fingerprints.into_iter().collect::<HashSet<_>>();
        for variant in [
            "Alice@Example.com",
            "alice@example.com",
            "ALICE@EXAMPLE.COM",
        ] {
            assert!(
                email.contains_known_fingerprint(
                    &serde_json::json!({"data": variant}),
                    &fingerprints
                ),
                "email fingerprint missed case variant {variant}"
            );
        }
    }

    #[test]
    fn overlapping_entropy_and_credential_spans_preserve_surrounding_text() {
        let token = "ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
        let d = Dlp::new(1 << 20, vec!["github".into(), "entropy".into()]);
        let scan = d.scan(
            &serde_json::json!({"text": format!("before {token} after")}),
            true,
        );
        assert!(scan.detections >= 2, "{scan:?}");
        let redacted = scan.value["text"].as_str().unwrap();
        assert!(redacted.starts_with("before [REDACTED:"), "{redacted}");
        assert!(redacted.ends_with(" after"), "{redacted}");
        assert!(!redacted.contains(token), "{redacted}");
    }

    #[test]
    fn pesel_validator_checks_checksum_and_date() {
        let d = Dlp::new(1 << 20, vec!["pesel".into()]);
        assert_eq!(pesel_with_checksum("4405140135"), "44051401359");
        let valid_2000s = pesel_with_checksum("0221010000");
        for valid in ["44051401359".to_owned(), valid_2000s] {
            let scan = d.scan(&serde_json::json!({"pesel": valid}), true);
            assert_eq!(scan.detections, 1, "missed valid PESEL {valid}: {scan:?}");
            let redacted = scan.value["pesel"].as_str().unwrap();
            assert!(redacted.starts_with("[REDACTED:pesel:"), "{redacted}");
        }
        // 29 February 2000 is valid (leap year divisible by 400).
        let valid_leap_2000 = pesel_with_checksum("0022290000");
        let scan = d.scan(&serde_json::json!({"pesel": valid_leap_2000}), true);
        assert_eq!(
            scan.detections, 1,
            "missed valid leap-day PESEL {valid_leap_2000}: {scan:?}"
        );
        let invalid_checksum = "44051401358";
        let invalid_date = pesel_with_checksum("4413010000");
        let invalid_month_93 = pesel_with_checksum("4493010000");
        let invalid_day_zero = pesel_with_checksum("4405000000");
        let invalid_april_31 = pesel_with_checksum("4404310000");
        let invalid_feb_29_1900 = pesel_with_checksum("0002290000");
        let invalid_feb_29_2001 = pesel_with_checksum("0122290000");
        for invalid in [
            invalid_checksum.to_owned(),
            invalid_date,
            invalid_month_93,
            invalid_day_zero,
            invalid_april_31,
            invalid_feb_29_1900,
            invalid_feb_29_2001,
        ] {
            let scan = d.scan(&serde_json::json!({"pesel": invalid}), true);
            assert_eq!(
                scan.detections, 0,
                "accepted invalid PESEL {invalid}: {scan:?}"
            );
        }
    }

    #[test]
    fn iban_validator_uses_country_lengths_and_mod97() {
        let d = Dlp::new(1 << 20, vec!["iban".into()]);
        for valid in [
            "GB82WEST12345698765432",
            "DE89370400440532013000",
            "FR1420041010050500013M02606",
            "NL91ABNA0417164300",
            "PL61109010140000071219812874",
            "PL61 1090 1014 0000 0712 1981 2874",
            "GB82 WEST 1234 5698 7654 32",
        ] {
            let scan = d.scan(&serde_json::json!({"iban": valid}), true);
            assert_eq!(scan.detections, 1, "missed valid IBAN {valid}: {scan:?}");
            let redacted = scan.value["iban"].as_str().unwrap();
            assert!(redacted.starts_with("[REDACTED:iban:"), "{redacted}");
        }
        for (text, prefix, suffix) in [
            (
                "Send to GB82WEST12345698765432 today",
                "Send to [REDACTED:iban:",
                " today",
            ),
            ("DE89 3704 0044 0532 0130 00 EUR", "[REDACTED:iban:", " EUR"),
            (
                "ref AB12 GB82WEST12345698765432",
                "ref AB12 [REDACTED:iban:",
                "",
            ),
            (
                "Transfer PL61 1090 1014 0000 0712 1981 2874 now",
                "Transfer [REDACTED:iban:",
                " now",
            ),
        ] {
            let scan = d.scan(&serde_json::json!({"text": text}), true);
            assert_eq!(scan.detections, 1, "missed IBAN in {text:?}: {scan:?}");
            let redacted = scan.value["text"].as_str().unwrap();
            assert!(redacted.starts_with(prefix), "{text}: {redacted}");
            assert!(redacted.ends_with(suffix), "{text}: {redacted}");
        }
        for invalid in [
            "GB83WEST12345698765432",
            "DE8937040044053201300",
            "GB82WEST1234569876543",
            "ZZ82WEST12345698765432",
        ] {
            let scan = d.scan(&serde_json::json!({"iban": invalid}), true);
            assert_eq!(
                scan.detections, 0,
                "accepted invalid IBAN {invalid}: {scan:?}"
            );
        }
    }

    #[test]
    fn email_detector_redacts_only_the_address_and_preserves_placeholder_format() {
        let d1 = Dlp::new(1 << 20, vec!["email".into()]);
        let d2 = Dlp::new(1 << 20, vec!["email".into()]);
        let original = "contact alice@example.com now";
        let scan = d1.scan(&serde_json::json!({"text": original}), true);
        assert_eq!(scan.detections, 1, "{scan:?}");
        let redacted = scan.value["text"].as_str().unwrap();
        assert!(
            redacted.starts_with("contact [REDACTED:email:"),
            "{redacted}"
        );
        assert!(redacted.ends_with(" now"), "{redacted}");
        assert!(!redacted.contains("alice@example.com"));
        let placeholder = redacted
            .strip_prefix("contact ")
            .unwrap()
            .strip_suffix(" now")
            .unwrap();
        assert_eq!(placeholder.len(), "[REDACTED:email:12345678]".len());
        assert!(placeholder.starts_with("[REDACTED:email:"));
        assert!(placeholder.ends_with(']'));
        let hash = &placeholder["[REDACTED:email:".len()..placeholder.len() - 1];
        assert_eq!(hash.len(), 8);
        assert!(hash.bytes().all(|byte| byte.is_ascii_hexdigit()));

        // Same Dlp key => stable placeholder; different process key differs.
        let again = d1.scan(&serde_json::json!({"text": original}), true);
        assert_eq!(again.value["text"], scan.value["text"]);
        let other = d2.scan(&serde_json::json!({"text": original}), true);
        assert_ne!(other.value["text"], scan.value["text"]);
    }

    #[test]
    fn entropy_detector_thresholds_and_exclusions() {
        let high = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let settings = EntropySettings::default();
        let d = Dlp::with_settings(1 << 20, vec!["entropy".into()], 3, settings);
        let scan = d.scan(
            &serde_json::json!({"text": format!("keep {high} end")}),
            true,
        );
        assert_eq!(scan.detections, 1, "{scan:?}");
        let redacted = scan.value["text"].as_str().unwrap();
        assert!(
            redacted.starts_with("keep [REDACTED:entropy:"),
            "{redacted}"
        );
        assert!(redacted.ends_with(" end"), "{redacted}");
        assert!(!redacted.contains(high));

        // Low entropy, too short, pure hex and UUID tokens are not entropy hits.
        let low = "a".repeat(64);
        let short = "aB3dE6gH9jK2mN5p";
        let hex = "deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef";
        let uuid = "550e8400-e29b-41d4-a716-446655440000";
        for token in [low.as_str(), short, hex, uuid] {
            let scan = d.scan(&serde_json::json!({"text": token}), true);
            assert_eq!(
                scan.detections, 0,
                "false entropy hit for {token}: {scan:?}"
            );
        }

        // Custom threshold/min_len settings are honoured.
        let strict = Dlp::with_settings(
            1 << 20,
            vec!["entropy".into()],
            3,
            EntropySettings {
                min_len: 40,
                threshold_bits: 7.0,
            },
        );
        let scan = strict.scan(&serde_json::json!({"text": high}), true);
        assert_eq!(scan.detections, 0, "{scan:?}");

        // Out-of-range library thresholds (including > 8.0) fall back to the
        // default threshold instead of disabling or weakening detection.
        let fallback = Dlp::with_settings(
            1 << 20,
            vec!["entropy".into()],
            3,
            EntropySettings {
                min_len: 32,
                threshold_bits: 9.0,
            },
        );
        let scan = fallback.scan(&serde_json::json!({"text": high}), true);
        assert_eq!(scan.detections, 1, "{scan:?}");
    }

    #[test]
    fn email_detector_rejects_malformed_domains() {
        let d = Dlp::new(1 << 20, vec!["email".into()]);
        for text in ["a@..com", "a@-b.com", "a@b-.com"] {
            let scan = d.scan(&serde_json::json!({"text": text}), true);
            assert_eq!(
                scan.detections, 0,
                "accepted malformed email {text}: {scan:?}"
            );
        }
        let scan = d.scan(&serde_json::json!({"text":"ok@sub.example.com"}), true);
        assert_eq!(scan.detections, 1, "{scan:?}");
    }

    #[test]
    fn opt_in_corpus_has_no_credit_card_or_pesel_false_positives() {
        let d = Dlp::new(1 << 20, opt_in_detectors());
        let corpus = [
            "+48 123 456 789",
            "+1 (555) 123-4567",
            "555-123-4567",
            "12345678901",
            "1700000000",
            "2026-12-15T12:34:56Z",
            "1699999999999",
            "ORD-2026-00012345",
            "1234567890123456",
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            "356a192b7913b04c54574d18c28d46e6395428ab",
            "550e8400-e29b-41d4-a716-446655440000",
        ];
        for text in corpus {
            let scan = d.scan(&serde_json::json!({"text": text}), true);
            assert_eq!(scan.detections, 0, "false positive for {text}: {scan:?}");
        }
    }
}
