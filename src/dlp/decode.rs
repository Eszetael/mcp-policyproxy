//! Bounded decoding pipeline for DLP candidate generation.
//!
//! Supports percent, base64 (standard + URL-safe, including MIME 76 / PEM 64
//! line wrapping) and hex (`[0-9a-fA-F]{40,}` with optional `:`/space pair
//! separators), plus bounded multi-layer BFS decoding and line-split/string
//! concatenation windows. Every layer is bounded by a hard budget.

use aho_corasick::AhoCorasick;
use base64::Engine;
use regex::Regex;
use std::{
    collections::{HashSet, VecDeque},
    sync::OnceLock,
};

pub(crate) const DEFAULT_DECODE_DEPTH: usize = 3;
pub(crate) const MAX_CANDIDATES: usize = 64;
const LINE_PREFIX_DISTANCE: usize = 64;
const REGEX_TOKEN_MIN: usize = 20;

pub(crate) struct DecodedCandidates {
    pub candidates: Vec<String>,
    pub budget_exceeded: bool,
}

/// BFS over decoded candidates. The first candidate is the normalized input.
/// When a budget is exceeded the partial result is returned with
/// `budget_exceeded = true` (callers fail closed).
pub(crate) fn decode_candidates(
    input: &str,
    max_depth: usize,
    max_scan_bytes: usize,
) -> DecodedCandidates {
    let max_depth = max_depth.clamp(1, 4);
    let max_decoded_bytes = input.len().saturating_mul(4);
    let normalized = super::normalize(input);
    let mut result = DecodedCandidates {
        candidates: vec![normalized.clone()],
        budget_exceeded: false,
    };
    let mut seen = HashSet::new();
    seen.insert(normalized.clone());
    if max_depth == 1 {
        // `decode_depth: 1` preserves the v0.1 single-layer candidate set:
        // percent decoding plus whole-value / contiguous base64 tokens only.
        let mut total_decoded_bytes = 0usize;
        for decoded in legacy_transformations(&result.candidates[0]) {
            let candidate = super::normalize(&decoded);
            if candidate.is_empty() || !seen.insert(candidate.clone()) {
                continue;
            }
            if result.candidates.len() >= MAX_CANDIDATES {
                result.budget_exceeded = true;
                break;
            }
            total_decoded_bytes = total_decoded_bytes.saturating_add(candidate.len());
            if total_decoded_bytes > max_decoded_bytes
                || total_decoded_bytes > max_scan_bytes
                || candidate.len() > max_scan_bytes
            {
                result.budget_exceeded = true;
                break;
            }
            result.candidates.push(candidate);
        }
        return result;
    }

    let mut queue = VecDeque::new();
    queue.push_back((normalized, 0usize));
    let mut total_decoded_bytes = 0usize;

    while let Some((current, depth)) = queue.pop_front() {
        if result.budget_exceeded {
            break;
        }
        if depth >= max_depth {
            // Still decodable beyond the configured depth: fail closed as a
            // budget violation instead of silently missing a deeper secret.
            if transformations(&current)
                .into_iter()
                .map(|candidate| super::normalize(&candidate))
                .any(|candidate| !candidate.is_empty() && !seen.contains(&candidate))
            {
                result.budget_exceeded = true;
            }
            continue;
        }
        for decoded in transformations(&current) {
            let candidate = super::normalize(&decoded);
            if candidate.is_empty() || !seen.insert(candidate.clone()) {
                continue;
            }
            if result.candidates.len() >= MAX_CANDIDATES {
                result.budget_exceeded = true;
                break;
            }
            total_decoded_bytes = total_decoded_bytes.saturating_add(candidate.len());
            if total_decoded_bytes > max_decoded_bytes
                || total_decoded_bytes > max_scan_bytes
                || candidate.len() > max_scan_bytes
            {
                result.budget_exceeded = true;
                break;
            }
            result.candidates.push(candidate.clone());
            queue.push_back((candidate, depth + 1));
        }
    }
    result
}

/// v0.1-compatible single-layer transforms (used only for `decode_depth: 1`).
fn legacy_transformations(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    let mut push = |candidate: String| {
        if !candidate.is_empty() && candidate != text && seen.insert(candidate.clone()) {
            out.push(candidate);
        }
    };
    if text.contains('%')
        && let Ok(decoded) = urlencoding::decode(text)
    {
        push(decoded.into_owned());
    }
    let decode_base64 = |source: &str| -> Option<String> {
        if source.len() < REGEX_TOKEN_MIN {
            return None;
        }
        for engine in [
            &base64::engine::general_purpose::STANDARD,
            &base64::engine::general_purpose::STANDARD_NO_PAD,
            &base64::engine::general_purpose::URL_SAFE,
            &base64::engine::general_purpose::URL_SAFE_NO_PAD,
        ] {
            if let Ok(bytes) = engine.decode(source)
                && let Ok(decoded) = std::str::from_utf8(&bytes)
            {
                return Some(decoded.to_owned());
            }
        }
        None
    };
    if let Some(decoded) = decode_base64(text) {
        push(decoded);
    }
    static LEGACY_TOKENS: OnceLock<Regex> = OnceLock::new();
    let pattern = LEGACY_TOKENS.get_or_init(|| {
        Regex::new(r"[A-Za-z0-9_+/\-]{20,}={0,2}").expect("static legacy base64 regex")
    });
    for token in pattern.find_iter(text).map(|found| found.as_str()) {
        if let Some(decoded) = decode_base64(token) {
            push(decoded);
        }
    }
    out
}

/// All one-layer transformations of a candidate (already normalized results
/// are normalized by the caller).
fn transformations(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    let mut push = |candidate: String| {
        if !candidate.is_empty() && candidate != text && seen.insert(candidate.clone()) {
            out.push(candidate);
        }
    };

    // Percent decoding.
    if text.contains('%')
        && let Ok(decoded) = urlencoding::decode(text)
    {
        push(decoded.into_owned());
    }

    // Base64: whole value, long tokens and MIME/PEM line-wrapped blocks.
    let mut base64_sources: Vec<String> = Vec::new();
    if text.len() >= REGEX_TOKEN_MIN {
        base64_sources.push(text.to_owned());
    }
    for token in base64_tokens(text) {
        base64_sources.push(token);
    }
    for joined in line_wrapped_base64(text) {
        base64_sources.push(joined);
    }
    let mut seen_sources = HashSet::new();
    for source in base64_sources {
        if source.len() < REGEX_TOKEN_MIN || !seen_sources.insert(source.clone()) {
            continue;
        }
        for engine in [
            &base64::engine::general_purpose::STANDARD,
            &base64::engine::general_purpose::STANDARD_NO_PAD,
            &base64::engine::general_purpose::URL_SAFE,
            &base64::engine::general_purpose::URL_SAFE_NO_PAD,
        ] {
            if let Ok(bytes) = engine.decode(&source)
                && let Ok(decoded) = std::str::from_utf8(&bytes)
            {
                push(decoded.to_owned());
                break;
            }
        }
    }

    // Hex: contiguous [0-9a-fA-F]{40,} and pair-separated (: or space).
    for token in hex_tokens(text) {
        if let Some(decoded) = hex_decode(&token) {
            push(decoded);
        }
    }

    // Split-line and string-concatenation windows near a detector prefix.
    for compact in compact_windows(text) {
        push(compact);
    }

    out
}

/// Long base64-looking substrings inside a larger text. Pure hex tokens
/// (>= 40 chars) are left to the hex transform so SHA-256 values and
/// Cargo.lock checksums are not double-decoded as base64.
fn base64_tokens(input: &str) -> Vec<String> {
    static TOKENS: OnceLock<Regex> = OnceLock::new();
    let pattern = TOKENS.get_or_init(|| {
        Regex::new(r"[A-Za-z0-9_+/\-]{20,}={0,2}").expect("static base64 token regex")
    });
    pattern
        .find_iter(input)
        .map(|found| found.as_str())
        .filter(|token| token.len() >= REGEX_TOKEN_MIN)
        .filter(|token| {
            !(token.len() >= 40
                && token.len() % 2 == 0
                && token.bytes().all(|byte| byte.is_ascii_hexdigit()))
        })
        .map(str::to_owned)
        .collect()
}

/// Join MIME 76 / PEM 64 line-wrapped base64 blocks before decoding.
fn line_wrapped_base64(input: &str) -> Vec<String> {
    let mut results = Vec::new();
    let mut run = String::new();
    let mut run_lines: Vec<usize> = Vec::new();
    let flush = |run: &mut String, run_lines: &mut Vec<usize>, results: &mut Vec<String>| {
        if run_lines.len() >= 2
            && run.len() >= REGEX_TOKEN_MIN
            && run_lines[..run_lines.len() - 1]
                .iter()
                .all(|length| *length == 64 || *length == 76)
        {
            results.push(std::mem::take(run));
        } else {
            run.clear();
        }
        run_lines.clear();
    };
    for segment in input.split_inclusive('\n') {
        let line = segment.strip_suffix('\n').unwrap_or(segment);
        let line = line.strip_suffix('\r').unwrap_or(line);
        let base64ish = line.len() >= 4
            && line.bytes().all(|byte| {
                byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'/' | b'=' | b'-' | b'_')
            });
        if base64ish {
            run.push_str(line);
            run_lines.push(line.len());
        } else {
            flush(&mut run, &mut run_lines, &mut results);
        }
    }
    flush(&mut run, &mut run_lines, &mut results);
    results
}

fn hex_tokens(input: &str) -> Vec<String> {
    static CONTIGUOUS: OnceLock<Regex> = OnceLock::new();
    static SEPARATED: OnceLock<Regex> = OnceLock::new();
    let contiguous = CONTIGUOUS
        .get_or_init(|| Regex::new(r"[0-9a-fA-F]{40,}").expect("static contiguous hex regex"));
    let separated = SEPARATED.get_or_init(|| {
        Regex::new(r"(?:[0-9a-fA-F]{2}(?::| )){19,}[0-9a-fA-F]{2}")
            .expect("static separated hex regex")
    });
    let mut tokens = Vec::new();
    for found in contiguous.find_iter(input) {
        let text = found.as_str();
        if text.len() % 2 == 0 {
            tokens.push(text.to_owned());
        }
    }
    for found in separated.find_iter(input) {
        let text = found.as_str();
        let compact = text
            .chars()
            .filter(|character| *character != ':' && *character != ' ')
            .collect::<String>();
        if compact.len() >= 40 && compact.len() % 2 == 0 {
            tokens.push(compact);
        }
    }
    tokens
}

fn hex_decode(text: &str) -> Option<String> {
    if text.len() < 40 || !text.len().is_multiple_of(2) {
        return None;
    }
    let bytes = text.as_bytes();
    let mut decoded = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.as_chunks::<2>().0 {
        let high = (pair[0] as char).to_digit(16)?;
        let low = (pair[1] as char).to_digit(16)?;
        decoded.push(((high << 4) | low) as u8);
    }
    String::from_utf8(decoded).ok()
}

fn prefixes_automaton() -> &'static AhoCorasick {
    // Specific credential/db triggers only: the generic `://` prefilter
    // appears in every URL (e.g. Cargo.lock sources) and must not trigger
    // whitespace-stripping windows across lines.
    const COMPACT_PREFIXES: &[&str] = &[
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
        "postgres://",
        "postgresql://",
        "mysql://",
        "mongodb://",
        "mongodb+srv://",
        "redis://",
    ];
    static MATCHER: OnceLock<AhoCorasick> = OnceLock::new();
    MATCHER.get_or_init(|| {
        AhoCorasick::builder()
            .ascii_case_insensitive(true)
            .build(COMPACT_PREFIXES)
            .expect("static detector prefix automaton")
    })
}

/// Candidate with whitespace stripped (and `" + "` string concatenation
/// removed) for windows where a detector prefix is close to a line break or
/// concatenation. Only applied near a detector prefix to keep benign text
/// from being over-expanded.
fn compact_windows(input: &str) -> Vec<String> {
    if input.len() < 8 || !(input.contains('\n') || input.contains('\r') || input.contains('+')) {
        return Vec::new();
    }
    static CONCAT: OnceLock<Regex> = OnceLock::new();
    let concat = CONCAT.get_or_init(|| Regex::new(r#""\s*\+\s*""#).expect("concat regex"));
    let mut results = Vec::new();
    let mut seen = HashSet::new();
    for found in prefixes_automaton().find_iter(input).take(MAX_CANDIDATES) {
        let start = floor_boundary(input, found.start());
        let end = ceil_boundary(input, found.end());
        let near_start = floor_boundary(input, start.saturating_sub(LINE_PREFIX_DISTANCE));
        let near_end = ceil_boundary(input, (end + LINE_PREFIX_DISTANCE).min(input.len()));
        let near = &input[near_start..near_end];
        let has_line_break = near.contains('\n') || near.contains('\r');
        let has_concat = concat.is_match(near);
        if !has_line_break && !has_concat {
            continue;
        }
        let window_start = floor_boundary(input, start.saturating_sub(32));
        let window_end = ceil_boundary(input, (end + 256).min(input.len()));
        let window = &input[window_start..window_end];
        let without_concat = concat.replace_all(window, "");
        let compact = without_concat
            .chars()
            .filter(|character| !character.is_whitespace())
            .collect::<String>();
        if !compact.is_empty() && compact != input && seen.insert(compact.clone()) {
            results.push(compact);
        }
    }
    results
}

fn floor_boundary(text: &str, mut index: usize) -> usize {
    index = index.min(text.len());
    while index > 0 && !text.is_char_boundary(index) {
        index -= 1;
    }
    index
}

fn ceil_boundary(text: &str, mut index: usize) -> usize {
    index = index.min(text.len());
    while index < text.len() && !text.is_char_boundary(index) {
        index += 1;
    }
    index
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn line_wrapped_base64_is_joined_for_mime_and_pem_lengths() {
        let plain = "AKIA1234567890ABCDEF".repeat(3);
        let encoded = base64::engine::general_purpose::STANDARD.encode(plain.as_bytes());
        for width in [64usize, 76] {
            let mut wrapped = String::new();
            for chunk in encoded.as_bytes().chunks(width) {
                wrapped.push_str(std::str::from_utf8(chunk).unwrap());
                wrapped.push('\n');
            }
            let decoded = decode_candidates(&wrapped, 3, 1 << 20);
            assert!(!decoded.budget_exceeded);
            assert!(
                decoded
                    .candidates
                    .iter()
                    .any(|candidate| candidate == &plain),
                "width {width}: {:?}",
                decoded.candidates
            );
        }
    }

    #[test]
    fn hex_variants_and_separators_decode() {
        let hex = "414b494131323334353637383930414243444546";
        for candidate in [
            hex.to_owned(),
            hex.to_ascii_uppercase(),
            hex.as_bytes()
                .chunks(2)
                .map(|chunk| std::str::from_utf8(chunk).unwrap())
                .collect::<Vec<_>>()
                .join(":"),
            hex.as_bytes()
                .chunks(2)
                .map(|chunk| std::str::from_utf8(chunk).unwrap())
                .collect::<Vec<_>>()
                .join(" "),
        ] {
            let decoded = decode_candidates(&candidate, 3, 1 << 20);
            assert!(!decoded.budget_exceeded, "{candidate}");
            assert!(
                decoded
                    .candidates
                    .iter()
                    .any(|candidate| candidate == "AKIA1234567890ABCDEF"),
                "{candidate}: {:?}",
                decoded.candidates
            );
        }
    }
}
