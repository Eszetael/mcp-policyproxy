use hmac::{Hmac, Mac};
use rand::RngCore;
use regex::Regex;
use serde_json::Value;
use sha2::Sha256;
use std::borrow::Cow;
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
    pub redactions: usize,
    pub fingerprints: Vec<String>,
    pub oversized: bool,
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
        self.walk(
            &mut out.value,
            redact,
            &mut out.redactions,
            &mut out.fingerprints,
        );
        out
    }

    pub fn contains_known_fingerprint(&self, value: &Value, fingerprints: &[String]) -> bool {
        let normalized = normalize(&value.to_string());
        fingerprints.iter().any(|fp| {
            secret_matches_with_decode(&normalized, &self.detectors)
                .0
                .iter()
                .any(|(_, secret)| fingerprint(&self.key, secret) == *fp)
        })
    }

    fn walk(
        &self,
        value: &mut Value,
        redact: bool,
        redactions: &mut usize,
        fingerprints: &mut Vec<String>,
    ) {
        match value {
            Value::String(s) => {
                let normalized = normalize(s);
                let (matches, decoded) = secret_matches_with_decode(&normalized, &self.detectors);
                for (_, secret) in &matches {
                    fingerprints.push(fingerprint(&self.key, secret));
                }
                if redact && !matches.is_empty() {
                    if decoded {
                        let (detector, secret) = &matches[0];
                        *s = format!(
                            "[REDACTED:{detector}:{}]",
                            &fingerprint(&self.key, secret)[..8]
                        );
                        *redactions += 1;
                        return;
                    }
                    let mut replaced = normalized;
                    for (detector, secret) in matches.iter().rev() {
                        let placeholder = format!(
                            "[REDACTED:{detector}:{}]",
                            &fingerprint(&self.key, secret)[..8]
                        );
                        replaced = replaced.replacen(secret, &placeholder, 1);
                        *redactions += 1;
                    }
                    *s = replaced;
                }
            }
            Value::Array(values) => {
                for v in values {
                    self.walk(v, redact, redactions, fingerprints);
                }
            }
            Value::Object(map) => {
                for (key, v) in map.iter_mut() {
                    let normalized = normalize(key);
                    let (matches, _) = secret_matches_with_decode(&normalized, &self.detectors);
                    for (_, secret) in matches {
                        fingerprints.push(fingerprint(&self.key, &secret));
                    }
                    self.walk(v, redact, redactions, fingerprints);
                }
            }
            _ => {}
        }
    }
}

fn normalize(input: &str) -> String {
    input
        .nfkc()
        .filter(|c| {
            let n = *c as u32;
            !matches!(n, 0x200B..=0x200F | 0x202A..=0x202E | 0x2060..=0x206F | 0xFEFF)
        })
        .collect()
}

fn fingerprint(key: &[u8], secret: &str) -> String {
    let mut mac = HmacSha256::new_from_slice(key).expect("HMAC accepts any key size");
    mac.update(secret.as_bytes());
    format!("{:x}", mac.finalize().into_bytes())
}

fn secret_matches_with_decode(input: &str, enabled: &[String]) -> (Vec<(String, String)>, bool) {
    let direct = secret_matches_direct(input, enabled);
    if !direct.is_empty() {
        return (direct, false);
    }
    if input.len() < 20 {
        return (Vec::new(), false);
    }
    let percent_decoded = urlencoding::decode(input).unwrap_or(Cow::Borrowed(input));
    if percent_decoded != input {
        let decoded = normalize(&percent_decoded);
        let found = secret_matches_direct(&decoded, enabled);
        if !found.is_empty() {
            return (found, true);
        }
    }
    use base64::Engine;
    for engine in [
        &base64::engine::general_purpose::STANDARD,
        &base64::engine::general_purpose::URL_SAFE,
        &base64::engine::general_purpose::URL_SAFE_NO_PAD,
    ] {
        if let Ok(bytes) = engine.decode(input)
            && let Ok(text) = std::str::from_utf8(&bytes)
        {
            let found = secret_matches_direct(&normalize(text), enabled);
            if !found.is_empty() {
                return (found, true);
            }
        }
    }
    (Vec::new(), false)
}

fn secret_matches_direct(input: &str, enabled: &[String]) -> Vec<(String, String)> {
    // Prefix filter avoids running expressions on ordinary source/text.
    let bytes = input.as_bytes();
    let candidate = b"Aghxs-krR"
        .iter()
        .any(|byte| memchr::memchr(*byte, bytes).is_some());
    if !candidate {
        return Vec::new();
    }
    let mut found = Vec::new();
    for (name, pattern) in detector_patterns() {
        if !enabled.iter().any(|d| d == name) {
            continue;
        }
        if let Some(re) = pattern.captures(input)
            && let Some(m) = re.get(0)
        {
            if *name == "db_url"
                && re.get(1).is_some_and(|host| {
                    matches!(
                        host.as_str().to_ascii_lowercase().as_str(),
                        "localhost" | "127.0.0.1"
                    )
                })
            {
                continue;
            }
            found.push((name.to_string(), m.as_str().to_owned()));
        }
    }
    found.sort_by_key(|(_, s)| s.len());
    found.dedup_by(|a, b| a.1 == b.1);
    found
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
        ("private_key", Regex::new(r"(?s)-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----.*?-----END (?:RSA |EC |OPENSSH )?PRIVATE KEY-----").unwrap()),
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
        assert!(
            result.value["token"]
                .as_str()
                .unwrap()
                .starts_with("[REDACTED:aws:")
        );
        assert!(result.value["uuid"].as_str().unwrap().starts_with("550e"));
    }
}
