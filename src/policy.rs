use crate::{config::ServerConfig, session::Session};
use globset::{GlobBuilder, GlobMatcher};
use serde_json::Value;
use std::borrow::Cow;

pub fn allowed(server: &ServerConfig, tool: &str, annotations_read_only_pinned: bool) -> bool {
    if matches_any(&server.deny_tools, tool) {
        return false;
    }
    if server.read_only {
        return matches_any(&server.allow_tools, tool) || annotations_read_only_pinned;
    }
    true
}

pub fn constraints_allow(server: &ServerConfig, tool: &str, arguments: &Value) -> bool {
    for constraint in server
        .arg_constraints
        .iter()
        .filter(|c| c.tool.eq_ignore_ascii_case(tool))
    {
        let Some(value) = arguments.pointer(&constraint.pointer) else {
            continue;
        };
        let text = match value {
            Value::String(s) => s.clone(),
            _ => value.to_string(),
        };
        let Ok(re) = regex::Regex::new(&constraint.deny_regex) else {
            return false;
        };
        if decoded_candidates(&text)
            .iter()
            .any(|candidate| re.is_match(candidate))
        {
            return false;
        }
    }
    true
}

pub fn self_protect(arguments: &Value, protected_paths: &[String]) -> bool {
    fn scan(v: &Value, paths: &[String]) -> bool {
        match v {
            Value::String(s) => decoded_candidates(s)
                .iter()
                .any(|candidate| paths.iter().any(|p| !p.is_empty() && candidate.contains(p))),
            Value::Array(values) => values.iter().any(|v| scan(v, paths)),
            Value::Object(map) => map
                .iter()
                .any(|(k, v)| scan(&Value::String(k.clone()), paths) || scan(v, paths)),
            _ => false,
        }
    }
    scan(arguments, protected_paths)
}

fn decoded_candidates(value: &str) -> Vec<String> {
    let mut candidates = vec![value.to_owned()];
    let decoded = urlencoding::decode(value).unwrap_or(Cow::Borrowed(value));
    if decoded.as_ref() != value {
        candidates.push(decoded.into_owned());
    }
    if value.len() >= 20 {
        use base64::Engine;
        for engine in [
            &base64::engine::general_purpose::STANDARD,
            &base64::engine::general_purpose::URL_SAFE,
            &base64::engine::general_purpose::URL_SAFE_NO_PAD,
        ] {
            if let Ok(bytes) = engine.decode(value)
                && let Ok(text) = String::from_utf8(bytes)
            {
                candidates.push(text);
                break;
            }
        }
    }
    candidates
}

fn matches_any(patterns: &[String], value: &str) -> bool {
    patterns.iter().any(|p| {
        GlobBuilder::new(p)
            .case_insensitive(true)
            .build()
            .is_ok_and(|g| {
                let matcher: GlobMatcher = g.compile_matcher();
                matcher.is_match(value)
            })
    })
}

pub fn record_response_taint(session: &mut Session, labels: &[String], fingerprints: &[String]) {
    session.add_labels(labels.iter().cloned());
    session
        .secret_fingerprints
        .extend(fingerprints.iter().cloned());
}
