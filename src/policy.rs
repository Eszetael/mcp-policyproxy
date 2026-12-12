use crate::{config::ServerConfig, session::Session};
use globset::{GlobBuilder, GlobMatcher};
use serde_json::Value;
use std::borrow::Cow;
use std::path::PathBuf;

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

/// Tripwire: reject any tool call whose decoded arguments reference the
/// proxy's own config, lockfile, env_file or audit paths. Paths are
/// canonicalized at startup and matched against normalized candidate
/// components, the file name, the parent directory and de-globbed variants.
pub fn self_protect(arguments: &Value, protected_paths: &[String]) -> bool {
    fn scan(v: &Value, paths: &[String]) -> bool {
        match v {
            Value::String(s) => candidate_hits(s, paths),
            Value::Array(values) => values.iter().any(|v| scan(v, paths)),
            Value::Object(map) => map
                .iter()
                .any(|(k, v)| candidate_hits(k, paths) || scan(v, paths)),
            _ => false,
        }
    }
    scan(arguments, protected_paths)
}

fn candidate_hits(value: &str, paths: &[String]) -> bool {
    if paths.is_empty() {
        return false;
    }
    decoded_candidates(value).into_iter().any(|candidate| {
        let expanded = expand_home(&candidate);
        let normalized = normalize_path(&expanded);
        let deglobbed = normalized
            .chars()
            .filter(|c| !matches!(c, '*' | '?' | '[' | ']'))
            .collect::<String>();
        let lowered = normalized.to_lowercase();
        let lowered_deglobbed = deglobbed.to_lowercase();
        paths.iter().any(|path| {
            let needle = path.to_lowercase();
            !needle.is_empty() && (lowered.contains(&needle) || lowered_deglobbed.contains(&needle))
        })
    })
}

fn expand_home(value: &str) -> String {
    let mut text = value.replace("${HOME}", &home_dir());
    text = text.replace("$HOME", &home_dir());
    if let Some(rest) = text.strip_prefix("~/")
        && let Some(home) = std::env::var_os("HOME")
    {
        return PathBuf::from(home)
            .join(rest)
            .to_string_lossy()
            .into_owned();
    }
    text
}

fn home_dir() -> String {
    std::env::var("HOME").unwrap_or_default()
}

fn normalize_path(value: &str) -> String {
    let mut path = value.replace('\\', "/");
    while path.contains("//") {
        path = path.replace("//", "/");
    }
    while path.contains("/./") {
        path = path.replace("/./", "/");
    }
    path
}

/// Build the canonical needles used by the self-protect tripwire: absolute
/// path, a `~` form, the file name and the containing directory for every
/// protected file.
pub fn canonical_protected_paths(paths: &[String]) -> Vec<String> {
    let mut needles = Vec::new();
    for raw in paths {
        if raw.is_empty() {
            continue;
        }
        let expanded = expand_home(raw);
        let path = PathBuf::from(&expanded);
        let absolute = if path.is_absolute() {
            path.clone()
        } else {
            std::env::current_dir()
                .map(|cwd| cwd.join(&path))
                .unwrap_or(path.clone())
        };
        let canonical = std::fs::canonicalize(&absolute).unwrap_or(absolute);
        let text = canonical.to_string_lossy().to_string();
        push_unique(&mut needles, &text);
        if let Some(home) = std::env::var_os("HOME")
            && let Ok(rest) = canonical.strip_prefix(&home)
        {
            push_unique(&mut needles, &format!("~/{}", rest.to_string_lossy()));
        }
        if let Some(name) = canonical.file_name().and_then(|v| v.to_str())
            && name.len() >= 4
        {
            push_unique(&mut needles, name);
        }
        if let Some(parent) = canonical.parent() {
            // Only treat a *dedicated* config directory as protected. Adding
            // an arbitrary parent (a project root, $HOME or /tmp) would block
            // every legitimate file read next to policy.yaml.
            let dedicated = parent
                .file_name()
                .and_then(|value| value.to_str())
                .is_some_and(|name| name == "mcp-policyproxy");
            if dedicated {
                let parent = parent.to_string_lossy().to_string();
                if parent.len() > 1 {
                    push_unique(&mut needles, &parent);
                }
            }
        }
        push_unique(&mut needles, &normalize_path(&expanded));
    }
    needles
}

fn push_unique(needles: &mut Vec<String>, value: &str) {
    if !value.is_empty() && !needles.iter().any(|existing| existing == value) {
        needles.push(value.to_owned());
    }
}

/// Candidate strings evaluated by policy checks: the raw value, its NFKC
/// normalized form with zero-width controls removed, a percent-decoded
/// variant and one base64-decoded variant (payloads >= 20 chars).
pub fn decoded_candidates(value: &str) -> Vec<String> {
    use std::collections::HashSet;

    let mut candidates = Vec::new();
    let mut seen = HashSet::<String>::new();
    let mut push = |candidate: String, candidates: &mut Vec<String>| {
        if seen.insert(candidate.clone()) {
            candidates.push(candidate);
        }
    };
    push(value.to_owned(), &mut candidates);
    push(crate::dlp::normalize(value), &mut candidates);
    let decoded = urlencoding::decode(value).unwrap_or(Cow::Borrowed(value));
    push(crate::dlp::normalize(&decoded), &mut candidates);
    if value.len() >= 20 {
        use base64::Engine;
        for engine in [
            &base64::engine::general_purpose::STANDARD,
            &base64::engine::general_purpose::STANDARD_NO_PAD,
            &base64::engine::general_purpose::URL_SAFE,
            &base64::engine::general_purpose::URL_SAFE_NO_PAD,
        ] {
            if let Ok(bytes) = engine.decode(value)
                && let Ok(text) = String::from_utf8(bytes)
            {
                push(crate::dlp::normalize(&text), &mut candidates);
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
