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
/// proxy's own config, lockfile, env_file or audit paths.
///
/// File matches are exact after `~`/relative/`..`/symlink normalization, never
/// substrings, so unrelated siblings such as `other/policy.yaml` stay usable.
/// Directory matches cover the containing directory and its parent chain (a
/// `move_file ~` would otherwise move the policy away). Directory checks run
/// only for tool names that look destructive; reading/listing a directory must
/// remain possible.
pub fn self_protect(arguments: &Value, protected: &ProtectedPaths, tool: &str) -> bool {
    fn scan(v: &Value, protected: &ProtectedPaths, check_dirs: bool) -> bool {
        match v {
            Value::String(s) => candidate_hits(s, protected, check_dirs),
            Value::Array(values) => values.iter().any(|v| scan(v, protected, check_dirs)),
            Value::Object(map) => map.iter().any(|(k, v)| {
                candidate_hits(k, protected, check_dirs) || scan(v, protected, check_dirs)
            }),
            _ => false,
        }
    }
    if protected.is_empty() {
        return false;
    }
    scan(arguments, protected, tool_looks_destructive(tool))
}

fn tool_looks_destructive(tool: &str) -> bool {
    let tool = tool.to_ascii_lowercase();
    [
        "move", "rename", "delete", "remove", "rmdir", "unlink", "trash",
    ]
    .iter()
    .any(|token| tool.contains(token))
}

fn candidate_hits(value: &str, protected: &ProtectedPaths, check_dirs: bool) -> bool {
    decoded_candidates(value).into_iter().any(|candidate| {
        normalized_candidates(&candidate).iter().any(|candidate| {
            if protected
                .files
                .iter()
                .any(|path| same_path(candidate, path))
            {
                return true;
            }
            check_dirs
                && protected
                    .dirs
                    .iter()
                    .any(|dir| is_same_or_ancestor(candidate, dir))
        })
    })
}

fn same_path(candidate: &str, protected: &str) -> bool {
    path_key(candidate) == path_key(protected)
}

fn path_key(value: &str) -> String {
    let normalized = normalize_path(value);
    let trimmed = normalized.trim_end_matches('/');
    let key = if trimmed.is_empty() { "/" } else { trimmed };
    if cfg!(windows) {
        key.to_lowercase()
    } else {
        key.to_owned()
    }
}

/// True when `candidate` is `dir` itself or one of its ancestors. Moving an
/// ancestor moves the protected directory with it.
fn is_same_or_ancestor(candidate: &str, dir: &str) -> bool {
    let candidate = path_key(candidate);
    let dir = path_key(dir);
    if candidate == "/" {
        return false;
    }
    candidate == dir || dir.starts_with(&format!("{candidate}/"))
}

/// Every normalized absolute form a call argument may denote: the raw path,
/// its canonicalized (symlink-resolved) form and a lexically cleaned form.
fn normalized_candidates(value: &str) -> Vec<String> {
    let value = value.strip_prefix("file://").unwrap_or(value);
    if value.is_empty() || value.starts_with("data:") {
        return Vec::new();
    }
    let expanded = expand_home(value);
    let path = PathBuf::from(&expanded);
    let absolute = if path.is_absolute() {
        path
    } else {
        match std::env::current_dir() {
            Ok(cwd) => cwd.join(path),
            Err(_) => return Vec::new(),
        }
    };
    let mut candidates = Vec::new();
    if let Ok(canonical) = std::fs::canonicalize(&absolute) {
        push_unique(
            &mut candidates,
            &normalize_path(&canonical.to_string_lossy()),
        );
    }
    let lexical = lexical_normalize(&absolute);
    push_unique(&mut candidates, &normalize_path(&lexical.to_string_lossy()));
    candidates
}

fn lexical_normalize(path: &std::path::Path) -> PathBuf {
    use std::path::Component;
    let mut result = PathBuf::new();
    for component in path.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                result.pop();
            }
            other => result.push(other.as_os_str()),
        }
    }
    result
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

fn push_unique(values: &mut Vec<String>, value: &str) {
    if !value.is_empty() && !values.iter().any(|existing| existing == value) {
        values.push(value.to_owned());
    }
}

/// Files and directories the self-protect tripwire must cover.
#[derive(Debug, Clone, Default)]
pub struct ProtectedPaths {
    pub files: Vec<String>,
    pub dirs: Vec<String>,
}

impl ProtectedPaths {
    pub fn is_empty(&self) -> bool {
        self.files.is_empty() && self.dirs.is_empty()
    }
}

/// Build the canonical protected set. Every protected file is matched
/// exactly; its parent directory and the parent-of-parent chain up to `$HOME`
/// are move/rename/delete protected.
pub fn canonical_protected_paths(paths: &[String]) -> ProtectedPaths {
    let mut protected = ProtectedPaths::default();
    for raw in paths {
        if raw.is_empty() {
            continue;
        }
        let expanded = expand_home(raw);
        let path = PathBuf::from(&expanded);
        let absolute = if path.is_absolute() {
            path
        } else {
            std::env::current_dir()
                .map(|cwd| cwd.join(&path))
                .unwrap_or(path.clone())
        };
        let canonical = std::fs::canonicalize(&absolute).unwrap_or(absolute);
        let canonical = lexical_normalize(&canonical);
        push_unique(
            &mut protected.files,
            &normalize_path(&canonical.to_string_lossy()),
        );
        let mut current = canonical.parent().map(std::path::Path::to_path_buf);
        while let Some(dir) = current {
            // Never protect a filesystem root: every path would be "inside".
            if dir.parent().is_none() {
                break;
            }
            let text = normalize_path(&dir.to_string_lossy());
            push_unique(&mut protected.dirs, &text);
            if is_home_dir(&dir) {
                break;
            }
            current = dir.parent().map(std::path::Path::to_path_buf);
        }
    }
    protected
}

fn is_home_dir(path: &std::path::Path) -> bool {
    std::env::var_os("HOME").is_some_and(|home| {
        let home = lexical_normalize(&PathBuf::from(home));
        lexical_normalize(path) == home
    })
}

/// Client configuration files that commonly contain plaintext tokens. They
/// and their `.bak` siblings are always protected, even for hand-written
/// policies.
pub fn default_client_protected_paths() -> Vec<String> {
    let mut paths = Vec::new();
    if let Some(home) = std::env::var_os("HOME") {
        let home = PathBuf::from(home);
        for relative in [".claude.json", ".claude/settings.json", ".cursor/mcp.json"] {
            paths.push(home.join(relative));
        }
        #[cfg(target_os = "macos")]
        paths.push(home.join("Library/Application Support/Claude/claude_desktop_config.json"));
        #[cfg(all(unix, not(target_os = "macos")))]
        paths.push(home.join(".config/Claude/claude_desktop_config.json"));
    }
    #[cfg(target_os = "windows")]
    if let Some(appdata) = std::env::var_os("APPDATA") {
        paths.push(PathBuf::from(appdata).join("Claude/claude_desktop_config.json"));
    }
    let mut protected = Vec::new();
    for path in paths {
        protected.push(path.to_string_lossy().into_owned());
        protected.push(format!("{}.bak", path.to_string_lossy()));
    }
    protected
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

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn fixture(tag: &str) -> PathBuf {
        let root = std::env::temp_dir().join(format!(
            "mcp-policyproxy-protect-{tag}-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("other")).unwrap();
        root
    }

    #[test]
    fn protected_files_match_exactly_and_siblings_stay_allowed() {
        let root = fixture("exact");
        let policy = root.join("policy.yaml");
        std::fs::write(&policy, b"version: 1").unwrap();
        let other_policy = root.join("other/policy.yaml");
        let other_audit = root.join("other/audit.jsonl");
        let other_secrets = root.join("other/secrets.json.example");
        for path in [&other_policy, &other_audit, &other_secrets] {
            std::fs::write(path, b"x").unwrap();
        }
        let protected = canonical_protected_paths(&[policy.to_string_lossy().into_owned()]);

        assert!(self_protect(
            &json!({"path": policy}),
            &protected,
            "read_file"
        ));
        for sibling in [&other_policy, &other_audit, &other_secrets] {
            assert!(
                !self_protect(&json!({"path": sibling}), &protected, "read_file"),
                "sibling must stay readable: {}",
                sibling.display()
            );
        }
        // Nested JSON and object keys are scanned too.
        assert!(self_protect(
            &json!({"outer": {"path": policy}}),
            &protected,
            "read_file"
        ));

        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn directory_moves_are_denied_but_directory_reads_are_allowed() {
        let root = fixture("dirs");
        let project = root.join("project");
        std::fs::create_dir_all(&project).unwrap();
        let policy = project.join("policy.yaml");
        std::fs::write(&policy, b"version: 1").unwrap();
        let protected = canonical_protected_paths(&[policy.to_string_lossy().into_owned()]);

        // Moving the policy directory would take policy, lockfile and secrets
        // with it, and so would moving any ancestor.
        assert!(self_protect(
            &json!({"source": project, "destination": root.join("moved")}),
            &protected,
            "move_file"
        ));
        assert!(self_protect(
            &json!({"source": root, "destination": "/tmp/away"}),
            &protected,
            "rename"
        ));
        // Listing the same directory is not a move and stays possible.
        assert!(!self_protect(
            &json!({"path": project}),
            &protected,
            "list_directory"
        ));
        assert!(!self_protect(
            &json!({"path": project.join("notes.txt")}),
            &protected,
            "read_text_file"
        ));

        std::fs::remove_dir_all(&root).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn symlinks_to_protected_files_are_resolved() {
        let root = fixture("symlink");
        let policy = root.join("policy.yaml");
        std::fs::write(&policy, b"version: 1").unwrap();
        let innocent = root.join("innocent.txt");
        std::os::unix::fs::symlink(&policy, &innocent).unwrap();
        let protected = canonical_protected_paths(&[policy.to_string_lossy().into_owned()]);
        assert!(self_protect(
            &json!({"path": innocent}),
            &protected,
            "read_text_file"
        ));
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn client_config_files_and_backups_are_part_of_the_default_set() {
        let paths = default_client_protected_paths();
        if std::env::var_os("HOME").is_some() {
            assert!(paths.iter().any(|path| path.ends_with(".claude.json")));
            assert!(paths.iter().any(|path| path.ends_with(".claude.json.bak")));
            assert!(paths.iter().any(|path| path.ends_with(".cursor/mcp.json")));
            let protected = canonical_protected_paths(&paths);
            for target in ["~/.claude.json", "~/.claude.json.bak", "~/.cursor/mcp.json"] {
                assert!(
                    self_protect(&json!({"path": target}), &protected, "read_file"),
                    "{target} is not protected"
                );
            }
            assert!(!self_protect(
                &json!({"path": "~/notes.txt"}),
                &protected,
                "read_file"
            ));
        }
    }
}
