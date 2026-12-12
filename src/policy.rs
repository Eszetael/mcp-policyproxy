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
/// proxy's own config, lockfile, env_file, audit paths or another client's
/// managed state.
///
/// File matches are exact after `~`/relative/`..`/`file://`/symlink
/// normalization, never substrings, so unrelated siblings such as
/// `other/policy.yaml` stay usable. Relative paths are resolved against every
/// plausible base (proxy cwd, the upstream server cwd/command roots, `$HOME`
/// and the protected tree), and a relative tail that matches a protected path
/// is denied when the base is unknowable. Directory matches cover the
/// containing directory and its parent chain (a `move_file ~` would otherwise
/// move the policy away). Directory checks run only for tool names that look
/// destructive; reading/listing a directory must remain possible.
pub fn self_protect(arguments: &Value, protected: &ProtectedPaths, tool: &str) -> bool {
    self_protect_with_bases(arguments, protected, tool, &[])
}

pub fn self_protect_with_bases(
    arguments: &Value,
    protected: &ProtectedPaths,
    tool: &str,
    extra_bases: &[String],
) -> bool {
    fn scan(
        v: &Value,
        protected: &ProtectedPaths,
        extra_bases: &[String],
        check_dirs: bool,
    ) -> bool {
        match v {
            Value::String(s) => candidate_hits(s, protected, extra_bases, check_dirs),
            Value::Array(values) => values
                .iter()
                .any(|v| scan(v, protected, extra_bases, check_dirs)),
            Value::Object(map) => map.iter().any(|(k, v)| {
                candidate_hits(k, protected, extra_bases, check_dirs)
                    || scan(v, protected, extra_bases, check_dirs)
            }),
            _ => false,
        }
    }
    if protected.is_empty() {
        return false;
    }
    scan(
        arguments,
        protected,
        extra_bases,
        tool_looks_destructive(tool),
    )
}

fn tool_looks_destructive(tool: &str) -> bool {
    let tool = tool.to_ascii_lowercase();
    [
        "move", "rename", "delete", "remove", "rmdir", "unlink", "trash",
    ]
    .iter()
    .any(|token| tool.contains(token))
}

fn candidate_hits(
    value: &str,
    protected: &ProtectedPaths,
    extra_bases: &[String],
    check_dirs: bool,
) -> bool {
    decoded_candidates(value).into_iter().any(|candidate| {
        if let Some(file_path) = normalize_file_uri(&candidate) {
            return path_hits(&file_path, protected, check_dirs);
        }
        let expanded = expand_home(&candidate);
        let path = PathBuf::from(&expanded);
        if path.is_absolute() {
            return path_hits(&expanded, protected, check_dirs);
        }
        // Relative path: try every plausible working directory, then fall
        // back to a component-tail match (fail closed when the base is not
        // knowable).
        let bases = protected
            .bases
            .iter()
            .chain(extra_bases.iter())
            .map(PathBuf::from)
            .collect::<Vec<_>>();
        if bases
            .iter()
            .any(|base| path_hits(&base.join(&path).to_string_lossy(), protected, check_dirs))
        {
            return true;
        }
        relative_tail_hits(&expanded, protected, check_dirs)
    })
}

fn path_hits(value: &str, protected: &ProtectedPaths, check_dirs: bool) -> bool {
    normalized_candidates(value).iter().any(|candidate| {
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
}

fn relative_tail_hits(value: &str, protected: &ProtectedPaths, check_dirs: bool) -> bool {
    let Some(components) = relative_components(value) else {
        return false;
    };
    protected
        .files
        .iter()
        .any(|path| ends_with_components(path, &components))
        || (check_dirs
            && protected
                .dirs
                .iter()
                .any(|dir| ends_with_components(dir, &components)))
}

fn relative_components(value: &str) -> Option<Vec<String>> {
    use std::path::Component;
    let path = std::path::Path::new(value);
    if path.is_absolute() {
        return None;
    }
    let mut components = Vec::new();
    for component in path.components() {
        match component {
            Component::Normal(part) => components.push(part.to_string_lossy().into_owned()),
            Component::CurDir => {}
            _ => return None,
        }
    }
    if components.is_empty() {
        None
    } else {
        Some(components)
    }
}

fn ends_with_components(path: &str, components: &[String]) -> bool {
    let parts = normalize_path(path)
        .split('/')
        .filter(|part| !part.is_empty())
        .map(str::to_owned)
        .collect::<Vec<_>>();
    if parts.len() < components.len() {
        return false;
    }
    let tail = &parts[parts.len() - components.len()..];
    tail.iter().zip(components).all(|(left, right)| {
        if cfg!(windows) {
            left.eq_ignore_ascii_case(right)
        } else {
            left == right
        }
    })
}

/// Normalize a `file:` URI to the local filesystem path it denotes:
/// strip an empty/`localhost` host, drop query and fragment, percent-decode
/// (including double encoding) and require an absolute path. Returns `None`
/// for non-file values and malformed/relative file URIs.
pub fn normalize_file_uri(value: &str) -> Option<String> {
    let rest = value
        .strip_prefix("file://")
        .or_else(|| value.strip_prefix("file:"))?;
    let cut = rest.find(['?', '#']).unwrap_or(rest.len());
    let rest = &rest[..cut];
    let path = if rest.starts_with('/') {
        rest.to_owned()
    } else {
        let (host, tail) = match rest.split_once('/') {
            Some((host, tail)) => (host, format!("/{tail}")),
            None => (rest, "/".to_owned()),
        };
        if !(host.is_empty() || host.eq_ignore_ascii_case("localhost")) {
            return None;
        }
        tail
    };
    let mut decoded = path;
    for _ in 0..3 {
        let next = urlencoding::decode(&decoded)
            .map(|value| value.into_owned())
            .unwrap_or_else(|_| decoded.clone());
        if next == decoded {
            break;
        }
        decoded = next;
    }
    if !std::path::Path::new(&decoded).is_absolute() {
        return None;
    }
    Some(decoded)
}

/// Working-directory/root candidates for an upstream server: its configured
/// `cwd` and absolute path arguments in `cmd` (a filesystem server's allowed
/// roots).
pub fn server_path_bases(config: &ServerConfig) -> Vec<String> {
    let mut bases = Vec::new();
    if let Some(cwd) = &config.cwd {
        let absolute = if cwd.is_absolute() {
            cwd.clone()
        } else {
            std::env::current_dir()
                .map(|current| current.join(cwd))
                .unwrap_or_else(|_| cwd.clone())
        };
        push_unique(&mut bases, &normalize_path(&absolute.to_string_lossy()));
    }
    for arg in &config.cmd {
        let path = std::path::Path::new(arg);
        if !path.is_absolute() {
            continue;
        }
        let base = if path.is_dir() {
            Some(path.to_path_buf())
        } else {
            path.parent().map(std::path::Path::to_path_buf)
        };
        if let Some(base) = base {
            push_unique(&mut bases, &normalize_path(&base.to_string_lossy()));
        }
    }
    bases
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
    /// Directories relative call arguments may be resolved against.
    pub bases: Vec<String>,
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
    protected.bases = protected.dirs.clone();
    if let Some(home) = std::env::var_os("HOME") {
        push_unique(
            &mut protected.bases,
            &normalize_path(&home.to_string_lossy()),
        );
    }
    if let Ok(current) = std::env::current_dir() {
        push_unique(
            &mut protected.bases,
            &normalize_path(&current.to_string_lossy()),
        );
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

/// Directories whose managed state belongs to this installation: the policy
/// directory itself and, below a dedicated `mcp-policyproxy` config root, the
/// sibling per-client directories too.
pub fn managed_state_directories(config_dir: &std::path::Path) -> Vec<std::path::PathBuf> {
    let mut directories = vec![config_dir.to_path_buf()];
    let dedicated =
        if config_dir.file_name().and_then(|name| name.to_str()) == Some("mcp-policyproxy") {
            Some(config_dir)
        } else {
            config_dir.parent().filter(|parent| {
                parent.file_name().and_then(|name| name.to_str()) == Some("mcp-policyproxy")
            })
        };
    if let Some(root) = dedicated {
        if root != config_dir {
            directories.push(root.to_path_buf());
        }
        if let Ok(entries) = std::fs::read_dir(root) {
            for entry in entries.flatten() {
                if entry.file_type().is_ok_and(|kind| kind.is_dir()) {
                    directories.push(entry.path());
                }
            }
        }
    }
    directories
}

/// State files managed by any `wrap` instance in the shared config directory:
/// every generated policy (and backup), env file, lockfile and audit log, plus
/// paths recorded in each policy's `wrap` metadata. Cross-client isolation
/// must not depend on which policy this proxy was started with.
pub fn managed_peer_paths(directory: &std::path::Path) -> Vec<String> {
    let mut paths = Vec::new();
    let Ok(entries) = std::fs::read_dir(directory) else {
        return paths;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let name = entry.file_name().to_string_lossy().into_owned();
        let is_policy =
            name.starts_with("policy") && (name.ends_with(".yaml") || name.ends_with(".yaml.bak"));
        let is_env = name.starts_with("policy") && name.ends_with(".env.json");
        let is_lock = name.starts_with("mcp-lock") && name.ends_with(".json");
        if is_policy || is_env || is_lock || name == "audit.jsonl" {
            push_unique(&mut paths, &path.to_string_lossy());
        }
        if !is_policy || name.ends_with(".bak") {
            continue;
        }
        let Ok(bytes) = std::fs::read(&path) else {
            continue;
        };
        let Ok(value) = serde_json::from_slice::<Value>(&bytes) else {
            continue;
        };
        if let Some(env_file) = value.pointer("/wrap/env_file").and_then(Value::as_str) {
            push_unique(&mut paths, env_file);
        }
        if let Some(lockfile) = value.pointer("/wrap/lockfile").and_then(Value::as_str) {
            let lockfile = std::path::Path::new(lockfile);
            if lockfile.is_absolute() {
                push_unique(&mut paths, &lockfile.to_string_lossy());
            } else {
                push_unique(&mut paths, &directory.join(lockfile).to_string_lossy());
            }
        }
        if let Some(source) = value.pointer("/wrap/source").and_then(Value::as_str) {
            push_unique(&mut paths, source);
            push_unique(&mut paths, &format!("{source}.bak"));
        }
        if let Some(extra) = value.get("protected_paths").and_then(Value::as_array) {
            for item in extra {
                if let Some(item) = item.as_str() {
                    push_unique(&mut paths, item);
                }
            }
        }
    }
    paths
}

/// Apply the path side of the tool policy to a file-backed resource URI.
/// `deny_tools` patterns that deny ordinary file-reading tools also deny the
/// equivalent resource channel, and every `arg_constraints` deny regex is
/// matched against the normalized path.
pub fn resource_path_allowed(server: &ServerConfig, path: &str) -> bool {
    const READ_TOOLS: [&str; 7] = [
        "read",
        "read_file",
        "read_text_file",
        "read_multiple_files",
        "read_media_file",
        "read_resource",
        "fs_read",
    ];
    if READ_TOOLS
        .iter()
        .any(|tool| matches_any(&server.deny_tools, tool))
    {
        return false;
    }
    for constraint in &server.arg_constraints {
        let Ok(regex) = regex::Regex::new(&constraint.deny_regex) else {
            return false;
        };
        if decoded_candidates(path)
            .iter()
            .any(|candidate| regex.is_match(candidate))
        {
            return false;
        }
    }
    true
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

    #[test]
    fn file_uris_are_normalized_before_self_protect() {
        let root = fixture("file-uri");
        let policy = root.join("policy.yaml");
        std::fs::write(&policy, b"version: 1").unwrap();
        let protected = canonical_protected_paths(&[policy.to_string_lossy().into_owned()]);
        let path = policy.to_string_lossy().into_owned();
        let encoded = path.replacen("policy.yaml", "%70olicy.yaml", 1);
        for uri in [
            format!("file://{path}"),
            format!("file://localhost{path}"),
            format!("file://{path}?x=1"),
            format!("file://{path}#fragment"),
            format!("file:{path}"),
            format!("file://localhost{encoded}"),
            format!("file://{encoded}?a=b#c"),
        ] {
            assert!(
                self_protect(&json!({"uri": uri}), &protected, "read_resource"),
                "URI bypassed self-protect: {uri}"
            );
        }
        // A non-localhost file host is rejected by normalization and cannot
        // smuggle the protected path in.
        assert!(normalize_file_uri("file://evil.example/etc/passwd").is_none());
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn relative_paths_resolve_against_server_roots_and_tails() {
        let root = fixture("relative");
        let server_root = root.join("home");
        std::fs::create_dir_all(server_root.join(".cursor")).unwrap();
        let protected_file = server_root.join(".cursor/mcp.json.bak");
        std::fs::write(&protected_file, b"secret").unwrap();
        let policy = server_root.join("policy-cursor.env.json");
        std::fs::write(&policy, b"{}").unwrap();
        let protected = canonical_protected_paths(&[
            protected_file.to_string_lossy().into_owned(),
            policy.to_string_lossy().into_owned(),
        ]);
        let server = ServerConfig {
            cmd: vec![
                "server-filesystem".into(),
                server_root.to_string_lossy().into_owned(),
            ],
            ..ServerConfig::default()
        };
        let bases = server_path_bases(&server);
        assert!(bases.iter().any(|base| base.ends_with("/home")));

        for relative in [".cursor/mcp.json.bak", "policy-cursor.env.json"] {
            assert!(
                self_protect_with_bases(
                    &json!({"path": relative}),
                    &protected,
                    "read_text_file",
                    &bases
                ),
                "relative bypass: {relative}"
            );
        }
        // A sibling with the same basename but a different parent stays usable.
        assert!(!self_protect_with_bases(
            &json!({"path": "other/policy-cursor.env.json"}),
            &protected,
            "read_text_file",
            &bases
        ));
        // A relative directory move is caught too.
        assert!(self_protect_with_bases(
            &json!({"source": ".cursor", "destination": "moved"}),
            &protected,
            "move_file",
            &bases
        ));
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn file_resources_apply_tool_denies_and_arg_constraints() {
        let directory = fixture("resources");
        let server = ServerConfig {
            deny_tools: vec!["read_*".into()],
            ..ServerConfig::default()
        };
        assert!(!resource_path_allowed(&server, "/home/user/data/.env"));
        let allowed_server = ServerConfig::default();
        assert!(resource_path_allowed(
            &allowed_server,
            "/home/user/data/report.txt"
        ));
        let constrained = ServerConfig {
            arg_constraints: vec![crate::config::ArgConstraint {
                tool: "read_text_file".into(),
                pointer: "/path".into(),
                deny_regex: r"(?i)\.env$".into(),
            }],
            ..ServerConfig::default()
        };
        assert!(!resource_path_allowed(&constrained, "/home/user/data/.env"));
        assert!(resource_path_allowed(
            &constrained,
            "/home/user/data/.env.txt"
        ));
        std::fs::remove_dir_all(&directory).unwrap();
    }

    #[test]
    fn dedicated_config_root_covers_sibling_client_directories() {
        let root = fixture("siblings");
        let dedicated = root.join(".config/mcp-policyproxy");
        let cc1 = dedicated.join("cc1");
        let cc2 = dedicated.join("cc2");
        std::fs::create_dir_all(&cc1).unwrap();
        std::fs::create_dir_all(&cc2).unwrap();
        std::fs::write(cc2.join("policy.yaml"), b"{}").unwrap();
        let directories = managed_state_directories(&cc1);
        assert!(directories.iter().any(|dir| dir == &cc2), "{directories:?}");
        let paths = managed_peer_paths(&cc2);
        assert!(paths.iter().any(|path| path.ends_with("cc2/policy.yaml")));
        std::fs::remove_dir_all(&root).unwrap();
    }
}
