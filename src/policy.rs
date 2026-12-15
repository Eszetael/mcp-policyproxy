use crate::{
    config::{Config, ServerConfig},
    session::Session,
};
use globset::{GlobBuilder, GlobMatcher};
use serde_json::Value;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use unicode_normalization::UnicodeNormalization;

/// Explicit DFA/program size cap for `arg_constraints` regexes. Oversized
/// patterns fail compilation at validation/startup instead of consuming
/// unbounded memory.
pub const REGEX_SIZE_LIMIT: usize = 1 << 20;

#[derive(Debug, Clone)]
pub struct CompiledArgConstraint {
    pub tool: String,
    pub pointer: String,
    pub deny_regex: regex::Regex,
}

#[derive(Debug, Clone)]
pub struct CompiledTaintOn {
    pub tool: String,
    pub pointer: String,
    pub path_glob: Vec<GlobMatcher>,
    pub add_labels: Vec<String>,
}

/// Runtime form of a server policy: every regex and glob is compiled once at
/// `Config::validate` / `Proxy::new`, never on the per-call hot path.
#[derive(Debug, Clone)]
pub struct CompiledServerPolicy {
    denied_all: bool,
    read_only: bool,
    allow_tools: Vec<GlobMatcher>,
    deny_tools: Vec<GlobMatcher>,
    arg_constraints: Vec<CompiledArgConstraint>,
    taint_on: Vec<CompiledTaintOn>,
    decode_depth: usize,
    max_scan_bytes: usize,
}

impl CompiledServerPolicy {
    pub fn compile(server: &ServerConfig) -> Result<Self, String> {
        Self::compile_with_limits(
            server,
            crate::dlp::DEFAULT_DECODE_DEPTH,
            crate::dlp::DEFAULT_MAX_SCAN_BYTES,
        )
    }

    pub fn compile_with_limits(
        server: &ServerConfig,
        decode_depth: usize,
        max_scan_bytes: usize,
    ) -> Result<Self, String> {
        let allow_tools = server
            .allow_tools
            .iter()
            .map(|pattern| compile_glob(pattern, false))
            .collect::<Result<Vec<_>, _>>()?;
        let deny_tools = server
            .deny_tools
            .iter()
            .map(|pattern| compile_glob(pattern, false))
            .collect::<Result<Vec<_>, _>>()?;
        let mut arg_constraints = Vec::with_capacity(server.arg_constraints.len());
        for constraint in &server.arg_constraints {
            if !constraint.pointer.starts_with('/') && !constraint.pointer.is_empty() {
                return Err(format!("invalid JSON pointer: {}", constraint.pointer));
            }
            let deny_regex = regex::RegexBuilder::new(&constraint.deny_regex)
                .size_limit(REGEX_SIZE_LIMIT)
                .dfa_size_limit(REGEX_SIZE_LIMIT)
                .build()
                .map_err(|error| format!("invalid deny_regex: {error}"))?;
            arg_constraints.push(CompiledArgConstraint {
                tool: constraint.tool.clone(),
                pointer: constraint.pointer.clone(),
                deny_regex,
            });
        }
        let taint_on = compile_taint_on_rules(&server.taint_on)?;
        Ok(Self {
            denied_all: false,
            read_only: server.read_only,
            allow_tools,
            deny_tools,
            arg_constraints,
            taint_on,
            decode_depth: decode_depth.clamp(1, 4),
            max_scan_bytes,
        })
    }

    fn fail_closed() -> Self {
        Self {
            denied_all: true,
            read_only: false,
            allow_tools: Vec::new(),
            deny_tools: Vec::new(),
            arg_constraints: Vec::new(),
            taint_on: Vec::new(),
            decode_depth: crate::dlp::DEFAULT_DECODE_DEPTH,
            max_scan_bytes: crate::dlp::DEFAULT_MAX_SCAN_BYTES,
        }
    }

    pub fn allowed(&self, tool: &str, annotations_read_only_pinned: bool) -> bool {
        if self.denied_all {
            return false;
        }
        if self.deny_tools.iter().any(|matcher| matcher.is_match(tool)) {
            return false;
        }
        if self.read_only {
            return self
                .allow_tools
                .iter()
                .any(|matcher| matcher.is_match(tool))
                || annotations_read_only_pinned;
        }
        true
    }

    pub fn constraints_allow(&self, server: &ServerConfig, tool: &str, arguments: &Value) -> bool {
        self.constraint_violation(server, "server", tool, arguments)
            .is_none()
    }

    /// Return the stable audit rule id when an `arg_constraints` rule denies.
    pub fn constraint_violation(
        &self,
        server: &ServerConfig,
        server_id: &str,
        tool: &str,
        arguments: &Value,
    ) -> Option<String> {
        if self.denied_all {
            return Some("policy:fail_closed".into());
        }
        for (index, constraint) in self.arg_constraints.iter().enumerate() {
            if !constraint.tool.eq_ignore_ascii_case(tool) {
                continue;
            }
            let rule = || format!("arg_constraints[{server_id}/{tool}#{index}]");
            let Some(value) = arguments.pointer(&constraint.pointer) else {
                continue;
            };
            let text = match value {
                Value::String(s) => s.clone(),
                _ => value.to_string(),
            };
            // Path-shaped constraints are evaluated on every spelling the
            // upstream may resolve: the raw argument, the lexically cleaned
            // path, canonicalized/realpath forms and each relative candidate
            // root. A `..` that escapes every constrained root fails closed.
            if constraint_targets_path(&constraint.pointer, tool) && constraint_value_is_path(&text)
            {
                if validate_path_argument(&text).is_err() {
                    return Some(rule());
                }
                let Ok(candidates) = constraint_path_candidates(&text, &constraint_bases(server))
                else {
                    return Some(rule());
                };
                for candidate in &candidates {
                    match constraint_regex_matches(
                        &constraint.deny_regex,
                        candidate,
                        self.decode_depth,
                        self.max_scan_bytes,
                    ) {
                        Ok(true) | Err(()) => return Some(rule()),
                        Ok(false) => {}
                    }
                }
                continue;
            }
            let (candidates, budget_exceeded) =
                decoded_candidates_with_limits(&text, self.decode_depth, self.max_scan_bytes);
            if budget_exceeded
                || candidates
                    .iter()
                    .any(|candidate| constraint.deny_regex.is_match(candidate))
            {
                return Some(rule());
            }
        }
        None
    }

    pub fn resource_path_allowed(&self, server: &ServerConfig, path: &str) -> bool {
        self.resource_violation(server, "server", path).is_none()
    }

    /// Return the stable audit rule id when a file resource is denied.
    pub fn resource_violation(
        &self,
        server: &ServerConfig,
        server_id: &str,
        path: &str,
    ) -> Option<String> {
        if self.denied_all {
            return Some("policy:fail_closed".into());
        }
        let Ok(path) = validate_path_argument(path) else {
            return Some("resource_uri".into());
        };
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
            .any(|tool| self.deny_tools.iter().any(|matcher| matcher.is_match(tool)))
        {
            return Some("policy:deny_tools".into());
        }
        let Ok(candidates) = constraint_path_candidates(&path, &constraint_bases(server)) else {
            return Some("resource_uri".into());
        };
        for (index, constraint) in self.arg_constraints.iter().enumerate() {
            for candidate in &candidates {
                match constraint_regex_matches(
                    &constraint.deny_regex,
                    candidate,
                    self.decode_depth,
                    self.max_scan_bytes,
                ) {
                    Ok(true) | Err(()) => {
                        return Some(format!(
                            "arg_constraints[{server_id}/resources/read#{index}]"
                        ));
                    }
                    Ok(false) => {}
                }
            }
        }
        None
    }

    pub fn taint_on_labels(&self, tool: &str, arguments: &Value) -> Vec<String> {
        if self.denied_all {
            return Vec::new();
        }
        taint_on_labels_for(&self.taint_on, tool, arguments)
    }
}

/// Compile only the per-tool `taint_on` rules. Kept separate from
/// `CompiledServerPolicy::compile` so the public `taint::labels_from_taint_on`
/// helper depends on nothing else in `ServerConfig`.
pub fn compile_taint_on_rules(
    rules: &[crate::config::TaintOnRule],
) -> Result<Vec<CompiledTaintOn>, String> {
    let mut compiled = Vec::with_capacity(rules.len());
    for rule in rules {
        if rule.pointer.is_empty() || !rule.pointer.starts_with('/') {
            return Err("invalid taint_on pointer".into());
        }
        let path_glob = rule
            .path_glob
            .iter()
            .map(|pattern| compile_glob(pattern, false))
            .collect::<Result<Vec<_>, _>>()?;
        compiled.push(CompiledTaintOn {
            tool: rule.tool.clone(),
            pointer: rule.pointer.clone(),
            path_glob,
            add_labels: rule.add_labels.clone(),
        });
    }
    Ok(compiled)
}

pub fn taint_on_labels_for(
    rules: &[CompiledTaintOn],
    tool: &str,
    arguments: &Value,
) -> Vec<String> {
    let mut labels = Vec::new();
    for rule in rules {
        if !rule.tool.eq_ignore_ascii_case(tool) {
            continue;
        }
        let Some(value) = arguments.pointer(&rule.pointer) else {
            continue;
        };
        let text = match value {
            Value::String(text) => text.clone(),
            other => other.to_string(),
        };
        if rule.path_glob.is_empty() || path_matches_compiled(&rule.path_glob, &text) {
            for label in &rule.add_labels {
                if !labels.iter().any(|existing| existing == label) {
                    labels.push(label.clone());
                }
            }
        }
    }
    labels
}

fn compile_glob(pattern: &str, literal_separator: bool) -> Result<GlobMatcher, String> {
    GlobBuilder::new(pattern)
        .case_insensitive(true)
        .literal_separator(literal_separator)
        .build()
        .map(|glob| glob.compile_matcher())
        .map_err(|error| error.to_string())
}

fn path_matches_compiled(matchers: &[GlobMatcher], value: &str) -> bool {
    let normalized = crate::dlp::normalize(value);
    let basename = value.rsplit(['/', '\\']).next().unwrap_or(value);
    matchers.iter().any(|matcher| {
        matcher.is_match(value) || matcher.is_match(&normalized) || matcher.is_match(basename)
    })
}

/// All compiled runtime policy state for one proxy instance.
#[derive(Debug, Clone)]
pub struct CompiledPolicy {
    servers: BTreeMap<String, CompiledServerPolicy>,
    taint: crate::taint::CompiledTaint,
}

impl CompiledPolicy {
    pub fn compile(config: &Config) -> Result<Self, String> {
        let mut servers = BTreeMap::new();
        for (name, server) in &config.servers {
            let compiled = CompiledServerPolicy::compile_with_limits(
                server,
                usize::from(config.dlp.decode_depth),
                config.dlp.max_scan_bytes,
            )
            .map_err(|error| format!("server {name}: {error}"))?;
            servers.insert(name.clone(), compiled);
        }
        let taint = crate::taint::CompiledTaint::compile(&config.taint)?;
        Ok(Self { servers, taint })
    }

    pub fn fail_closed(config: &Config) -> Self {
        let servers = config
            .servers
            .keys()
            .map(|name| (name.clone(), CompiledServerPolicy::fail_closed()))
            .collect();
        Self {
            servers,
            taint: crate::taint::CompiledTaint::fail_closed(),
        }
    }

    pub fn server(&self, name: &str) -> Option<&CompiledServerPolicy> {
        self.servers.get(name)
    }

    pub fn taint(&self) -> &crate::taint::CompiledTaint {
        &self.taint
    }
}

pub fn allowed(server: &ServerConfig, tool: &str, annotations_read_only_pinned: bool) -> bool {
    CompiledServerPolicy::compile(server)
        .map(|compiled| compiled.allowed(tool, annotations_read_only_pinned))
        .unwrap_or(false)
}

pub fn constraints_allow(server: &ServerConfig, tool: &str, arguments: &Value) -> bool {
    CompiledServerPolicy::compile(server)
        .map(|compiled| compiled.constraints_allow(server, tool, arguments))
        .unwrap_or(false)
}

/// Roots a relative path constraint argument may resolve against: the
/// upstream server's cwd/command roots, `$HOME` and the proxy cwd.
fn constraint_bases(server: &ServerConfig) -> Vec<String> {
    let mut bases = server_path_bases(server);
    if let Some(home) = std::env::var_os("HOME") {
        push_unique(
            &mut bases,
            &normalize_path(&PathBuf::from(home).to_string_lossy()),
        );
    }
    if let Ok(current) = std::env::current_dir() {
        push_unique(&mut bases, &normalize_path(&current.to_string_lossy()));
    }
    bases
}

/// Every path spelling a constraint regex must see. Returns `Err` when the
/// value contains parent-directory components that leave every base root:
/// such a path cannot be attributed to a constrained tree and fails closed.
fn constraint_path_candidates(value: &str, bases: &[String]) -> Result<Vec<String>, ()> {
    let expanded = expand_home(value);
    let path = PathBuf::from(&expanded);
    // `C:foo`-style drive-relative paths are not anchored to any base.
    if unanchored_windows_path(&path) {
        return Err(());
    }
    let mut candidates = Vec::new();
    push_unique(&mut candidates, &normalize_path(&expanded));
    let has_parent = path
        .components()
        .any(|component| matches!(component, std::path::Component::ParentDir));
    if path.is_absolute() {
        collect_resolved_candidates(&path, &mut candidates);
        return Ok(candidates);
    }
    let mut inside_any_base = false;
    for base in bases {
        let base_path = PathBuf::from(base);
        let joined = base_path.join(&path);
        collect_resolved_candidates(&joined, &mut candidates);
        let lexical = normalize_path(&lexical_normalize(&joined).to_string_lossy());
        if is_within(&lexical, base) {
            inside_any_base = true;
        }
        push_unique(&mut candidates, &lexical);
    }
    if has_parent && !inside_any_base {
        return Err(());
    }
    Ok(candidates)
}

fn collect_resolved_candidates(path: &Path, candidates: &mut Vec<String>) {
    if let Some(canonical) = canonical_with_missing_leaf(path) {
        push_unique(candidates, &normalize_path(&canonical.to_string_lossy()));
    }
    let lexical = normalize_path(&lexical_normalize(path).to_string_lossy());
    push_unique(candidates, &lexical);
}

/// Match a path constraint against one candidate in every separator spelling.
/// Candidates use `/`; on Windows a rule written with native `\` separators
/// must still match, and vice versa. `Err(())` means the decoding budget was
/// exceeded and the caller must fail closed.
fn constraint_regex_matches(
    regex: &regex::Regex,
    candidate: &str,
    decode_depth: usize,
    max_scan_bytes: usize,
) -> Result<bool, ()> {
    let (candidates, budget_exceeded) =
        decoded_candidates_with_limits(candidate, decode_depth, max_scan_bytes);
    if budget_exceeded {
        return Err(());
    }
    if candidates.iter().any(|candidate| regex.is_match(candidate)) {
        return Ok(true);
    }
    if cfg!(windows) {
        let replaced = candidate.replace('/', "\\");
        let (candidates, budget_exceeded) =
            decoded_candidates_with_limits(&replaced, decode_depth, max_scan_bytes);
        if budget_exceeded {
            return Err(());
        }
        if candidates.iter().any(|candidate| regex.is_match(candidate)) {
            return Ok(true);
        }
    }
    Ok(false)
}

fn constraint_targets_path(pointer: &str, tool: &str) -> bool {
    let pointer = pointer.to_ascii_lowercase();
    let tool = tool.to_ascii_lowercase();
    pointer.contains("path")
        || pointer.contains("file")
        || pointer.contains("uri")
        || pointer.contains("dir")
        || pointer.contains("root")
        || pointer.contains("cwd")
        || pointer.contains("target")
        || tool.contains("file")
        || tool.contains("read")
        || tool.contains("write")
        || tool.contains("move")
        || tool.contains("copy")
        || tool.contains("delete")
}

fn constraint_value_is_path(text: &str) -> bool {
    text.contains('/')
        || text.contains('\\')
        || text.starts_with('~')
        || is_file_uri(text)
        || text.trim() != text
        || text.chars().any(char::is_control)
}

/// Tripwire: reject any tool call whose arguments contain a path (or a
/// path-shaped value) that references the proxy's own config, lockfile,
/// env_file, audit paths or another client's managed state.
///
/// Only path arguments are inspected: a path-like JSON key (`path`, `file`,
/// `uri`, `dir`, ...), a schema hint (`format: uri/path` or a path/file/uri
/// description), or a value that is itself path-shaped (absolute, `~`,
/// `file:`, contains a separator). Ordinary text such as `"settings.json"` or
/// `"policy.yaml"` in a message is left alone. Every candidate goes through
/// `validate_path_argument`, which fails closed on controls, whitespace
/// tricks, backslashes, encoded separators/dots, non-local hosts and
/// non-round-tripping paths; only then are canonical full paths matched.
pub fn self_protect(arguments: &Value, protected: &ProtectedPaths, tool: &str) -> bool {
    self_protect_with_bases_and_schema(arguments, protected, tool, &[], None)
}

pub fn self_protect_with_bases(
    arguments: &Value,
    protected: &ProtectedPaths,
    tool: &str,
    extra_bases: &[String],
) -> bool {
    self_protect_with_bases_and_schema(arguments, protected, tool, extra_bases, None)
}

pub fn self_protect_with_bases_and_schema(
    arguments: &Value,
    protected: &ProtectedPaths,
    tool: &str,
    extra_bases: &[String],
    schema: Option<&Value>,
) -> bool {
    fn scan(
        value: &Value,
        key: Option<&str>,
        schema: Option<&Value>,
        protected: &ProtectedPaths,
        extra_bases: &[String],
        check_dirs: bool,
    ) -> bool {
        match value {
            Value::String(text) => {
                string_hits(text, key, schema, protected, extra_bases, check_dirs)
            }
            Value::Array(values) => values
                .iter()
                .any(|value| scan(value, key, schema, protected, extra_bases, check_dirs)),
            Value::Object(map) => map.iter().any(|(key, value)| {
                scan(value, Some(key), schema, protected, extra_bases, check_dirs)
            }),
            _ => false,
        }
    }
    if protected.is_empty() {
        return false;
    }
    scan(
        arguments,
        None,
        schema,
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

fn string_hits(
    text: &str,
    key: Option<&str>,
    schema: Option<&Value>,
    protected: &ProtectedPaths,
    extra_bases: &[String],
    check_dirs: bool,
) -> bool {
    let selected = key.is_some_and(|key| is_path_key(key) || schema_marks_path(schema, key));
    if !selected && !looks_path_shaped(text) {
        return false;
    }
    if selected {
        return selected_argument_hits(text, protected, extra_bases, check_dirs);
    }
    // Ordinary prose, code, diffs and URLs may contain `//`, backslashes or
    // URI-looking text. They are only denied when some spelling of the value
    // actually resolves to protected state, never just for being path-shaped.
    form_candidates_hit(text, protected, extra_bases, check_dirs)
}

/// A path-keyed or schema-path argument is exactly the string the upstream
/// will open. It is validated as forwarded: no NFKC/NFC rewrite is used for
/// the decision. Unicode-normalized spellings are checked as *additional*
/// candidates, and a value whose normalization would change the path
/// structure (separators or `.`/`..` components appearing or disappearing)
/// fails closed because the proxy cannot know which bytes the server resolves.
fn selected_argument_hits(
    text: &str,
    protected: &ProtectedPaths,
    extra_bases: &[String],
    check_dirs: bool,
) -> bool {
    // Zero-width/bidi/control/format characters make two different byte
    // strings render as the same path; deny them on a real path argument.
    if contains_format_or_control(text) {
        return true;
    }
    // A drive-relative Windows path has a prefix but no root; `Path::join`
    // would replace the base root, so it cannot be resolved safely.
    if unanchored_windows_path(Path::new(text)) {
        return true;
    }
    // Only `file:` is a URI scheme the proxy fully parses. Any other
    // `scheme://...` value is still evaluated as a filesystem path: an
    // upstream may resolve `a.b://../x` as the relative path `a.b:/../x`.
    if is_non_file_uri(text) {
        return form_candidates_hit(text, protected, extra_bases, check_dirs);
    }
    if normalization_changes_structure(text) {
        return true;
    }
    let Ok(validated) = validate_path_argument(text) else {
        // A path-looking value that cannot be validated fails closed instead
        // of being forwarded unchecked.
        return true;
    };
    if candidate_path_hits(&validated, protected, extra_bases, check_dirs) {
        return true;
    }
    // Normalized spellings of the decoded local path as well (covers
    // `file://localhost/...` and percent-decoded forms).
    if form_candidates_hit(&validated, protected, extra_bases, check_dirs) {
        return true;
    }
    form_candidates_hit(text, protected, extra_bases, check_dirs)
}

/// Every spelling a value may take when an upstream normalizes it: the raw
/// bytes, all four Unicode normalization forms and the DLP-normalized form
/// (NFKC with invisible characters removed). Each is resolved and matched.
fn form_candidates_hit(
    value: &str,
    protected: &ProtectedPaths,
    extra_bases: &[String],
    check_dirs: bool,
) -> bool {
    let mut seen: Vec<String> = Vec::new();
    for candidate in [
        value.to_owned(),
        nfc_component(value),
        nfd_component(value),
        nfkc_component(value),
        nfkd_component(value),
        crate::dlp::normalize(value),
    ] {
        if seen.iter().any(|existing| existing == &candidate) {
            continue;
        }
        if candidate_path_hits(&candidate, protected, extra_bases, check_dirs) {
            return true;
        }
        seen.push(candidate);
    }
    false
}

/// True when NFC/NFD/NFKC/NFKD would change how the value splits into path
/// components: a separator, an additional component or a `.`/`..` segment
/// appears or disappears. Compatibility forms such as U+FF0F (fullwidth
/// solidus), U+2100 (`a/c`) and U+2024 (one dot leader) are denied this way.
fn normalization_changes_structure(value: &str) -> bool {
    let raw = structural_components(value);
    for normalize in [nfc_component, nfd_component, nfkc_component, nfkd_component] {
        let normalized = structural_components(&normalize(value));
        if normalized.len() != raw.len() {
            return true;
        }
        if raw
            .iter()
            .zip(&normalized)
            .any(|(raw, normalized)| is_dot_component(raw) != is_dot_component(normalized))
        {
            return true;
        }
    }
    false
}

fn structural_components(value: &str) -> Vec<String> {
    value
        .split(['/', '\\'])
        .filter(|part| !part.is_empty())
        .map(str::to_owned)
        .collect()
}

fn is_dot_component(value: &str) -> bool {
    value == "." || value == ".."
}

fn is_path_key(key: &str) -> bool {
    let key = key.to_ascii_lowercase();
    matches!(
        key.as_str(),
        "path"
            | "paths"
            | "file"
            | "files"
            | "filename"
            | "filenames"
            | "filepath"
            | "file_path"
            | "dir"
            | "dirs"
            | "directory"
            | "directories"
            | "folder"
            | "folders"
            | "cwd"
            | "root"
            | "roots"
            | "source"
            | "destination"
            | "dest"
            | "target"
            | "location"
            | "uri"
    ) || ["_path", "_file", "_uri", "_dir", "_folder", "_root", "_cwd"]
        .iter()
        .any(|suffix| key.ends_with(suffix))
}

fn schema_marks_path(schema: Option<&Value>, key: &str) -> bool {
    let Some(property) = schema
        .and_then(|schema| schema.get("properties"))
        .and_then(|properties| properties.get(key))
    else {
        return false;
    };
    let format = property
        .get("format")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_ascii_lowercase();
    if matches!(format.as_str(), "uri" | "iri" | "path" | "file") {
        return true;
    }
    property
        .get("description")
        .and_then(Value::as_str)
        .is_some_and(|description| {
            let description = description.to_ascii_lowercase();
            description.contains("path")
                || description.contains("uri")
                || description.contains("filename")
                || description.contains("file name")
        })
}

fn looks_path_shaped(value: &str) -> bool {
    if value.is_empty() || value.trim() != value || value.chars().any(char::is_control) {
        return false;
    }
    if is_file_uri(value) {
        return true;
    }
    if value.contains("://") {
        return false;
    }
    value.starts_with('/')
        || value.starts_with('~')
        || value.starts_with("./")
        || value.starts_with("../")
        || value.contains('/')
        || value.contains('\\')
}

fn is_non_file_uri(value: &str) -> bool {
    if is_file_uri(value) {
        return false;
    }
    let Some((scheme, rest)) = value.split_once(':') else {
        return false;
    };
    !scheme.is_empty()
        && scheme
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'))
        && rest.starts_with("//")
}

/// A Windows drive-relative or device path (`C:foo`, `\\?\...`) or a rooted
/// path without a drive (`\foo`) is not anchored to any base. `Path::join`
/// silently replaces the base (or its drive) for such a component, so it
/// cannot be attributed to a base root; callers fail closed instead of
/// checking a path the server will resolve differently.
fn unanchored_windows_path(path: &Path) -> bool {
    #[cfg(windows)]
    {
        !path.is_absolute()
            && (path.has_root()
                || path
                    .components()
                    .any(|component| matches!(component, std::path::Component::Prefix(_))))
    }
    #[cfg(not(windows))]
    {
        let _ = path;
        false
    }
}

fn candidate_path_hits(
    path: &str,
    protected: &ProtectedPaths,
    extra_bases: &[String],
    check_dirs: bool,
) -> bool {
    let path = path.strip_prefix("file://").unwrap_or(path);
    let path = PathBuf::from(path);
    if path.is_absolute() {
        return path_hits(&path.to_string_lossy(), protected, check_dirs);
    }
    let bases = protected
        .bases
        .iter()
        .chain(extra_bases.iter())
        .filter(|base| !base.is_empty())
        .map(PathBuf::from)
        .collect::<Vec<_>>();
    if bases
        .iter()
        .any(|base| path_hits(&base.join(&path).to_string_lossy(), protected, check_dirs))
    {
        return true;
    }
    // Ambiguous relative path (unknown base): only a multi-component tail is
    // matched. A bare filename never identifies a protected file this way,
    // which keeps ordinary strings/project files usable.
    relative_tail_hits(&path.to_string_lossy(), protected, check_dirs)
}

fn path_hits(value: &str, protected: &ProtectedPaths, check_dirs: bool) -> bool {
    let candidates = normalized_candidates(value);
    let name_hit = candidates.iter().any(|candidate| {
        protected
            .files
            .iter()
            .any(|path| same_path(candidate, path))
            || protected
                .roots
                .iter()
                .any(|root| is_within(candidate, root))
            || (check_dirs
                && protected
                    .dirs
                    .iter()
                    .any(|dir| is_same_or_ancestor(candidate, dir)))
    });
    if name_hit {
        return true;
    }
    // Filesystem identity: a hard link, a rename through an equivalent name or
    // a bind mount can present a protected file/directory under a completely
    // unrelated path. Compare device+inode where the platform exposes it.
    candidates.iter().any(|candidate| {
        path_identity(Path::new(candidate)).is_some_and(|identity| {
            protected.file_ids.contains(&identity)
                || (check_dirs && protected.dir_ids.contains(&identity))
        })
    })
}

fn is_within(candidate: &str, root: &str) -> bool {
    let candidates = path_keys(candidate);
    let roots = path_keys(root);
    candidates
        .iter()
        .any(|candidate| roots.iter().any(|root| key_is_within(candidate, root)))
}

fn key_is_within(candidate: &str, root: &str) -> bool {
    if candidate == root {
        return true;
    }
    if root == "/" {
        return candidate.starts_with('/');
    }
    candidate.starts_with(&format!("{root}/"))
}

fn relative_tail_hits(value: &str, protected: &ProtectedPaths, check_dirs: bool) -> bool {
    let Some(components) = relative_components(value) else {
        return false;
    };
    // A single component is too ambiguous: it would block every
    // "settings.json"/"policy.yaml" project file.
    if components.len() < 2 {
        return false;
    }
    protected
        .files
        .iter()
        .any(|path| ends_with_components(path, &components))
        || protected
            .roots
            .iter()
            .any(|root| relative_starts_with_root(&components, root))
        || (check_dirs
            && protected
                .dirs
                .iter()
                .any(|dir| ends_with_components(dir, &components)))
}

/// A relative path such as `.config/mcp-policyproxy/hw/secrets.json` starts
/// with the tail of the application state root and is therefore inside it,
/// even when the proxy cannot know the server's working directory.
fn relative_starts_with_root(components: &[String], root: &str) -> bool {
    let root_parts = normalize_path(root)
        .split('/')
        .filter(|part| !part.is_empty())
        .map(str::to_owned)
        .collect::<Vec<_>>();
    let length = root_parts.len().min(2);
    if length == 0 || components.len() < length {
        return false;
    }
    let root_tail = &root_parts[root_parts.len() - length..];
    root_tail
        .iter()
        .zip(components)
        .all(|(left, right)| components_match(left, right))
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
    tail.iter()
        .zip(components)
        .all(|(left, right)| components_match(left, right))
}

/// True for a `file:` URI regardless of scheme case.
pub fn is_file_uri(value: &str) -> bool {
    value
        .get(..5)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("file:"))
}

/// Normalize a `file:` URI to the local filesystem path it denotes. Returns
/// `None` for non-file values and for any URI rejected by the strict path
/// validator (controls, whitespace tricks, backslashes, encoded separators or
/// dots, non-local hosts, query/fragment and non-round-tripping paths).
pub fn normalize_file_uri(value: &str) -> Option<String> {
    if !is_file_uri(value) {
        return None;
    }
    validate_path_argument(value).ok()
}

/// The single strict path/URI validator shared by tools, `resources/read` and
/// `arg_constraints`. It returns the validated path string (still relative or
/// absolute as given) or an error. Everything suspicious fails closed:
/// ASCII/C1 controls (TAB, CR, NUL, ...), leading/trailing whitespace,
/// backslashes on Unix, encoded separators/dots (single or double encoded),
/// non-local `file:` hosts, query/fragment on file URIs, non-path URI schemes
/// and any path that is changed by slash/dot normalization. On Windows the
/// native `\` separator is accepted instead of being rejected; duplicate
/// separators and `.` segments stay rejected there too.
pub fn validate_path_argument(value: &str) -> Result<String, String> {
    // Reject Unicode format/control characters on the raw value: NFKC and the
    // invisible-character strip would otherwise turn `po\u{200d}licy.yaml`
    // into `policy.yaml` for the check only.
    if contains_format_or_control(value) {
        return Err("path contains Unicode format or control characters".into());
    }
    // The raw bytes are what will be forwarded, so they are validated as-is.
    // Callers that want normalized look-alike checks must add those candidate
    // forms explicitly (see `form_candidates_hit`); this function never
    // rewrites the path it returns.
    if value.is_empty() {
        return Err("empty path".into());
    }
    if value.trim() != value {
        return Err("path has leading or trailing whitespace".into());
    }
    // A backslash is the native separator on Windows; on Unix it is a literal
    // filename byte that servers commonly interpret as a separator, so it
    // stays rejected there.
    if value.chars().any(|c| c.is_control() || c == '\u{7f}')
        || (!cfg!(windows) && value.contains('\\'))
    {
        return Err("path contains control characters or backslash".into());
    }
    reject_encoded_separators(value)?;
    if is_file_uri(value) {
        if value.contains("/./")
            || value.contains("/../")
            || value.ends_with("/.")
            || value.ends_with("/..")
        {
            return Err("file URI contains dot segments".into());
        }
        let url = url::Url::parse(value).map_err(|error| format!("invalid file URI: {error}"))?;
        if url.scheme() != "file" {
            return Err("not a file URI".into());
        }
        if url.query().is_some() || url.fragment().is_some() {
            return Err("file URI has a query or fragment".into());
        }
        if let Some(host) = url.host_str()
            && !host.is_empty()
            && !host.eq_ignore_ascii_case("localhost")
        {
            return Err("file URI host is not local".into());
        }
        let path = url
            .to_file_path()
            .map_err(|_| "file URI is not a local absolute path".to_string())?;
        return finish_path(path.to_string_lossy().into_owned());
    }
    if is_non_file_uri(value) {
        return Err("unsupported URI scheme for a filesystem path".into());
    }
    finish_path(expand_home(value))
}

/// Unicode `Cc`/`Cf` characters that must never appear in a path argument.
/// Zero-width spaces/joiners, bidi embeddings/overrides/isolates, the soft
/// hyphen and the BOM are how a path can render like a protected name while
/// denoting a different byte string (or vice versa).
fn contains_format_or_control(value: &str) -> bool {
    value
        .chars()
        .any(|c| c.is_control() || c == '\u{7f}' || is_format_char(c))
}

fn is_format_char(c: char) -> bool {
    matches!(
        c as u32,
        0x00AD
            | 0x0600..=0x0605
            | 0x061C
            | 0x06DD
            | 0x070F
            | 0x0890..=0x0891
            | 0x08E2
            | 0x180E
            | 0x200B..=0x200F
            | 0x202A..=0x202E
            | 0x2060..=0x2064
            | 0x2066..=0x206F
            | 0xFEFF
            | 0xFFF9..=0xFFFB
            | 0x110BD
            | 0x110CD
            | 0x13430..=0x1343F
            | 0x1BCA0..=0x1BCA3
            | 0x1D173..=0x1D17A
            | 0xE0001
            | 0xE0020..=0xE007F
    )
}

fn reject_encoded_separators(value: &str) -> Result<(), String> {
    let lower = value.to_ascii_lowercase();
    for encoded in ["%2e", "%2f", "%5c", "%00", "%25"] {
        if lower.contains(encoded) {
            return Err(format!("path contains encoded separator/dot {encoded}"));
        }
    }
    Ok(())
}

fn finish_path(path: String) -> Result<String, String> {
    if path.is_empty()
        || path.trim() != path
        || path.chars().any(|c| c.is_control() || c == '\u{7f}')
    {
        return Err("path contains control characters or whitespace".into());
    }
    if !cfg!(windows) && path.contains('\\') {
        return Err("path contains a backslash".into());
    }
    // Compare with separators unified: on Windows `C:\a\b` and `C:/a/b` are
    // the same path, while duplicate separators and `.` segments are still
    // rejected on both platforms. The original bytes are returned unchanged
    // so the check and the forwarded argument stay identical.
    let unified = if cfg!(windows) {
        path.replace('\\', "/")
    } else {
        path.clone()
    };
    if unified.starts_with("//") || unified.contains("//") {
        return Err("path contains a double separator".into());
    }
    // Round-trip check: slash/dot cleanup must be a no-op on the unified form.
    if normalize_path(&unified) != unified {
        return Err("path does not round-trip through normalization".into());
    }
    Ok(path)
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
    let candidates = path_keys(candidate);
    let protected = path_keys(protected);
    candidates
        .iter()
        .any(|candidate| protected.iter().any(|protected| candidate == protected))
}

/// Canonical comparison key for a path: backslashes are unified, duplicate or
/// `.` separators removed and trailing separators dropped.
fn path_key(value: &str) -> String {
    let normalized = normalize_path(value);
    let trimmed = normalized.trim_end_matches('/');
    if trimmed.is_empty() {
        "/".to_owned()
    } else {
        trimmed.to_owned()
    }
}

/// Every Unicode normalization form a path may be spelled in. Filesystems
/// disagree about NFC/NFD (macOS normalizes, Linux does not) and compatibility
/// characters (fullwidth letters, ligatures) can denote an existing name.
/// A protected path is protected in every form it can take, and the case
/// folded variants are included so a case-insensitive filesystem or mount
/// cannot reach the same file under `POLICY.YAML`.
fn path_keys(value: &str) -> Vec<String> {
    let key = path_key(value);
    let mut keys = Vec::new();
    for normalize in [nfc_component, nfd_component, nfkc_component, nfkd_component] {
        let form = normalize_components(&key, normalize);
        push_unique(&mut keys, &form);
        push_unique(&mut keys, &form.to_lowercase());
    }
    keys
}

fn normalize_components(key: &str, normalize: fn(&str) -> String) -> String {
    key.split('/').map(normalize).collect::<Vec<_>>().join("/")
}

fn nfc_component(value: &str) -> String {
    value.nfc().collect()
}

fn nfd_component(value: &str) -> String {
    value.nfd().collect()
}

fn nfkc_component(value: &str) -> String {
    value.nfkc().collect()
}

fn nfkd_component(value: &str) -> String {
    value.nfkd().collect()
}

/// Path components are equal when any normalization (and case folded) form of
/// one equals any form of the other.
fn components_match(left: &str, right: &str) -> bool {
    let left = component_keys(left);
    let right = component_keys(right);
    left.iter()
        .any(|left| right.iter().any(|right| left == right))
}

fn component_keys(part: &str) -> Vec<String> {
    let mut keys = Vec::new();
    for normalize in [nfc_component, nfd_component, nfkc_component, nfkd_component] {
        let form = normalize(part);
        push_unique(&mut keys, &form);
        push_unique(&mut keys, &form.to_lowercase());
    }
    keys
}

/// True when `candidate` is `dir` itself or one of its ancestors. Moving an
/// ancestor moves the protected directory with it.
fn is_same_or_ancestor(candidate: &str, dir: &str) -> bool {
    let candidates = path_keys(candidate);
    let dirs = path_keys(dir);
    candidates.iter().any(|candidate| {
        candidate != "/"
            && dirs
                .iter()
                .any(|dir| candidate == dir || dir.starts_with(&format!("{candidate}/")))
    })
}

/// Device+inode identity for a path, so a protected file or directory cannot
/// be reached through a hard link, a bind mount or an equivalent spelling.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PathIdentity {
    pub device: u64,
    pub inode: u64,
}

#[cfg(unix)]
fn path_identity(path: &Path) -> Option<PathIdentity> {
    use std::os::unix::fs::MetadataExt;

    std::fs::metadata(path).ok().map(|metadata| PathIdentity {
        device: metadata.dev(),
        inode: metadata.ino(),
    })
}

#[cfg(not(unix))]
fn path_identity(_path: &Path) -> Option<PathIdentity> {
    // Windows has no portable inode; canonical/realpath matching in
    // `normalized_candidates` is the identity check there.
    None
}

/// Every normalized absolute form a call argument may denote: the raw path,
/// its canonicalized (symlink-resolved) form, the canonical parent joined with
/// the requested leaf (so a not-yet-existing file still resolves through an
/// equivalent directory name) and a lexically cleaned form.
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
    if let Some(canonical) = canonical_with_missing_leaf(&absolute) {
        push_unique(
            &mut candidates,
            &normalize_path(&canonical.to_string_lossy()),
        );
    }
    let lexical = lexical_normalize(&absolute);
    push_unique(&mut candidates, &normalize_path(&lexical.to_string_lossy()));
    candidates
}

/// Canonicalize a path, resolving the deepest existing ancestor when the leaf
/// or some intermediate components do not exist yet. `std::fs::canonicalize`
/// fails for a not-yet-created protected file, and on macOS `/var` is a
/// symlink to `/private/var` (a protected state root reached through `/var/...`
/// must still map onto the canonical tree). Returns `None` only when no
/// ancestor resolves.
fn canonical_with_missing_leaf(path: &Path) -> Option<PathBuf> {
    if let Ok(canonical) = std::fs::canonicalize(path) {
        return Some(canonical);
    }
    let mut suffix: Vec<std::ffi::OsString> = Vec::new();
    let mut current = path;
    loop {
        let parent = current.parent()?;
        suffix.push(current.file_name()?.to_os_string());
        if let Ok(canonical) = std::fs::canonicalize(parent) {
            let mut resolved = canonical;
            for component in suffix.iter().rev() {
                resolved.push(component);
            }
            return Some(resolved);
        }
        current = parent;
    }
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
        // `Path::join` replaces the base when the remainder is absolute:
        // `~//x` must mean `$HOME/x`, never the filesystem path `/x` that the
        // proxy would then check instead of the path the server resolves.
        let rest = rest.trim_start_matches(['/', '\\']);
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
    /// Directories whose entire subtree is protected (application state root).
    pub roots: Vec<String>,
    /// Directories relative call arguments may be resolved against.
    pub bases: Vec<String>,
    /// Device+inode of every protected file (where the platform exposes it).
    pub file_ids: Vec<PathIdentity>,
    /// Device+inode of every protected directory (where available).
    pub dir_ids: Vec<PathIdentity>,
}

impl ProtectedPaths {
    pub fn is_empty(&self) -> bool {
        self.files.is_empty() && self.dirs.is_empty() && self.roots.is_empty()
    }

    /// Protect an entire application-managed subtree.
    pub fn protect_root(&mut self, root: &std::path::Path) {
        let absolute = if root.is_absolute() {
            root.to_path_buf()
        } else {
            std::env::current_dir()
                .map(|cwd| cwd.join(root))
                .unwrap_or_else(|_| root.to_path_buf())
        };
        let canonical = canonical_with_missing_leaf(&absolute).unwrap_or_else(|| absolute.clone());
        let canonical = lexical_normalize(&canonical);
        let text = normalize_path(&canonical.to_string_lossy());
        push_unique(&mut self.roots, &text);
        push_unique(&mut self.dirs, &text);
        if let Some(identity) = path_identity(&canonical)
            && !self.dir_ids.contains(&identity)
        {
            self.dir_ids.push(identity);
        }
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
        let canonical = canonical_with_missing_leaf(&absolute).unwrap_or_else(|| absolute.clone());
        let canonical = lexical_normalize(&canonical);
        push_unique(
            &mut protected.files,
            &normalize_path(&canonical.to_string_lossy()),
        );
        if let Some(identity) = path_identity(&canonical)
            && !protected.file_ids.contains(&identity)
        {
            protected.file_ids.push(identity);
        }
        let mut current = canonical.parent().map(std::path::Path::to_path_buf);
        while let Some(dir) = current {
            // Never protect a filesystem root: every path would be "inside".
            if dir.parent().is_none() {
                break;
            }
            let text = normalize_path(&dir.to_string_lossy());
            push_unique(&mut protected.dirs, &text);
            if let Some(identity) = path_identity(&dir)
                && !protected.dir_ids.contains(&identity)
            {
                protected.dir_ids.push(identity);
            }
            if is_home_dir(&dir) {
                break;
            }
            current = dir.parent().map(std::path::Path::to_path_buf);
        }
    }
    protected.bases = Vec::new();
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
    protected.bases.sort();
    protected.bases.dedup();
    protected.bases.retain(|base| !base.is_empty());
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

/// Application-managed state root (`$XDG_CONFIG_HOME/mcp-policyproxy`,
/// `%APPDATA%/mcp-policyproxy`, or the test override
/// `MCP_POLICYPROXY_STATE_DIR`).
pub fn default_state_root() -> Option<std::path::PathBuf> {
    if let Some(dir) = std::env::var_os("MCP_POLICYPROXY_STATE_DIR")
        && !dir.is_empty()
    {
        return Some(std::path::PathBuf::from(dir));
    }
    #[cfg(target_os = "windows")]
    if let Some(appdata) = std::env::var_os("APPDATA")
        && !appdata.is_empty()
    {
        return Some(std::path::PathBuf::from(appdata).join("mcp-policyproxy"));
    }
    let base = std::env::var_os("XDG_CONFIG_HOME")
        .filter(|value| !value.is_empty())
        .map(std::path::PathBuf::from)
        .or_else(|| {
            std::env::var_os("HOME")
                .filter(|value| !value.is_empty())
                .map(|home| std::path::PathBuf::from(home).join(".config"))
        })?;
    Some(base.join("mcp-policyproxy"))
}

pub fn default_registry_path() -> Option<std::path::PathBuf> {
    default_state_root().map(|root| root.join("registry.json"))
}

/// Paths registered by `wrap`: every proxy loads this list, independent of
/// its own policy directory or cwd.
pub fn read_registry_paths(registry: &std::path::Path) -> Vec<String> {
    let Ok(bytes) = std::fs::read(registry) else {
        return Vec::new();
    };
    let Ok(value) = serde_json::from_slice::<Value>(&bytes) else {
        return Vec::new();
    };
    value
        .get("paths")
        .and_then(Value::as_array)
        .map(|paths| {
            paths
                .iter()
                .filter_map(Value::as_str)
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default()
}

pub fn register_paths(registry: &std::path::Path, entries: &[String]) -> Result<(), String> {
    let mut paths = read_registry_paths(registry);
    for entry in entries {
        if !entry.is_empty() && !paths.iter().any(|existing| existing == entry) {
            paths.push(entry.clone());
        }
    }
    paths.sort();
    paths.dedup();
    let value = serde_json::json!({"version":1,"paths":paths});
    if let Some(parent) = registry.parent() {
        std::fs::create_dir_all(parent).map_err(|error| error.to_string())?;
    }
    let tmp = registry.with_extension("json.tmp");
    std::fs::write(
        &tmp,
        serde_json::to_vec_pretty(&value).map_err(|error| error.to_string())?,
    )
    .map_err(|error| error.to_string())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600))
            .map_err(|error| error.to_string())?;
    }
    std::fs::rename(&tmp, registry).map_err(|error| error.to_string())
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
    CompiledServerPolicy::compile(server)
        .map(|compiled| compiled.resource_path_allowed(server, path))
        .unwrap_or(false)
}

/// Candidate strings evaluated by policy checks: the raw value plus the
/// bounded multi-layer decoding pipeline (NFKC/zero-width normalization,
/// percent, base64 incl. line-wrapped, hex, split-line windows). Returns the
/// decoding-budget flag so callers fail closed.
fn decoded_candidates_with_limits(
    value: &str,
    decode_depth: usize,
    max_scan_bytes: usize,
) -> (Vec<String>, bool) {
    use std::collections::HashSet;

    let mut candidates = Vec::new();
    let mut seen = HashSet::<String>::new();
    let mut push = |candidate: String| {
        if seen.insert(candidate.clone()) {
            candidates.push(candidate);
        }
    };
    push(value.to_owned());
    let (decoded, budget_exceeded) =
        crate::dlp::decoded_candidates_bounded(value, decode_depth, max_scan_bytes);
    for candidate in decoded {
        push(candidate);
    }
    (candidates, budget_exceeded)
}

/// Default-limit wrapper kept for library callers; policy enforcement uses
/// `decoded_candidates_with_limits` with the configured limits.
pub fn decoded_candidates(value: &str) -> Vec<String> {
    decoded_candidates_with_limits(
        value,
        crate::dlp::DEFAULT_DECODE_DEPTH,
        crate::dlp::DEFAULT_MAX_SCAN_BYTES,
    )
    .0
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

    /// Path with `/` separators on every platform, for regexes and comparisons.
    fn slash_path(path: &Path) -> String {
        path.to_string_lossy().replace('\\', "/")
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
            assert!(
                paths
                    .iter()
                    .any(|path| Path::new(path).ends_with(".cursor/mcp.json"))
            );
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
    fn constraint_path_fails_closed_when_decode_budget_is_exceeded() {
        let server = ServerConfig {
            arg_constraints: vec![crate::config::ArgConstraint {
                tool: "echo".into(),
                pointer: "/text".into(),
                deny_regex: "NEVERMATCH".into(),
            }],
            ..ServerConfig::default()
        };
        let args = json!({"text": "QUtJQUlPU0ZPRE5ON0VYQU1QTEU="});
        let tiny_budget = CompiledServerPolicy::compile_with_limits(&server, 3, 10).unwrap();
        assert!(
            tiny_budget
                .constraint_violation(&server, "srv", "echo", &args)
                .is_some(),
            "budget overflow must fail closed"
        );
        let enough_budget = CompiledServerPolicy::compile_with_limits(&server, 3, 4096).unwrap();
        assert!(
            enough_budget
                .constraint_violation(&server, "srv", "echo", &args)
                .is_none()
        );
    }

    #[test]
    fn file_resources_apply_tool_denies_and_arg_constraints() {
        let directory = fixture("resources");
        let env = directory.join("data/.env").to_string_lossy().into_owned();
        let report = directory
            .join("data/report.txt")
            .to_string_lossy()
            .into_owned();
        let server = ServerConfig {
            deny_tools: vec!["read_*".into()],
            ..ServerConfig::default()
        };
        assert!(!resource_path_allowed(&server, &env));
        let allowed_server = ServerConfig::default();
        assert!(resource_path_allowed(&allowed_server, &report));
        let constrained = ServerConfig {
            arg_constraints: vec![crate::config::ArgConstraint {
                tool: "read_text_file".into(),
                pointer: "/path".into(),
                deny_regex: r"(?i)\.env$".into(),
            }],
            ..ServerConfig::default()
        };
        assert!(!resource_path_allowed(&constrained, &env));
        assert!(resource_path_allowed(
            &constrained,
            &directory.join("data/.env.txt").to_string_lossy()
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
        assert!(
            paths
                .iter()
                .any(|path| Path::new(path).ends_with("cc2/policy.yaml"))
        );
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn strict_path_validator_rejects_every_bypass_variant() {
        let root = fixture("strict");
        let policy = root.join("policy.yaml");
        std::fs::write(&policy, b"version: 1").unwrap();
        let protected = canonical_protected_paths(&[policy.to_string_lossy().into_owned()]);
        let path = policy.to_string_lossy().into_owned();
        // Build URIs through the `url` crate: naive `file://{path}` string
        // concatenation is not a valid URI for a Windows drive path.
        let file_uri = url::Url::from_file_path(&policy)
            .expect("local absolute path")
            .to_string();
        let tab = path.replace("policy.yaml", "pol\tlicy.yaml");
        let cr = path.replace("policy.yaml", "pol\rlicy.yaml");
        let backslash = path.replace('/', "\\");
        let dotdot_backslash = format!("{}/x\\..\\policy.yaml", root.display());
        let mut variants = vec![
            format!("{path}\t"),
            format!("\t{path}"),
            format!("{path}\r"),
            format!("{path} "),
            format!(" {path}"),
            format!("{path}\0"),
            tab,
            cr,
            format!("{file_uri}?x=1"),
            format!("{file_uri}#frag"),
            format!("{file_uri}%2e"),
            format!("{file_uri}%2f"),
            format!("{file_uri}%5c"),
            format!("{file_uri}%252e"),
            format!("{file_uri}%00"),
            file_uri.replace('.', "%2e"),
            file_uri.replace('.', "%252e"),
            "file://evil.example/tmp/policy.yaml".to_string(),
            "file:///tmp/a/./policy.yaml".to_string(),
            "file:///tmp//policy.yaml".to_string(),
        ];
        if cfg!(windows) {
            // A backslash is the native separator on Windows: both spellings
            // are legitimate and the `..` form must still resolve to (and be
            // denied as) the protected file, not be rejected as malformed.
            assert!(validate_path_argument(&backslash).is_ok(), "{backslash:?}");
            assert!(validate_path_argument(&dotdot_backslash).is_ok());
            assert!(self_protect(
                &json!({"path": dotdot_backslash}),
                &protected,
                "read_text_file"
            ));
        } else {
            // On Unix a backslash is a literal byte servers often treat as a
            // separator, so it is rejected outright.
            variants.push(backslash);
            variants.push(dotdot_backslash);
        }
        for value in &variants {
            assert!(
                validate_path_argument(value).is_err(),
                "validator accepted bypass: {value:?}"
            );
            assert!(
                self_protect(&json!({"uri": value}), &protected, "read_resource"),
                "self-protect accepted bypass: {value:?}"
            );
        }
        // Every ASCII control/NUL/space appended to a protected path fails.
        for code in 0u8..=0x20 {
            let value = format!("{path}{}", code as char);
            assert!(
                validate_path_argument(&value).is_err(),
                "control {code:#x} accepted"
            );
        }
        // Safe forms still normalize and protect.
        assert!(validate_path_argument(&path).is_ok());
        assert!(!is_file_uri("ééé"));
        let localhost_uri = file_uri.replacen("file://", "file://localhost", 1);
        let opaque_uri = format!(
            "file:{}",
            file_uri.strip_prefix("file://").unwrap_or(&file_uri)
        );
        for value in [file_uri.clone(), localhost_uri, opaque_uri] {
            assert!(validate_path_argument(&value).is_ok(), "{value:?}");
            assert!(self_protect(
                &json!({"uri": value}),
                &protected,
                "read_resource"
            ));
        }
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn ordinary_text_and_bare_filenames_are_not_paths() {
        let root = fixture("ordinary");
        let policy = root.join("policy.yaml");
        std::fs::write(&policy, b"version: 1").unwrap();
        let protected = canonical_protected_paths(&[policy.to_string_lossy().into_owned()]);
        for text in [
            "settings.json",
            "policy.yaml",
            "mcp.json",
            "audit.jsonl",
            "secrets.json",
        ] {
            assert!(
                !self_protect(&json!({"message": text}), &protected, "echo"),
                "ordinary text blocked: {text}"
            );
            assert!(!self_protect(
                &json!({"name": text}),
                &protected,
                "delete_entity"
            ));
        }
        assert!(!self_protect(
            &json!({"name": ".config"}),
            &protected,
            "delete_entity"
        ));
        assert!(!self_protect(
            &json!({"message": "hello "}),
            &protected,
            "echo"
        ));
        assert!(!self_protect(
            &json!({"message": "bad\r"}),
            &protected,
            "echo"
        ));
        // A schema hint or a path-shaped value still gets checked.
        let schema =
            json!({"type":"object","properties":{"payload":{"type":"string","format":"uri"}}});
        assert!(self_protect_with_bases_and_schema(
            &json!({"payload": policy.to_string_lossy()}),
            &protected,
            "custom",
            &[],
            Some(&schema)
        ));
        assert!(self_protect(
            &json!({"message": policy.to_string_lossy()}),
            &protected,
            "echo"
        ));
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn path_constraints_reject_invalid_paths_and_allow_normal_ones() {
        let directory = fixture("constraint-basic");
        let env = directory.join("data/.env").to_string_lossy().into_owned();
        let report = directory
            .join("data/report.txt")
            .to_string_lossy()
            .into_owned();
        let server = ServerConfig {
            arg_constraints: vec![crate::config::ArgConstraint {
                tool: "read_text_file".into(),
                pointer: "/path".into(),
                deny_regex: r"(?i)\.env$".into(),
            }],
            ..ServerConfig::default()
        };
        assert!(!constraints_allow(
            &server,
            "read_text_file",
            &json!({"path": format!("{env}\t")})
        ));
        assert!(!constraints_allow(
            &server,
            "read_text_file",
            &json!({"path": env})
        ));
        assert!(constraints_allow(
            &server,
            "read_text_file",
            &json!({"path": report})
        ));
        std::fs::remove_dir_all(&directory).unwrap();
    }

    #[test]
    fn registry_and_state_root_protect_managed_state() {
        let root = fixture("registry");
        let state = root.join("state");
        let registry = state.join("registry.json");
        let other = root.join("other");
        std::fs::create_dir_all(&other).unwrap();
        let other_env = other.join("policy-other.env.json");
        std::fs::write(&other_env, b"{}").unwrap();
        register_paths(&registry, &[other_env.to_string_lossy().into_owned()]).unwrap();
        let registered = read_registry_paths(&registry);
        assert!(
            registered
                .iter()
                .any(|path| Path::new(path).ends_with("other/policy-other.env.json"))
        );
        let protected = canonical_protected_paths(&registered);
        assert!(self_protect(
            &json!({"path": other_env}),
            &protected,
            "read_file"
        ));

        let mut rooted = ProtectedPaths::default();
        let dedicated = root.join(".config/mcp-policyproxy");
        std::fs::create_dir_all(&dedicated).unwrap();
        rooted.protect_root(&dedicated);
        let hidden = dedicated.join("hw/secrets.json");
        assert!(self_protect(&json!({"path": hidden}), &rooted, "read_file"));
        assert!(self_protect(
            &json!({"path": ".config/mcp-policyproxy/hw/secrets.json"}),
            &rooted,
            "read_file"
        ));
        assert!(!self_protect(
            &json!({"path": other.join("notes.txt")}),
            &rooted,
            "read_file"
        ));
        std::fs::remove_dir_all(&root).unwrap();
    }

    /// Every path spelling that denotes the protected file must be denied for
    /// reads, writes, moves and `file:` resources. The table covers NFC vs
    /// NFD, NFKC compatibility characters (fullwidth letters), zero-width
    /// joiners, a bidi override and case variants.
    #[test]
    fn unicode_equivalent_protected_names_are_denied_everywhere() {
        let root = fixture("unicode-forms");
        let nfc_dir = root.join("caf\u{e9}");
        std::fs::create_dir_all(&nfc_dir).unwrap();
        let policy = nfc_dir.join("policy.yaml");
        std::fs::write(&policy, b"version: 1").unwrap();
        let protected = canonical_protected_paths(&[policy.to_string_lossy().into_owned()]);

        let file_variants = [
            ("nfc", nfc_dir.join("policy.yaml")),
            ("nfd-directory", root.join("cafe\u{301}/policy.yaml")),
            (
                "nfkc-fullwidth-file",
                nfc_dir.join("\u{ff50}\u{ff4f}\u{ff4c}\u{ff49}\u{ff43}\u{ff59}.yaml"),
            ),
            (
                "nfd-directory-and-fullwidth-file",
                root.join("cafe\u{301}/\u{ff50}\u{ff4f}\u{ff4c}\u{ff49}\u{ff43}\u{ff59}.yaml"),
            ),
            ("zero-width-joiner", nfc_dir.join("policy\u{200d}.yaml")),
            ("rtl-override", nfc_dir.join("policy\u{202e}.yaml")),
            ("word-joiner", nfc_dir.join("policy\u{2060}.yaml")),
            ("mixed-case", root.join("CAF\u{c9}/POLICY.YAML")),
        ];
        for (label, path) in &file_variants {
            let path = path.to_string_lossy().into_owned();
            for tool in ["read_text_file", "write_file", "read_file"] {
                assert!(
                    self_protect(&json!({"path": path}), &protected, tool),
                    "{label}: {tool} accepted {path:?}"
                );
            }
            assert!(
                self_protect(
                    &json!({"uri": format!("file://{path}")}),
                    &protected,
                    "resources/read"
                ),
                "{label}: resources/read accepted {path:?}"
            );
        }

        let directory_variants = [
            ("nfc", nfc_dir.clone()),
            ("nfd-directory", root.join("cafe\u{301}")),
            (
                "nfkc-fullwidth-directory",
                root.join("\u{ff43}\u{ff41}\u{ff46}\u{e9}"),
            ),
            ("mixed-case", root.join("CAF\u{c9}")),
        ];
        for (label, dir) in &directory_variants {
            assert!(
                self_protect(
                    &json!({"source": dir, "destination": root.join("moved")}),
                    &protected,
                    "move_file"
                ),
                "{label}: move_file accepted {}",
                dir.display()
            );
        }

        std::fs::remove_dir_all(&root).unwrap();
    }

    /// A protected path recorded in NFD (as macOS or an NFD-created directory
    /// presents it) must still match a request spelled in NFC.
    #[test]
    fn protected_path_recorded_in_nfd_is_denied_in_nfc() {
        let root = fixture("unicode-nfd-protected");
        let nfd_dir = root.join("cafe\u{301}");
        std::fs::create_dir_all(&nfd_dir).unwrap();
        let nfd_policy = nfd_dir.join("policy.yaml");
        std::fs::write(&nfd_policy, b"version: 1").unwrap();
        let protected = canonical_protected_paths(&[nfd_policy.to_string_lossy().into_owned()]);

        let nfc_policy = root.join("caf\u{e9}/policy.yaml");
        assert!(self_protect(
            &json!({"path": nfc_policy}),
            &protected,
            "read_file"
        ));
        assert!(self_protect(
            &json!({"uri": format!("file://{}", nfc_policy.to_string_lossy())}),
            &protected,
            "resources/read"
        ));
        assert!(self_protect(
            &json!({"source": root.join("caf\u{e9}"), "destination": root.join("moved")}),
            &protected,
            "move_file"
        ));
        std::fs::remove_dir_all(&root).unwrap();
    }

    /// Ordinary Unicode names outside the protected set stay usable, in both
    /// NFC and NFD spelling, and siblings of a protected file stay readable.
    #[test]
    fn ordinary_unicode_names_outside_protected_paths_are_allowed() {
        let root = fixture("unicode-ordinary");
        let nfc_dir = root.join("caf\u{e9}");
        std::fs::create_dir_all(&nfc_dir).unwrap();
        let policy = nfc_dir.join("policy.yaml");
        std::fs::write(&policy, b"version: 1").unwrap();
        std::fs::write(nfc_dir.join("notes.txt"), b"notes").unwrap();
        let zalosl = root.join("za\u{17c}\u{f3}\u{142}\u{107}.txt");
        std::fs::write(&zalosl, b"polish").unwrap();
        let japanese = root.join("\u{65e5}\u{672c}\u{8a9e}\u{30d5}\u{30a1}\u{30a4}\u{30eb}.txt");
        std::fs::write(&japanese, b"japanese").unwrap();
        let protected = canonical_protected_paths(&[policy.to_string_lossy().into_owned()]);

        let allowed = [
            nfc_dir.join("notes.txt"),
            zalosl.clone(),
            root.join("za\u{17c}o\u{301}\u{142}c\u{301}.txt"),
            japanese.clone(),
            root.join("\u{ff5a}\u{ff41}\u{ff5a}.txt"),
            root.join("cafe\u{301}/notes.txt"),
        ];
        for path in &allowed {
            let path = path.to_string_lossy().into_owned();
            for tool in ["read_text_file", "write_file"] {
                assert!(
                    !self_protect(&json!({"path": path}), &protected, tool),
                    "{tool} blocked ordinary path {path:?}"
                );
            }
            assert!(
                !self_protect(
                    &json!({"uri": format!("file://{path}")}),
                    &protected,
                    "resources/read"
                ),
                "resources/read blocked ordinary path {path:?}"
            );
            assert!(
                validate_path_argument(&path).is_ok(),
                "validator rejected ordinary path {path:?}"
            );
        }
        std::fs::remove_dir_all(&root).unwrap();
    }

    /// Zero-width/bidi/control/format characters in a path argument fail
    /// closed instead of being silently stripped into a look-alike path.
    #[test]
    fn path_arguments_with_format_characters_fail_closed() {
        let root = fixture("unicode-format");
        let policy = root.join("policy.yaml");
        std::fs::write(&policy, b"version: 1").unwrap();
        let protected = canonical_protected_paths(&[policy.to_string_lossy().into_owned()]);

        for (label, mark) in [
            ("zero-width-space", '\u{200b}'),
            ("zero-width-non-joiner", '\u{200c}'),
            ("zero-width-joiner", '\u{200d}'),
            ("bidi-embedding", '\u{202a}'),
            ("right-to-left-override", '\u{202e}'),
            ("first-strong-isolate", '\u{2068}'),
            ("pop-directional-isolate", '\u{2069}'),
            ("word-joiner", '\u{2060}'),
            ("soft-hyphen", '\u{00ad}'),
            ("byte-order-mark", '\u{feff}'),
            ("tag-character", '\u{e0041}'),
            ("tab", '\t'),
            ("carriage-return", '\r'),
        ] {
            let value = format!("/tmp/data/po{mark}licy.txt");
            assert!(
                validate_path_argument(&value).is_err(),
                "{label}: validator accepted {value:?}"
            );
            assert!(
                self_protect(&json!({"path": value}), &protected, "read_text_file"),
                "{label}: read accepted {value:?}"
            );
            assert!(
                self_protect(&json!({"path": value}), &protected, "write_file"),
                "{label}: write accepted {value:?}"
            );
            assert!(
                self_protect(
                    &json!({"uri": format!("file://{value}")}),
                    &protected,
                    "resources/read"
                ),
                "{label}: resources/read accepted {value:?}"
            );
        }
        // Ordinary text that only happens to contain a zero-width mark is not
        // a path argument and stays allowed.
        assert!(!self_protect(
            &json!({"message": "he\u{200b}llo"}),
            &protected,
            "echo"
        ));
        std::fs::remove_dir_all(&root).unwrap();
    }

    /// P0-1: the proxy must evaluate exactly the bytes it forwards. A path
    /// whose NFKC/NFC form changes its component structure (fullwidth solidus,
    /// U+2100, one-dot leaders, fullwidth full stops) fails closed instead of
    /// being normalized for the check only.
    #[test]
    fn check_and_forward_use_the_same_path_bytes() {
        let root = fixture("check-forward");
        let dot_claude = root.join(".claude.json.bak");
        std::fs::write(&dot_claude, b"client config").unwrap();
        let policy = root.join("policy.yaml");
        std::fs::write(&policy, b"version: 1").unwrap();
        let config_dir = root.join(".config");
        std::fs::create_dir_all(&config_dir).unwrap();
        std::fs::write(config_dir.join("mcp.json"), b"{}").unwrap();
        let protected = canonical_protected_paths(&[
            dot_claude.to_string_lossy().into_owned(),
            policy.to_string_lossy().into_owned(),
            config_dir.join("mcp.json").to_string_lossy().into_owned(),
        ]);
        let bases = vec![root.to_string_lossy().into_owned()];

        // The validator never rewrites the raw bytes for the decision.
        let raw = format!("{}/q\u{ff0f}z/../.claude.json.bak", root.display());
        assert_eq!(validate_path_argument(&raw).unwrap(), raw);

        let variants = [
            ("fullwidth-solidus", raw.clone()),
            (
                "nfkc-account-of",
                format!("{}/a\u{2100}b/../.claude.json.bak", root.display()),
            ),
            (
                "one-dot-leaders",
                format!("{}/\u{2024}\u{2024}/../.claude.json.bak", root.display()),
            ),
            (
                "fullwidth-full-stops",
                format!("{}/q/\u{ff0e}\u{ff0e}/.claude.json.bak", root.display()),
            ),
            (
                "relative-fullwidth-solidus",
                "q\u{ff0f}z/../.claude.json.bak".to_string(),
            ),
        ];
        for (label, path) in &variants {
            for tool in ["read_text_file", "write_file"] {
                assert!(
                    self_protect_with_bases(&json!({"path": path}), &protected, tool, &bases),
                    "{label}: {tool} accepted {path:?}"
                );
            }
            assert!(
                self_protect_with_bases(
                    &json!({"uri": format!("file://{path}")}),
                    &protected,
                    "resources/read",
                    &bases
                ),
                "{label}: resources/read accepted {path:?}"
            );
        }
        // Moving a directory reached through a compatibility spelling is
        // denied as well.
        assert!(self_protect_with_bases(
            &json!({"source": format!("{}/q\u{ff0f}z/../.config", root.display()), "destination": format!("{}/moved", root.display())}),
            &protected,
            "move_file",
            &bases
        ));
        // Even a non-protected target is denied when normalization would split
        // it differently: the check cannot know how the server resolves it.
        assert!(self_protect_with_bases(
            &json!({"path": format!("{}/q\u{ff0f}z/plain.txt", root.display())}),
            &protected,
            "read_text_file",
            &bases
        ));
        // A fullwidth *letter* does not change the structure and must keep
        // working outside the protected set.
        assert!(!self_protect_with_bases(
            &json!({"path": format!("{}/\u{ff5a}\u{ff41}\u{ff5a}.txt", root.display())}),
            &protected,
            "read_text_file",
            &bases
        ));
        // Pre-existing symlinks whose names change under NFKC or CGJ stripping
        // are resolved through their normalized form and denied.
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(&dot_claude, root.join("link")).unwrap();
            for alias in [
                format!("{}/\u{ff4c}\u{ff49}\u{ff4e}\u{ff4b}", root.display()),
                format!("{}/lin\u{034f}k", root.display()),
            ] {
                assert!(
                    self_protect_with_bases(
                        &json!({"path": alias.clone()}),
                        &protected,
                        "read_text_file",
                        &bases
                    ),
                    "symlink alias accepted: {alias:?}"
                );
                assert!(
                    self_protect_with_bases(
                        &json!({"uri": format!("file://{alias}")}),
                        &protected,
                        "resources/read",
                        &bases
                    ),
                    "symlink alias resource accepted: {alias:?}"
                );
            }
        }
        std::fs::remove_dir_all(&root).unwrap();
    }

    /// P0-2: only `file:` is a scheme the proxy fully parses. Fake-scheme
    /// values are still resolved as relative filesystem paths.
    #[test]
    fn scheme_like_relative_paths_are_resolved_as_paths() {
        let root = fixture("scheme-like");
        let dot_claude = root.join(".claude.json.bak");
        std::fs::write(&dot_claude, b"client config").unwrap();
        let cursor = root.join(".cursor");
        std::fs::create_dir_all(&cursor).unwrap();
        std::fs::write(cursor.join("mcp.json"), b"{}").unwrap();
        let protected = canonical_protected_paths(&[
            dot_claude.to_string_lossy().into_owned(),
            cursor.join("mcp.json").to_string_lossy().into_owned(),
        ]);
        let bases = vec![root.to_string_lossy().into_owned()];

        let mut relative_schemes = vec![
            "a.b://../.claude.json.bak",
            "a-b://../.claude.json.bak",
            "a+b://../.claude.json.bak",
            "a.b://..//.claude.json.bak",
            "a.b:///../.claude.json.bak",
        ];
        let mut move_schemes = vec!["a.b://../.cursor"];
        // A single-letter scheme (`x:`) is a Windows drive path, not a
        // relative filesystem path, so the relative-resolution property does
        // not exist there (the drive is not part of the protected tree).
        if !cfg!(windows) {
            relative_schemes.push("x://../.claude.json.bak");
            move_schemes.push("x://../.cursor");
        }
        for value in relative_schemes {
            for tool in ["read_text_file", "write_file"] {
                assert!(
                    self_protect_with_bases(&json!({"path": value}), &protected, tool, &bases),
                    "{tool} accepted fake scheme {value:?}"
                );
            }
            assert!(
                self_protect_with_bases(
                    &json!({"uri": format!("file://{value}")}),
                    &protected,
                    "resources/read",
                    &bases
                ),
                "resources/read accepted fake scheme {value:?}"
            );
        }
        for value in move_schemes {
            assert!(
                self_protect_with_bases(
                    &json!({"source": value, "destination": format!("{}/moved", root.display())}),
                    &protected,
                    "move_file",
                    &bases
                ),
                "move_file accepted fake scheme {value:?}"
            );
        }
        // Opaque non-file URIs that do not resolve to protected state stay
        // usable (templated resources, ordinary URL arguments).
        assert!(!self_protect(
            &json!({"uri": "demo://resource/42"}),
            &protected,
            "resources/read"
        ));
        assert!(!self_protect_with_bases(
            &json!({"path": "https://example.com/docs/index.html"}),
            &protected,
            "read_text_file",
            &bases
        ));
        std::fs::remove_dir_all(&root).unwrap();
    }

    /// P1-1: prose, code, diffs and Windows paths are not denied just because
    /// they contain `//`, backslashes or percent signs.
    #[test]
    fn ordinary_text_with_separators_is_not_a_protected_path() {
        let root = fixture("prose");
        let policy = root.join("policy.yaml");
        std::fs::write(&policy, b"version: 1").unwrap();
        let protected = canonical_protected_paths(&[policy.to_string_lossy().into_owned()]);
        let strings = [
            "// TODO: fix this",
            "const u = a; // note",
            "regex \\d+\\s*",
            "line one\\nline two",
            "C:\\Users\\me",
            "a//b",
            "50%25 off / today",
            "ratio 1/2 \u{1f468}\u{200d}\u{1f469}\u{200d}\u{1f467}",
            "// public",
            "// hello",
            "/home/user/notes.txt",
        ];
        for text in strings {
            for key in ["message", "content", "newText", "text"] {
                for tool in ["echo", "write_file", "edit_file"] {
                    assert!(
                        !self_protect(&json!({key: text}), &protected, tool),
                        "{tool}/{key} blocked ordinary text {text:?}"
                    );
                }
            }
        }
        // The same value is still checked (and denied) when it is an actual
        // path argument that resolves to protected state.
        assert!(self_protect(
            &json!({"path": policy.to_string_lossy()}),
            &protected,
            "write_file"
        ));
        std::fs::remove_dir_all(&root).unwrap();
    }

    /// P1-2: path constraints see lexically normalized and canonicalized
    /// candidates, resolve relative arguments against the server roots, and
    /// fail closed when `..` escapes every root.
    #[test]
    fn path_constraints_resolve_dot_dot_and_relative_forms() {
        let root = fixture("constraint-dotdot");
        std::fs::create_dir_all(root.join("s2/secret")).unwrap();
        std::fs::create_dir_all(root.join("s2/public")).unwrap();
        std::fs::write(root.join("s2/secret/k.txt"), b"TOPSECRET").unwrap();
        std::fs::write(root.join("s2/public/k.txt"), b"public").unwrap();
        let secret_rule = format!("{}/s2/secret/", slash_path(&root));
        let server = ServerConfig {
            cwd: Some(root.clone()),
            arg_constraints: vec![crate::config::ArgConstraint {
                tool: "read_file".into(),
                pointer: "/path".into(),
                deny_regex: secret_rule.clone(),
            }],
            ..ServerConfig::default()
        };

        for denied in [
            format!("{}/s2/secret/k.txt", root.display()),
            format!("{}/s2/pub/../secret/k.txt", root.display()),
            format!("{}/s2/./secret/k.txt", root.display()),
            "s2/secret/k.txt".to_string(),
            "s2/pub/../secret/k.txt".to_string(),
        ] {
            assert!(
                !constraints_allow(&server, "read_file", &json!({"path": denied})),
                "constraint accepted {denied:?}"
            );
        }
        for allowed in [
            format!("{}/s2/public/k.txt", root.display()),
            "s2/public/k.txt".to_string(),
        ] {
            assert!(
                constraints_allow(&server, "read_file", &json!({"path": allowed})),
                "constraint denied ordinary path {allowed:?}"
            );
        }
        // Anchored rules are bypassed by `..` and relative forms before the
        // fix; both must still match.
        let anchored = ServerConfig {
            cwd: Some(root.clone()),
            arg_constraints: vec![crate::config::ArgConstraint {
                tool: "read_file".into(),
                pointer: "/path".into(),
                deny_regex: format!("^{secret_rule}"),
            }],
            ..ServerConfig::default()
        };
        for denied in [
            format!("{}/s2/pub/../secret/k.txt", root.display()),
            "s2/pub/../secret/k.txt".to_string(),
        ] {
            assert!(
                !constraints_allow(&anchored, "read_file", &json!({"path": denied})),
                "anchored constraint accepted {denied:?}"
            );
        }
        // A `..` that leaves every constrained root fails closed.
        let escaping = ServerConfig {
            cwd: Some(root.clone()),
            arg_constraints: vec![crate::config::ArgConstraint {
                tool: "read_file".into(),
                pointer: "/path".into(),
                deny_regex: "anything".into(),
            }],
            ..ServerConfig::default()
        };
        assert!(!constraints_allow(
            &escaping,
            "read_file",
            &json!({"path": "../../../../etc/passwd"})
        ));
        // Canonicalization follows symlinks inside a constrained tree.
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(root.join("s2/secret"), root.join("s2/link")).unwrap();
            assert!(!constraints_allow(
                &server,
                "read_file",
                &json!({"path": format!("{}/s2/link/k.txt", root.display())})
            ));
        }
        std::fs::remove_dir_all(&root).unwrap();
    }

    /// A protected root is matched through a symlinked ancestor even when the
    /// leaf does not exist yet. This is the macOS `/var` -> `/private/var`
    /// case (and a symlinked state directory), where `canonicalize` succeeds
    /// only for the existing prefix.
    #[cfg(unix)]
    #[test]
    fn protected_root_matches_missing_leaves_through_symlinked_ancestors() {
        let root = fixture("symlink-root");
        let real = root.join("real");
        std::fs::create_dir_all(&real).unwrap();
        let link = root.join("link");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        let mut protected = ProtectedPaths::default();
        protected.protect_root(&link);

        let hidden = link.join("state/secrets.json");
        assert!(
            self_protect(&json!({"path": hidden}), &protected, "read_file"),
            "missing leaf through a symlinked root was not protected"
        );
        assert!(
            self_protect(
                &json!({"path": real.join("state/secrets.json")}),
                &protected,
                "read_file"
            ),
            "canonical spelling of the missing leaf was not protected"
        );
        assert!(!self_protect(
            &json!({"path": root.join("outside/notes.txt")}),
            &protected,
            "read_file"
        ));
        std::fs::remove_dir_all(&root).unwrap();
    }

    /// `~//x` and its variants must resolve under `$HOME`, never to the
    /// absolute path `/x` that `Path::join` would produce for a leading-slash
    /// remainder. The same expansion feeds path constraints.
    #[test]
    fn tilde_with_leading_separators_stays_under_home() {
        let Some(home) = std::env::var_os("HOME").map(PathBuf::from) else {
            return;
        };
        let home_text = home.to_string_lossy().into_owned();
        for variant in [
            "~//.claude.json.bak",
            "~///.claude.json.bak",
            "~//x/y",
            "~/.//.claude.json.bak",
            "~/./.claude.json.bak",
        ] {
            let expanded = PathBuf::from(expand_home(variant));
            assert!(
                expanded.starts_with(&home),
                "{variant} expanded to {expanded:?}, outside {home:?}"
            );
        }
        assert_eq!(
            expand_home("~//.claude.json.bak"),
            expand_home("~/.claude.json.bak")
        );

        // No file under the real HOME is created: `canonical_protected_paths`
        // keeps the absolute spelling for a path that does not exist yet.
        let protected = canonical_protected_paths(&[
            home.join(".claude.json.bak").to_string_lossy().into_owned(),
            home.join(".config/mcp-policyproxy/registry.json")
                .to_string_lossy()
                .into_owned(),
        ]);
        for variant in [
            "~//.claude.json.bak",
            "~///.claude.json.bak",
            "~/.//.claude.json.bak",
            "~/./.claude.json.bak",
        ] {
            for tool in ["read_text_file", "write_file"] {
                assert!(
                    self_protect(&json!({"path": variant}), &protected, tool),
                    "{tool} accepted {variant:?}"
                );
            }
        }
        for source in [
            "~//.config",
            "~///.config",
            "~//.config/mcp-policyproxy",
            "~/.//.config",
        ] {
            assert!(
                self_protect(
                    &json!({"source": source, "destination": "/tmp/moved"}),
                    &protected,
                    "move_file"
                ),
                "move_file accepted source {source:?}"
            );
        }
        // Ordinary files under HOME stay usable.
        assert!(!self_protect(
            &json!({"path": "~//notes.txt"}),
            &protected,
            "read_text_file"
        ));

        // `arg_constraints` expand the same way: an anchored rule matches
        // `~//s2/secret/...`, not only the plain `~/` spelling.
        let server = ServerConfig {
            arg_constraints: vec![crate::config::ArgConstraint {
                tool: "read_file".into(),
                pointer: "/path".into(),
                deny_regex: format!("^{home_text}/s2/secret/"),
            }],
            ..ServerConfig::default()
        };
        for denied in ["~//s2/secret/k.txt", "~/s2/secret/k.txt"] {
            assert!(
                !constraints_allow(&server, "read_file", &json!({"path": denied})),
                "constraint accepted {denied:?}"
            );
        }
        assert!(constraints_allow(
            &server,
            "read_file",
            &json!({"path": "~//s2/public/k.txt"})
        ));
    }
}
