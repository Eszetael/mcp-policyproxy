use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use std::{
    fs::{self, OpenOptions},
    io::Write,
    path::{Path, PathBuf},
};

const WRAPPED_MARKER: &str = "__mcp_policyproxy_wrapped";
const INTEGRITY_MARKER: &str = "__mcp_policyproxy_integrity";
const SURFACE_MARKER: &str = "__mcp_policyproxy_surface";

#[derive(Debug)]
pub struct WrapResult {
    pub policy_path: PathBuf,
    pub policy_paths: Vec<PathBuf>,
    pub env_file: PathBuf,
    pub skipped_oauth: Vec<String>,
    pub warnings: Vec<String>,
}

pub fn wrap(path: &Path, policy_path: &Path, env_path: &Path) -> Result<WrapResult, String> {
    wrap_internal(path, policy_path, env_path, false, "file", false, None)
}

/// Library variant with explicit options and an optional `command` override
/// (does not touch the per-user managed-state registry).
pub fn wrap_with_command(
    path: &Path,
    policy_path: &Path,
    env_path: &Path,
    force: bool,
    client: &str,
    command: Option<&str>,
) -> Result<WrapResult, String> {
    wrap_internal(path, policy_path, env_path, force, client, false, command)
}

/// `client` is only used for metadata/default filenames; it never changes
/// enforcement. `force` allows replacing files that were generated for a
/// different client config. The CLI path also registers all managed state in
/// the per-user registry; library callers/tests opt out.
pub fn wrap_with_options(
    path: &Path,
    policy_path: &Path,
    env_path: &Path,
    force: bool,
    client: &str,
) -> Result<WrapResult, String> {
    wrap_internal(path, policy_path, env_path, force, client, true, None)
}

/// CLI variant with an optional `--command` override. `None` resolves the
/// canonical path of the running executable.
pub fn wrap_with_options_and_command(
    path: &Path,
    policy_path: &Path,
    env_path: &Path,
    force: bool,
    client: &str,
    command: Option<&str>,
) -> Result<WrapResult, String> {
    wrap_internal(path, policy_path, env_path, force, client, true, command)
}

fn wrap_internal(
    path: &Path,
    policy_path: &Path,
    env_path: &Path,
    force: bool,
    client: &str,
    register: bool,
    command: Option<&str>,
) -> Result<WrapResult, String> {
    let client_path = absolute_path(path)?;
    let client_source = client_path.to_string_lossy().into_owned();
    let (command_value, command_warning) = resolve_wrap_command(command)?;
    let policy_path = absolute_path(policy_path)?;
    let (env_path, env_warning) = resolve_env_path(absolute_path(env_path)?);
    let bytes = fs::read(&client_path).map_err(|e| e.to_string())?;
    let mut document: Value =
        serde_json::from_slice(&bytes).map_err(|e| format!("config must be JSON: {e}"))?;
    if document.get(WRAPPED_MARKER).and_then(Value::as_bool) == Some(true) {
        return Err("configuration is already wrapped".into());
    }
    let backup = backup_path_for(&client_path)?;
    if backup.exists() {
        return Err(format!("backup already exists: {}", backup.display()));
    }

    let server_maps = server_map_locations(&document);
    if server_maps.is_empty() {
        return Err("no supported mcpServers object found".into());
    }
    // The base policy file is only written for a global `mcpServers` section.
    // A project-only config gets its own hashed file, so an existing global
    // policy for the same client must not block it.
    if server_maps
        .iter()
        .any(|(_, namespace, _)| namespace == "global")
    {
        ensure_not_foreign(&policy_path, &client_source, force)?;
    }
    if env_path.exists()
        && !force
        && !env_is_client_state(
            &env_path,
            &client_source,
            &[
                policy_path.parent().unwrap_or_else(|| Path::new(".")),
                env_path.parent().unwrap_or_else(|| Path::new(".")),
            ],
        )
    {
        return Err(format!(
            "refusing to overwrite existing env file {}; pass --force or choose a different --env-file",
            env_path.display()
        ));
    }

    let mut env_values = Map::new();
    let mut skipped_oauth = Vec::new();
    let mut warnings = env_warning.into_iter().collect::<Vec<_>>();
    if let Some(warning) = command_warning {
        warnings.push(warning);
    }
    let mut generated = Vec::new();
    let mut generated_locks = Vec::new();
    let mut rewritten_locations = Vec::new();
    for (location, namespace, servers) in server_maps {
        // Per-client/per-project policy and lockfile names: two clients wrapped
        // in the same directory must never share or overwrite each other.
        let scope_hash = format!(
            "{:x}",
            Sha256::digest(format!("{client_source}|{namespace}").as_bytes())
        );
        let project_policy = if namespace == "global" {
            policy_path.clone()
        } else {
            policy_path.with_file_name(format!(
                "{}-{}.yaml",
                policy_path
                    .file_stem()
                    .and_then(|v| v.to_str())
                    .unwrap_or("policy"),
                &scope_hash[..8]
            ))
        };
        let lock_hash = format!(
            "{:x}",
            Sha256::digest(format!("{}|{namespace}", project_policy.to_string_lossy()).as_bytes())
        );
        let lock_name = format!("mcp-lock-{}.json", &lock_hash[..8]);
        let mut policy_servers = Map::new();
        let mut replacements = Map::new();
        let mut wrapped_any = false;
        for (name, server) in servers {
            let is_remote = server.get("url").and_then(Value::as_str).is_some();
            let has_authorization = server
                .get("headers")
                .and_then(Value::as_object)
                .is_some_and(|headers| {
                    headers
                        .keys()
                        .any(|header| header.eq_ignore_ascii_case("authorization"))
                });
            if is_remote && !has_authorization {
                skipped_oauth.push(format!("{namespace}/{name}"));
                replacements.insert(name, server);
                continue;
            }

            let transport = if is_remote { "http" } else { "stdio" };
            // Never put both `private` and `egress` on one server: with the
            // Lethal Trifecta rule that taints the session on the first result
            // and denies every later call. Local stdio servers are `local`,
            // remote HTTP servers are `egress`; the generated policy leaves
            // `taint.rules` empty so wrapping is usable out of the box.
            let labels = if is_remote {
                json!(["egress"])
            } else {
                json!(["local"])
            };
            let mut entry = json!({
                "transport":transport,
                "env_file":env_path.to_string_lossy(),
                "labels":labels
            });
            if is_remote {
                entry["url"] = server["url"].clone();
                if let Some(headers) = server.get("headers").and_then(Value::as_object) {
                    let mut mapped = Map::new();
                    for (header, value) in headers {
                        if let Some(text) = value.as_str() {
                            let env_name = env_key(&namespace, &name, header);
                            env_values.insert(env_name.clone(), Value::String(text.to_owned()));
                            mapped
                                .insert(header.clone(), Value::String(format!("${{{env_name}}}")));
                        } else {
                            mapped.insert(header.clone(), value.clone());
                        }
                    }
                    entry["headers"] = Value::Object(mapped);
                }
            } else {
                let mut cmd = Vec::new();
                if let Some(program) = server.get("command") {
                    cmd.push(program.clone());
                }
                if let Some(args) = server.get("args").and_then(Value::as_array) {
                    cmd.extend(args.iter().cloned());
                }
                entry["cmd"] = Value::Array(cmd.clone());
                if let Some(cwd) = server.get("cwd") {
                    entry["cwd"] = cwd.clone();
                }
                if let Some(env) = server.get("env").and_then(Value::as_object) {
                    let mut mapped = Map::new();
                    for (key, value) in env {
                        if let Some(text) = value.as_str() {
                            let env_name = env_key(&namespace, &name, key);
                            env_values.insert(env_name.clone(), Value::String(text.to_owned()));
                            mapped.insert(key.clone(), Value::String(format!("${{{env_name}}}")));
                        } else {
                            mapped.insert(key.clone(), value.clone());
                        }
                    }
                    entry["env"] = Value::Object(mapped);
                }
                if crate::lockfile::command_is_unpinned(
                    &cmd.iter()
                        .filter_map(Value::as_str)
                        .map(str::to_owned)
                        .collect::<Vec<_>>(),
                ) {
                    warnings.push(format!(
                        "{namespace}/{name} uses an unpinned npx/uvx command"
                    ));
                }
            }
            policy_servers.insert(name.clone(), entry);
            wrapped_any = true;
        }
        // ONE proxy process per `mcpServers` section: all wrapped servers are
        // served by a single multi-server policy.yaml. Spawning one proxy per
        // server would break session-wide taint and create N^2 processes.
        if wrapped_any {
            replacements.insert(
                "mcp-policyproxy".into(),
                json!({
                    "command":command_value,
                    "args":["run","--config",project_policy.to_string_lossy()],
                    "type":"stdio"
                }),
            );
        }
        if wrapped_any {
            let policy = json!({
                "version":1,
                "defaults":{"on_error":"deny","max_frame_bytes":16777216},
                // Every generated policy gets its OWN lockfile (per client and
                // per project) so wrapping two clients never collides.
                "lockfile":{"path":lock_name.clone()},
                "lazy_loading":{"mode":"off"},
                "dlp":{"inbound_mode":"taint_only","outbound_mode":"redact","max_scan_bytes":2097152},
                // Opt-in taint: empty rules keep wrap-generated policies
                // usable; see README for enabling the Lethal Trifecta rule.
                "taint":{"rules":[]},
                "protected_paths":[
                    client_source.clone(),
                    backup.to_string_lossy(),
                ],
                "wrap":{
                    "source":client_source.clone(),
                    "client":client,
                    "env_file":env_path.to_string_lossy(),
                    "lockfile":lock_name.clone()
                },
                "servers":policy_servers
            });
            generated_locks.push(
                project_policy
                    .parent()
                    .unwrap_or_else(|| Path::new("."))
                    .join(&lock_name),
            );
            generated.push((
                project_policy,
                serde_json::to_vec_pretty(&policy).map_err(|e| e.to_string())?,
            ));
        }
        set_at_path(&mut document, &location, Value::Object(replacements))?;
        if wrapped_any {
            rewritten_locations.push(Value::Array(
                location.iter().cloned().map(Value::String).collect(),
            ));
        }
    }

    let policy_paths = generated
        .iter()
        .map(|(path, _)| path.clone())
        .collect::<Vec<_>>();
    let primary_policy = policy_paths
        .first()
        .cloned()
        .unwrap_or_else(|| policy_path.clone());
    for (generated_path, _) in &generated {
        ensure_not_foreign(generated_path, &client_source, force)?;
    }
    for (generated_path, contents) in generated {
        // Generated policies may contain literal secrets in `args`; keep
        // them at 0600 like the env file.
        write_atomic_mode(&generated_path, &contents, Some(0o600))?;
    }
    write_atomic_mode(
        &env_path,
        &serde_json::to_vec_pretty(&env_values).map_err(|e| e.to_string())?,
        Some(0o600),
    )?;
    write_atomic_mode(&backup, &bytes, Some(0o600))?;
    {
        let object = document
            .as_object_mut()
            .ok_or("config root must be object")?;
        object.insert(WRAPPED_MARKER.into(), Value::Bool(true));
        object.insert(SURFACE_MARKER.into(), Value::Array(rewritten_locations));
    }
    // Integrity covers only the `mcpServers` namespaces we rewrote. Hashing
    // the whole file would break `unwrap` as soon as the IDE (e.g. Claude
    // Code) touches unrelated keys or adds a new project.
    let integrity = hash_wrapped_surface(&document)?;
    document
        .as_object_mut()
        .ok_or("config root must be object")?
        .insert(INTEGRITY_MARKER.into(), Value::String(integrity));
    write_atomic(
        &client_path,
        &serde_json::to_vec_pretty(&document).map_err(|e| e.to_string())?,
    )?;
    if register {
        let mut managed = vec![
            client_source.clone(),
            backup.to_string_lossy().into_owned(),
            env_path.to_string_lossy().into_owned(),
        ];
        managed.extend(
            policy_paths
                .iter()
                .chain(generated_locks.iter())
                .map(|path| path.to_string_lossy().into_owned()),
        );
        if let Some(registry) = crate::policy::default_registry_path()
            && let Err(error) = crate::policy::register_paths(&registry, &managed)
        {
            warnings.push(format!(
                "could not update managed-state registry {}: {error}",
                registry.display()
            ));
        }
    }
    Ok(WrapResult {
        policy_path: primary_policy,
        policy_paths,
        env_file: env_path,
        skipped_oauth,
        warnings,
    })
}

pub fn unwrap(path: &Path) -> Result<(), String> {
    let bytes = fs::read(path).map_err(|e| e.to_string())?;
    let mut document: Value = serde_json::from_slice(&bytes).map_err(|e| e.to_string())?;
    if document.get(WRAPPED_MARKER).and_then(Value::as_bool) != Some(true) {
        return Err("configuration is not wrapped".into());
    }
    let expected = document
        .get(INTEGRITY_MARKER)
        .and_then(Value::as_str)
        .ok_or("missing wrap integrity marker")?
        .to_owned();
    let locations = surface_locations(&document)?;
    document
        .as_object_mut()
        .ok_or("config root must be object")?
        .remove(INTEGRITY_MARKER);
    let actual = hash_wrapped_surface(&document)?;
    if actual != expected {
        return Err(
            "wrapped configuration was edited; refusing unwrap. Restore the rewritten mcpServers section or remove the mcp-policyproxy entry manually, then retry unwrap"
                .into(),
        );
    }
    let backup = existing_backup_path(path).ok_or_else(|| {
        "read backup: no backup file found next to the config or in the state directory".to_string()
    })?;
    let original_bytes = fs::read(&backup).map_err(|e| format!("read backup: {e}"))?;
    let original: Value =
        serde_json::from_slice(&original_bytes).map_err(|_| "invalid configuration backup")?;
    // Restore ONLY the namespaces wrap rewrote, into the CURRENT file. Any
    // newer IDE state written after wrap (history, settings, newly added
    // projects) is preserved.
    for location in &locations {
        let Some(restored) = get_at_path(&original, location).cloned() else {
            continue;
        };
        // For `projects[<p>].mcpServers`, only restore while the project
        // object still exists; never resurrect a project the IDE deleted.
        if location.len() > 1 {
            let parent = &location[..location.len() - 1];
            if get_at_path(&document, parent).is_none() {
                continue;
            }
        }
        set_at_path(&mut document, location, restored)?;
    }
    let object = document
        .as_object_mut()
        .ok_or("config root must be object")?;
    object.remove(WRAPPED_MARKER);
    object.remove(SURFACE_MARKER);
    object.remove(INTEGRITY_MARKER);
    write_atomic(
        path,
        &serde_json::to_vec_pretty(&document).map_err(|e| e.to_string())?,
    )?;
    // Remove the backup after a successful restore so a later
    // `wrap -> unwrap -> wrap` cycle does not fail with "backup already
    // exists". Failed unwraps keep it for manual recovery.
    let _ = fs::remove_file(&backup);
    Ok(())
}

pub fn resolve_client_path(
    explicit: Option<PathBuf>,
    cursor: bool,
    claude_code: bool,
    claude_desktop: bool,
) -> Result<PathBuf, String> {
    if let Some(path) = explicit {
        return Ok(path);
    }
    let cwd = std::env::current_dir().map_err(|error| error.to_string())?;
    // Project-local configs do not need a home directory (important on
    // Windows where HOME is normally unset and USERPROFILE is used instead).
    if cursor {
        let project = PathBuf::from(".cursor/mcp.json");
        if cwd.join(&project).exists() {
            return Ok(project);
        }
    }
    if claude_code {
        let project = PathBuf::from(".mcp.json");
        if cwd.join(&project).exists() {
            return Ok(project);
        }
    }
    #[cfg(target_os = "windows")]
    if claude_desktop {
        return std::env::var_os("APPDATA")
            .filter(|value| !value.is_empty())
            .map(PathBuf::from)
            .map(|path| path.join("Claude/claude_desktop_config.json"))
            .ok_or_else(|| "APPDATA is not set; pass --file".to_string());
    }
    let home = home_directory().ok_or("HOME is not set; pass --file")?;
    resolve_client_path_in(None, cursor, claude_code, claude_desktop, &home, &cwd)
}

fn home_directory() -> Option<PathBuf> {
    if let Some(home) = std::env::var_os("HOME").filter(|value| !value.is_empty()) {
        return Some(PathBuf::from(home));
    }
    #[cfg(target_os = "windows")]
    if let Some(profile) = std::env::var_os("USERPROFILE").filter(|value| !value.is_empty()) {
        return Some(PathBuf::from(profile));
    }
    None
}

/// Resolution with explicit `home`/`cwd` roots, kept separate so tests do not
/// have to mutate process-wide environment variables.
pub fn resolve_client_path_in(
    explicit: Option<PathBuf>,
    cursor: bool,
    claude_code: bool,
    claude_desktop: bool,
    home: &Path,
    cwd: &Path,
) -> Result<PathBuf, String> {
    if let Some(path) = explicit {
        return Ok(path);
    }
    if cursor {
        let global = home.join(".cursor/mcp.json");
        let project = PathBuf::from(".cursor/mcp.json");
        let project_exists = cwd.join(&project).exists();
        return Ok(if project_exists { project } else { global });
    }
    if claude_code {
        let project = PathBuf::from(".mcp.json");
        let global = home.join(".claude.json");
        let project_exists = cwd.join(&project).exists();
        return Ok(if project_exists { project } else { global });
    }
    if claude_desktop {
        #[cfg(target_os = "macos")]
        return Ok(home.join("Library/Application Support/Claude/claude_desktop_config.json"));
        #[cfg(target_os = "windows")]
        return std::env::var_os("APPDATA")
            .map(PathBuf::from)
            .map(|path| path.join("Claude/claude_desktop_config.json"))
            .ok_or_else(|| "APPDATA is not set; pass --file".to_string());
        #[cfg(all(unix, not(target_os = "macos")))]
        return Ok(home.join(".config/Claude/claude_desktop_config.json"));
        #[cfg(not(any(unix, target_os = "windows")))]
        return Err("unsupported platform; pass --file".into());
    }
    Err("select --file, --cursor, --claude-code, or --claude-desktop".into())
}

fn server_map_locations(document: &Value) -> Vec<(Vec<String>, String, Map<String, Value>)> {
    let mut result = Vec::new();
    if let Some(servers) = document.get("mcpServers").and_then(Value::as_object) {
        result.push((vec!["mcpServers".into()], "global".into(), servers.clone()));
    }
    if let Some(projects) = document.get("projects").and_then(Value::as_object) {
        for (project, value) in projects {
            if let Some(servers) = value.get("mcpServers").and_then(Value::as_object) {
                result.push((
                    vec!["projects".into(), project.clone(), "mcpServers".into()],
                    format!("project:{project}"),
                    servers.clone(),
                ));
            }
        }
    }
    result
}

fn set_at_path(document: &mut Value, path: &[String], value: Value) -> Result<(), String> {
    let Some((last, parents)) = path.split_last() else {
        return Err("empty config path".into());
    };
    let mut cursor = document;
    for segment in parents {
        cursor = cursor
            .get_mut(segment)
            .ok_or_else(|| format!("missing config path segment: {segment}"))?;
    }
    let object = cursor
        .as_object_mut()
        .ok_or("config path parent is not an object")?;
    object.insert(last.clone(), value);
    Ok(())
}

fn env_key(namespace: &str, server: &str, key: &str) -> String {
    format!(
        "MCP_PROXY_{}_{}_{}",
        namespace
            .to_ascii_uppercase()
            .replace(['-', '.', '/', ':'], "_"),
        server.to_ascii_uppercase().replace(['-', '.'], "_"),
        key.to_ascii_uppercase().replace('-', "_")
    )
}

fn resolve_env_path(requested: PathBuf) -> (PathBuf, Option<String>) {
    if !inside_git_repo(&requested) {
        return (requested, None);
    }
    // Keep the requested file name (per-client default names) so two clients
    // wrapped inside one Git repository do not share the fallback secrets file.
    let file_name = requested
        .file_name()
        .map(std::ffi::OsStr::to_os_string)
        .unwrap_or_else(|| "secrets.json".into());
    let fallback = crate::policy::default_state_root().map(|root| root.join(&file_name));
    match fallback {
        Some(path) if !inside_git_repo(&path) => {
            let warning = format!(
                "requested env_file {} is inside a Git repository; writing secrets to {} instead",
                requested.display(),
                path.display()
            );
            (path, Some(warning))
        }
        _ => (
            requested.clone(),
            Some(format!(
                "env_file {} is inside a Git repository; nothing outside it is writable, move the file manually",
                requested.display()
            )),
        ),
    }
}

fn inside_git_repo(path: &Path) -> bool {
    let start = if path.is_dir() {
        path
    } else {
        path.parent().unwrap_or(path)
    };
    start.ancestors().any(|dir| dir.join(".git").exists())
}

fn legacy_backup_path(path: &Path) -> PathBuf {
    path.with_extension(format!(
        "{}.bak",
        path.extension().and_then(|v| v.to_str()).unwrap_or("json")
    ))
}

/// Backups for configs inside a Git work tree live under
/// `<user config>/mcp-policyproxy/backups/<sha256>.bak` so wrapping never
/// creates untracked files in the repository.
fn state_backup_path(path: &Path) -> Option<PathBuf> {
    let root = crate::policy::default_state_root()?;
    // Canonicalize only the parent directory and keep the final file name:
    // resolving a symlinked config file would change the hash when
    // `write_atomic` replaces the symlink with a regular file, making the
    // backup impossible to find on `unwrap`.
    let absolute = absolute_path(path).unwrap_or_else(|_| path.to_path_buf());
    let identity = match (absolute.parent(), absolute.file_name()) {
        (Some(parent), Some(name)) => {
            let parent = parent
                .canonicalize()
                .unwrap_or_else(|_| parent.to_path_buf());
            strip_windows_verbatim(&parent).join(name)
        }
        _ => absolute,
    };
    let digest = format!(
        "{:x}",
        Sha256::digest(identity.to_string_lossy().as_bytes())
    );
    Some(root.join("backups").join(format!("{digest}.bak")))
}

fn backup_path_for(path: &Path) -> Result<PathBuf, String> {
    if inside_git_repo(path) {
        return state_backup_path(path).ok_or_else(|| {
            "cannot store the backup outside the Git repository: user config directory is unavailable"
                .to_string()
        });
    }
    Ok(legacy_backup_path(path))
}

/// Prefer the state-directory backup for new wraps, but still recognise the
/// legacy adjacent `.bak` written by v0.1.0 (including inside Git repos).
fn existing_backup_path(path: &Path) -> Option<PathBuf> {
    if let Some(state) = state_backup_path(path)
        && state.exists()
    {
        return Some(state);
    }
    let legacy = legacy_backup_path(path);
    if legacy.exists() {
        return Some(legacy);
    }
    None
}

/// Never silently replace a generated policy that belongs to another client
/// config (or a hand-written policy). Re-wrapping the same client after
/// `unwrap` is allowed because the recorded source matches.
fn ensure_not_foreign(path: &Path, source: &str, force: bool) -> Result<(), String> {
    if force || !path.exists() {
        return Ok(());
    }
    let bytes = fs::read(path).map_err(|e| e.to_string())?;
    let Ok(value) = serde_json::from_slice::<Value>(&bytes) else {
        return Err(format!(
            "refusing to overwrite existing {} (not generated by wrap); pass --force or choose a different path",
            path.display()
        ));
    };
    match value.pointer("/wrap/source").and_then(Value::as_str) {
        Some(existing) if existing == source => Ok(()),
        Some(existing) => Err(format!(
            "refusing to overwrite {} generated for {existing}; pass --force or choose a different --policy/--env-file",
            path.display()
        )),
        None => Err(format!(
            "refusing to overwrite existing {} (not generated by wrap); pass --force or choose a different path",
            path.display()
        )),
    }
}

/// The env file belongs to this client when another generated policy records
/// it, or when it is a per-client default name (`policy-*.env.json`) and a
/// generated policy for the same source exists (old policies predate the
/// `wrap.env_file` metadata).
fn env_is_client_state(env_path: &Path, source: &str, directories: &[&Path]) -> bool {
    let generated_name = env_path
        .file_name()
        .and_then(|name| name.to_str())
        .is_some_and(|name| name.starts_with("policy-") && name.ends_with(".env.json"));
    for directory in directories {
        let Ok(entries) = fs::read_dir(directory) else {
            continue;
        };
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            if !(name.starts_with("policy") && name.ends_with(".yaml")) {
                continue;
            }
            let Ok(bytes) = fs::read(entry.path()) else {
                continue;
            };
            let Ok(value) = serde_json::from_slice::<Value>(&bytes) else {
                continue;
            };
            let Some(metadata_source) = value.pointer("/wrap/source").and_then(Value::as_str)
            else {
                continue;
            };
            if value
                .pointer("/wrap/env_file")
                .and_then(Value::as_str)
                .is_some_and(|recorded| same_path(Path::new(recorded), env_path))
            {
                return true;
            }
            if generated_name && metadata_source == source {
                return true;
            }
        }
    }
    false
}

fn same_path(left: &Path, right: &Path) -> bool {
    match (fs::canonicalize(left), fs::canonicalize(right)) {
        (Ok(left), Ok(right)) => left == right,
        _ => left == right,
    }
}

/// Per-client default paths keep two wraps in one directory from overwriting
/// each other. `client` is `cursor`, `claude-code`, `claude-desktop` or
/// `file-<hash>` for an explicit path.
pub fn default_policy_path(client: &str) -> PathBuf {
    PathBuf::from(format!("policy-{client}.yaml"))
}

pub fn default_env_path(client: &str, source: &Path) -> PathBuf {
    let absolute = absolute_path(source).unwrap_or_else(|_| source.to_owned());
    let digest = format!(
        "{:x}",
        Sha256::digest(absolute.to_string_lossy().as_bytes())
    );
    PathBuf::from(format!("policy-{client}-{}.env.json", &digest[..8]))
}

/// Stable label for per-client default file names and wrap metadata. An
/// explicit `--file` gets a short hash so two different configs in the same
/// directory cannot collide.
pub fn client_label(file: &Path, cursor: bool, claude_code: bool, claude_desktop: bool) -> String {
    if cursor {
        return "cursor".into();
    }
    if claude_code {
        return "claude-code".into();
    }
    if claude_desktop {
        return "claude-desktop".into();
    }
    let absolute = absolute_path(file).unwrap_or_else(|_| file.to_owned());
    let digest = format!(
        "{:x}",
        Sha256::digest(absolute.to_string_lossy().as_bytes())
    );
    format!("file-{}", &digest[..8])
}

fn resolve_wrap_command(requested: Option<&str>) -> Result<(String, Option<String>), String> {
    if let Some(command) = requested {
        if command.trim().is_empty() {
            return Err("--command must not be empty".into());
        }
        return Ok((command.to_owned(), None));
    }
    let raw = std::env::current_exe()
        .map_err(|error| format!("cannot determine current executable: {error}"))?;
    let exe = raw
        .canonicalize()
        .map(|path| strip_windows_verbatim(&path))
        .unwrap_or(raw);
    let warning = if development_executable(&exe) {
        Some(format!(
            "mcp-policyproxy executable {} is in a temporary or target/debug directory; install the binary and run `wrap` again for a stable absolute path",
            exe.display()
        ))
    } else {
        None
    };
    Ok((exe.to_string_lossy().into_owned(), warning))
}

/// Strip the verbatim prefix that `std::fs::canonicalize` adds on Windows
/// (`\\?\C:\...` -> `C:\...`, `\\?\UNC\srv\share\...` -> `\\srv\share\...`).
/// IDE launchers and the proxy's own self-protect path validator reject the
/// verbatim form, so it must never be written into a client config.
#[cfg(windows)]
fn strip_windows_verbatim(path: &Path) -> PathBuf {
    use std::path::{Component, Prefix};

    let mut components = path.components();
    let Some(Component::Prefix(prefix)) = components.next() else {
        return path.to_path_buf();
    };
    let mut result = match prefix.kind() {
        Prefix::VerbatimDisk(drive) => PathBuf::from(format!("{}:\\", drive as char)),
        Prefix::VerbatimUNC(server, share) => {
            let mut unc = PathBuf::from(r"\\");
            unc.push(server);
            unc.push(share);
            unc
        }
        _ => return path.to_path_buf(),
    };
    for component in components {
        if matches!(component, Component::RootDir) {
            continue;
        }
        result.push(component.as_os_str());
    }
    result
}

#[cfg(not(windows))]
fn strip_windows_verbatim(path: &Path) -> PathBuf {
    path.to_path_buf()
}

fn development_executable(path: &Path) -> bool {
    let raw_temp = std::env::temp_dir();
    let canonical_temp = raw_temp
        .canonicalize()
        .ok()
        .map(|path| strip_windows_verbatim(&path));
    let temp_dirs: Vec<&Path> = std::iter::once(raw_temp.as_path())
        .chain(canonical_temp.as_deref())
        .collect();
    development_executable_with_temps(path, &temp_dirs)
}

fn development_executable_with_temps(path: &Path, temp_dirs: &[&Path]) -> bool {
    let normalized = strip_windows_verbatim(path);
    if temp_dirs.iter().any(|temp_dir| {
        let temp_dir = strip_windows_verbatim(temp_dir);
        !temp_dir.as_os_str().is_empty() && normalized.starts_with(&temp_dir)
    }) {
        return true;
    }
    let components = normalized
        .components()
        .filter_map(|component| component.as_os_str().to_str())
        .map(str::to_ascii_lowercase)
        .collect::<Vec<_>>();
    components
        .windows(2)
        .any(|pair| pair[0] == "target" && pair[1] == "debug")
        || components
            .windows(3)
            .any(|pair| pair[0] == "target" && pair[2] == "debug")
}

fn absolute_path(path: &Path) -> Result<PathBuf, String> {
    if path.is_absolute() {
        Ok(path.to_owned())
    } else {
        std::env::current_dir()
            .map(|cwd| cwd.join(path))
            .map_err(|e| e.to_string())
    }
}

fn hash_document(document: &Value) -> Result<String, String> {
    let bytes = serde_jcs::to_vec(document).map_err(|e| e.to_string())?;
    Ok(format!("{:x}", Sha256::digest(bytes)))
}

/// Canonical hash over only the `mcpServers` namespaces that `wrap` rewrote.
fn hash_wrapped_surface(document: &Value) -> Result<String, String> {
    let locations = surface_locations(document)?;
    let mut surface = Map::new();
    for location in locations {
        if let Some(value) = get_at_path(document, &location) {
            surface.insert(location.join("\u{1f}"), value.clone());
        }
    }
    hash_document(&Value::Object(surface))
}

/// Namespaces recorded by `wrap` (a marker array of `["projects", p, "mcpServers"]`
/// or `["mcpServers"]` path segments).
fn surface_locations(document: &Value) -> Result<Vec<Vec<String>>, String> {
    let entries = document
        .get(SURFACE_MARKER)
        .and_then(Value::as_array)
        .ok_or("missing wrap surface marker")?;
    let mut locations = Vec::new();
    for entry in entries {
        let Some(segments) = entry.as_array() else {
            return Err("invalid wrap surface marker".into());
        };
        let mut location = Vec::new();
        for segment in segments {
            let Some(segment) = segment.as_str() else {
                return Err("invalid wrap surface marker".into());
            };
            location.push(segment.to_owned());
        }
        if location.is_empty() {
            return Err("invalid wrap surface marker".into());
        }
        locations.push(location);
    }
    Ok(locations)
}

fn get_at_path<'a>(document: &'a Value, path: &[String]) -> Option<&'a Value> {
    let mut cursor = document;
    for segment in path {
        cursor = cursor.get(segment)?;
    }
    Some(cursor)
}

fn write_atomic(path: &Path, bytes: &[u8]) -> Result<(), String> {
    write_atomic_mode(path, bytes, None)
}

fn write_atomic_mode(path: &Path, bytes: &[u8], mode: Option<u32>) -> Result<(), String> {
    #[cfg(not(unix))]
    let _ = mode;
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    let temp = temp_sibling(path);
    let mut options = OpenOptions::new();
    options.create(true).truncate(true).write(true);
    #[cfg(unix)]
    if let Some(mode) = mode {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(mode);
    }
    let mut file = options.open(&temp).map_err(|e| e.to_string())?;
    #[cfg(unix)]
    if let Some(mode) = mode {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&temp, fs::Permissions::from_mode(mode)).map_err(|e| e.to_string())?;
    }
    file.write_all(bytes).map_err(|e| e.to_string())?;
    file.sync_all().map_err(|e| e.to_string())?;
    drop(file);
    #[cfg(unix)]
    if mode.is_none() && path.exists() {
        let permissions = fs::metadata(path).map_err(|e| e.to_string())?.permissions();
        fs::set_permissions(&temp, permissions).map_err(|e| e.to_string())?;
    }
    fs::rename(&temp, path).map_err(|e| e.to_string())
}

fn temp_sibling(path: &Path) -> PathBuf {
    let name = path
        .file_name()
        .and_then(|value| value.to_str())
        .unwrap_or("file");
    path.with_file_name(format!("{name}.tmp"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn development_executable_detects_temp_and_target_debug_layouts() {
        assert!(development_executable_with_temps(
            Path::new("/tmp/build/mcp-policyproxy"),
            &[Path::new("/tmp")]
        ));
        // A canonicalized macOS temp path (/private/var/...) must match the
        // raw temp directory (/var/...) when both spellings are checked (the
        // production helper adds `temp_dir().canonicalize()`).
        assert!(development_executable_with_temps(
            Path::new("/private/var/folders/ab/T/mcp-policyproxy"),
            &[
                Path::new("/var/folders/ab/T"),
                Path::new("/private/var/folders/ab/T")
            ]
        ));
        assert!(development_executable_with_temps(
            Path::new("/home/user/target/debug/mcp-policyproxy"),
            &[Path::new("/tmp")]
        ));
        assert!(development_executable_with_temps(
            Path::new("/home/user/target/x86_64-unknown-linux-gnu/debug/mcp-policyproxy"),
            &[Path::new("/tmp")]
        ));
        assert!(development_executable_with_temps(
            Path::new("/home/user/TARGET/DEBUG/mcp-policyproxy"),
            &[Path::new("/tmp")]
        ));
        assert!(!development_executable_with_temps(
            Path::new("/home/user/.cargo/bin/mcp-policyproxy"),
            &[Path::new("/tmp")]
        ));
        assert!(!development_executable_with_temps(
            Path::new("/home/user/target/x86_64-unknown-linux-gnu/release/mcp-policyproxy"),
            &[Path::new("/tmp")]
        ));
    }

    #[cfg(windows)]
    #[test]
    fn windows_verbatim_prefix_is_stripped_for_disk_and_unc_paths() {
        assert_eq!(
            strip_windows_verbatim(Path::new(r"\\?\C:\Users\Łukasz\bin\mcp-policyproxy.exe")),
            PathBuf::from(r"C:\Users\Łukasz\bin\mcp-policyproxy.exe")
        );
        assert_eq!(
            strip_windows_verbatim(Path::new(r"\\?\UNC\server\share\bin\mcp-policyproxy.exe")),
            PathBuf::from(r"\\server\share\bin\mcp-policyproxy.exe")
        );
        assert_eq!(
            strip_windows_verbatim(Path::new(r"C:\Users\plain\bin\mcp-policyproxy.exe")),
            PathBuf::from(r"C:\Users\plain\bin\mcp-policyproxy.exe")
        );
        assert!(development_executable_with_temps(
            Path::new(r"\\?\C:\Users\me\AppData\Local\Temp\mcp-policyproxy.exe"),
            &[Path::new(r"C:\Users\me\AppData\Local\Temp")]
        ));
    }
}
