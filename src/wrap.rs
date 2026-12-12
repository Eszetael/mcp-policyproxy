use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use std::{
    fs::{self, OpenOptions},
    io::Write,
    path::{Path, PathBuf},
};

#[derive(Debug)]
pub struct WrapResult {
    pub policy_path: PathBuf,
    pub env_file: PathBuf,
    pub skipped_oauth: Vec<String>,
    pub warnings: Vec<String>,
}

pub fn wrap(path: &Path, policy_path: &Path, env_path: &Path) -> Result<WrapResult, String> {
    let policy_path = absolute_path(policy_path)?;
    let (env_path, env_warning) = resolve_env_path(absolute_path(env_path)?);
    let bytes = fs::read(path).map_err(|e| e.to_string())?;
    let mut document: Value =
        serde_json::from_slice(&bytes).map_err(|e| format!("config must be JSON: {e}"))?;
    if document
        .get("__mcp_policyproxy_wrapped")
        .and_then(Value::as_bool)
        == Some(true)
    {
        return Err("configuration is already wrapped".into());
    }
    let backup = backup_path(path);
    if backup.exists() {
        return Err(format!("backup already exists: {}", backup.display()));
    }

    let server_maps = server_map_locations(&document);
    if server_maps.is_empty() {
        return Err("no supported mcpServers object found".into());
    }

    let mut env_values = Map::new();
    let mut skipped_oauth = Vec::new();
    let mut warnings = env_warning.into_iter().collect::<Vec<_>>();
    let mut generated = Vec::new();
    for (location, namespace, servers) in server_maps {
        let project_policy = if namespace == "global" && generated.is_empty() {
            policy_path.clone()
        } else {
            let suffix = format!("{:x}", Sha256::digest(namespace.as_bytes()));
            policy_path.with_file_name(format!(
                "{}-{}.yaml",
                policy_path
                    .file_stem()
                    .and_then(|v| v.to_str())
                    .unwrap_or("policy"),
                &suffix[..8]
            ))
        };
        let mut policy_servers = Map::new();
        let mut replacements = Map::new();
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
            let mut entry = json!({
                "transport":transport,
                "env_file":env_path.to_string_lossy(),
                "labels":["private","egress"]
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
            replacements.insert(
                name,
                json!({
                    "command":"mcp-policyproxy",
                    "args":["run","--config",project_policy.to_string_lossy()],
                    "type":"stdio"
                }),
            );
        }
        let policy = json!({
            "version":1,
            "defaults":{"on_error":"deny","max_frame_bytes":16777216},
            "lockfile":{"path":"mcp-lock.json"},
            "lazy_loading":{"mode":"off"},
            "dlp":{"inbound_mode":"taint_only","outbound_mode":"redact","max_scan_bytes":2097152},
            "taint":{"rules":[]},
            "servers":policy_servers
        });
        generated.push((
            project_policy,
            serde_json::to_vec_pretty(&policy).map_err(|e| e.to_string())?,
        ));
        set_at_path(&mut document, &location, Value::Object(replacements))?;
    }

    let primary_policy = generated
        .first()
        .map(|(path, _)| path.clone())
        .unwrap_or_else(|| policy_path.clone());
    for (generated_path, contents) in generated {
        write_atomic(&generated_path, &contents)?;
    }
    write_atomic_mode(
        &env_path,
        &serde_json::to_vec_pretty(&env_values).map_err(|e| e.to_string())?,
        Some(0o600),
    )?;
    write_atomic_mode(&backup, &bytes, Some(0o600))?;
    document
        .as_object_mut()
        .ok_or("config root must be object")?
        .insert("__mcp_policyproxy_wrapped".into(), Value::Bool(true));
    let integrity = hash_document(&document)?;
    document
        .as_object_mut()
        .ok_or("config root must be object")?
        .insert(
            "__mcp_policyproxy_integrity".into(),
            Value::String(integrity),
        );
    write_atomic(
        path,
        &serde_json::to_vec_pretty(&document).map_err(|e| e.to_string())?,
    )?;
    Ok(WrapResult {
        policy_path: primary_policy,
        env_file: env_path,
        skipped_oauth,
        warnings,
    })
}

pub fn unwrap(path: &Path) -> Result<(), String> {
    let bytes = fs::read(path).map_err(|e| e.to_string())?;
    let mut document: Value = serde_json::from_slice(&bytes).map_err(|e| e.to_string())?;
    if document
        .get("__mcp_policyproxy_wrapped")
        .and_then(Value::as_bool)
        != Some(true)
    {
        return Err("configuration is not wrapped".into());
    }
    let expected = document
        .get("__mcp_policyproxy_integrity")
        .and_then(Value::as_str)
        .ok_or("missing wrap integrity marker")?
        .to_owned();
    let object = document
        .as_object_mut()
        .ok_or("config root must be object")?;
    object.remove("__mcp_policyproxy_integrity");
    let actual = hash_document(&document)?;
    if actual != expected {
        return Err("wrapped configuration was edited; refusing unwrap".into());
    }
    let backup = backup_path(path);
    let original = fs::read(&backup).map_err(|e| format!("read backup: {e}"))?;
    let _: Value = serde_json::from_slice(&original).map_err(|_| "invalid configuration backup")?;
    write_atomic(path, &original)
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
    let home = std::env::var_os("HOME")
        .map(PathBuf::from)
        .ok_or("HOME is not set; pass --file")?;
    if cursor {
        let global = home.join(".cursor/mcp.json");
        let project = PathBuf::from(".cursor/mcp.json");
        return Ok(if global.exists() { global } else { project });
    }
    if claude_code {
        let project = PathBuf::from(".mcp.json");
        let global = home.join(".claude.json");
        return Ok(if project.exists() { project } else { global });
    }
    if claude_desktop {
        #[cfg(target_os = "macos")]
        return Ok(home.join("Library/Application Support/Claude/claude_desktop_config.json"));
        #[cfg(target_os = "windows")]
        return std::env::var_os("APPDATA")
            .map(PathBuf::from)
            .map(|path| path.join("Claude/claude_desktop_config.json"))
            .ok_or("APPDATA is not set; pass --file");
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
    let fallback = std::env::var_os("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|home| PathBuf::from(home).join(".config")))
        .map(|base| base.join("mcp-policyproxy/secrets.json"));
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

fn backup_path(path: &Path) -> PathBuf {
    path.with_extension(format!(
        "{}.bak",
        path.extension().and_then(|v| v.to_str()).unwrap_or("json")
    ))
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

fn write_atomic(path: &Path, bytes: &[u8]) -> Result<(), String> {
    write_atomic_mode(path, bytes, None)
}

fn write_atomic_mode(path: &Path, bytes: &[u8], mode: Option<u32>) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    let temp = path.with_extension("tmp");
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
