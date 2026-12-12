use serde_json::{Map, Value, json};
use std::{
    fs,
    path::{Path, PathBuf},
};

#[derive(Debug)]
pub struct WrapResult {
    pub policy_path: PathBuf,
    pub env_file: PathBuf,
    pub skipped_oauth: Vec<String>,
}

pub fn wrap(path: &Path, policy_path: &Path, env_path: &Path) -> Result<WrapResult, String> {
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
    let servers = document
        .get_mut("mcpServers")
        .and_then(Value::as_object_mut)
        .ok_or("expected top-level mcpServers object")?;
    let backup = backup_path(path);
    if backup.exists() {
        return Err(format!("backup already exists: {}", backup.display()));
    }
    let original_servers = servers.clone();
    let mut policy_servers = Map::new();
    let mut env_values = Map::new();
    let mut skipped_oauth = Vec::new();
    let mut replacement_servers = Map::new();

    for (name, server) in original_servers {
        let is_remote = server.get("url").and_then(Value::as_str).is_some();
        let has_auth = server.pointer("/headers/Authorization").is_some();
        if is_remote && !has_auth {
            skipped_oauth.push(name.clone());
            replacement_servers.insert(name, server);
            continue;
        }
        let transport = if is_remote { "http" } else { "stdio" };
        let mut policy_entry = json!({"transport":transport});
        policy_entry["env_file"] = Value::String(env_path.to_string_lossy().to_string());
        if is_remote {
            policy_entry["url"] = server["url"].clone();
            if let Some(headers) = server.get("headers").and_then(Value::as_object) {
                let mut mapped = Map::new();
                for (header, value) in headers {
                    if let Some(text) = value.as_str() {
                        let env_name = format!(
                            "MCP_PROXY_{}_{}",
                            name.to_ascii_uppercase().replace(['-', '.'], "_"),
                            header.to_ascii_uppercase().replace('-', "_")
                        );
                        env_values.insert(env_name.clone(), Value::String(text.to_owned()));
                        mapped.insert(header.clone(), Value::String(format!("${{{env_name}}}")));
                    }
                }
                policy_entry["headers"] = Value::Object(mapped);
            }
        } else {
            policy_entry["cmd"] = server.get("command").cloned().unwrap_or_else(|| json!([]));
            if let Some(args) = server.get("args")
                && let Some(cmd) = policy_entry["cmd"].as_array_mut()
                && let Some(arg_values) = args.as_array()
            {
                cmd.extend(arg_values.iter().cloned());
            }
            if let Some(env) = server.get("env").and_then(Value::as_object) {
                let mut mapped = Map::new();
                for (key, value) in env {
                    if let Some(text) = value.as_str() {
                        let env_name = format!(
                            "MCP_PROXY_{}_{}",
                            name.to_ascii_uppercase().replace(['-', '.'], "_"),
                            key.to_ascii_uppercase()
                        );
                        env_values.insert(env_name.clone(), Value::String(text.to_owned()));
                        mapped.insert(key.clone(), Value::String(format!("${{{env_name}}}")));
                    }
                }
                policy_entry["env"] = Value::Object(mapped);
            }
        }
        policy_entry["labels"] = json!(["private", "egress"]);
        policy_servers.insert(name.clone(), policy_entry);
        replacement_servers.insert(
            name,
            json!({
                "command":"mcp-policyproxy",
                "args":["run","--config",policy_path.to_string_lossy()],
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
    write_atomic(
        policy_path,
        serde_json::to_string_pretty(&policy)
            .map_err(|e| e.to_string())?
            .as_bytes(),
    )?;
    write_atomic(
        env_path,
        serde_json::to_string_pretty(&env_values)
            .map_err(|e| e.to_string())?
            .as_bytes(),
    )?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(env_path, fs::Permissions::from_mode(0o600))
            .map_err(|e| e.to_string())?;
    }
    fs::copy(path, &backup).map_err(|e| e.to_string())?;
    if let Some(object) = document.as_object_mut() {
        object.insert("mcpServers".into(), Value::Object(replacement_servers));
        object.insert("__mcp_policyproxy_wrapped".into(), Value::Bool(true));
    }
    write_atomic(
        path,
        serde_json::to_string_pretty(&document)
            .map_err(|e| e.to_string())?
            .as_bytes(),
    )?;
    Ok(WrapResult {
        policy_path: policy_path.to_owned(),
        env_file: env_path.to_owned(),
        skipped_oauth,
    })
}

pub fn unwrap(path: &Path) -> Result<(), String> {
    let mut document: Value = serde_json::from_slice(&fs::read(path).map_err(|e| e.to_string())?)
        .map_err(|e| e.to_string())?;
    if document
        .get("__mcp_policyproxy_wrapped")
        .and_then(Value::as_bool)
        != Some(true)
    {
        return Err("configuration is not wrapped".into());
    }
    let backup = backup_path(path);
    let original_servers = servers_clone_from_file(&backup)?;
    let object = document
        .as_object_mut()
        .ok_or("config root must be object")?;
    object.insert("mcpServers".into(), Value::Object(original_servers));
    object.remove("__mcp_policyproxy_wrapped");
    write_atomic(
        path,
        serde_json::to_string_pretty(&document)
            .map_err(|e| e.to_string())?
            .as_bytes(),
    )
}

fn backup_path(path: &Path) -> PathBuf {
    path.with_extension(format!(
        "{}.bak",
        path.extension().and_then(|v| v.to_str()).unwrap_or("json")
    ))
}

fn servers_clone_from_file(path: &Path) -> Result<Map<String, Value>, String> {
    let doc: Value = serde_json::from_slice(&fs::read(path).map_err(|e| e.to_string())?)
        .map_err(|e| e.to_string())?;
    doc.get("mcpServers")
        .and_then(Value::as_object)
        .cloned()
        .ok_or_else(|| "backup has no mcpServers".to_owned())
}

fn write_atomic(path: &Path, bytes: &[u8]) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    let temp = path.with_extension("tmp");
    fs::write(&temp, bytes).map_err(|e| e.to_string())?;
    fs::rename(temp, path).map_err(|e| e.to_string())
}
