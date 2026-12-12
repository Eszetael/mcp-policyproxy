use crate::{
    config::ServerConfig,
    transport::http::HttpTransport,
    transport::stdio::{self, sanitize_stdout_line},
};
use serde_json::Value;
use std::{collections::HashMap, sync::Arc, time::Duration};
use tokio::{
    io::{AsyncWriteExt, BufReader},
    process::{Child, ChildStdin, ChildStdout},
    sync::Mutex,
};

struct StdioProcess {
    child: Child,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
}

impl Drop for StdioProcess {
    fn drop(&mut self) {
        #[cfg(unix)]
        if self.child.try_wait().ok().flatten().is_none()
            && let Some(pid) = self.child.id()
        {
            let _ = nix::sys::signal::killpg(
                nix::unistd::Pid::from_raw(pid as i32),
                nix::sys::signal::Signal::SIGKILL,
            );
        }
    }
}

#[derive(Default)]
pub struct UpstreamManager {
    stdio: Mutex<HashMap<String, Arc<Mutex<StdioProcess>>>>,
    http: Mutex<HashMap<String, Arc<Mutex<HttpTransport>>>>,
    http_protocol: Mutex<HashMap<String, String>>,
    http_breakers: Mutex<HashMap<String, crate::bridge::CircuitBreaker>>,
}

impl UpstreamManager {
    pub async fn call(
        &self,
        server: &str,
        config: &ServerConfig,
        method: &str,
        params: Value,
        id: Value,
    ) -> Result<Value, String> {
        if config.transport == "http" {
            return self.call_http(server, config, method, params, id).await;
        }
        if config.transport != "stdio" {
            return Err("unsupported upstream transport".into());
        }
        let connection = {
            let mut processes = self.stdio.lock().await;
            if let Some(process) = processes.get(server) {
                Arc::clone(process)
            } else {
                let process = Self::spawn(server, config).await?;
                let process = Arc::new(Mutex::new(process));
                processes.insert(server.to_owned(), Arc::clone(&process));
                process
            }
        };
        let mut process = connection.lock().await;
        if process
            .child
            .try_wait()
            .map_err(|e| e.to_string())?
            .is_some()
        {
            return Err(format!("upstream {server} exited"));
        }
        let request = serde_json::json!({"jsonrpc":"2.0","id":id,"method":method,"params":params});
        let mut bytes = serde_json::to_vec(&request).map_err(|e| e.to_string())?;
        bytes.push(b'\n');
        process
            .stdin
            .write_all(&bytes)
            .await
            .map_err(|e| e.to_string())?;
        process.stdin.flush().await.map_err(|e| e.to_string())?;
        loop {
            let Some(line) =
                stdio::read_bounded_line(&mut process.stdout, stdio::MAX_FRAME_BYTES).await?
            else {
                return Err(format!("upstream {server} closed stdout"));
            };
            if let Some(response) = sanitize_stdout_line(server, &line)
                && response.get("id") == Some(&request["id"])
            {
                return Ok(response);
            }
        }
    }

    async fn spawn(server: &str, config: &ServerConfig) -> Result<StdioProcess, String> {
        let (program, args) = config
            .cmd
            .split_first()
            .ok_or("stdio server has no command")?;
        let mut command = tokio::process::Command::new(program);
        command
            .args(args)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped());
        let env_file = config
            .env_file
            .as_ref()
            .map(|path| expand_home(path))
            .map(std::fs::read_to_string)
            .transpose()
            .map_err(|e| format!("read server env_file: {e}"))?;
        let file_vars: HashMap<String, String> = match env_file {
            Some(contents) => serde_json::from_str::<HashMap<String, String>>(&contents)
                .map_err(|e| format!("parse env_file JSON: {e}"))?,
            None => HashMap::new(),
        };
        for (key, value) in &config.env {
            command.env(key, resolve_env(value, &file_vars)?);
        }
        for (key, value) in &file_vars {
            if !config.env.contains_key(key) {
                command.env(key, value);
            }
        }
        if let Some(cwd) = &config.cwd {
            command.current_dir(cwd);
        }
        stdio::process_group(&mut command);
        let mut child = command
            .spawn()
            .map_err(|e| format!("spawn {server}: {e}"))?;
        let stdin = child.stdin.take().ok_or("missing child stdin")?;
        let stdout = child.stdout.take().ok_or("missing child stdout")?;
        if let Some(stderr) = child.stderr.take() {
            tokio::spawn(stdio::drain_stderr(server.to_owned(), stderr));
        }
        let mut process = StdioProcess {
            child,
            stdin,
            stdout: BufReader::new(stdout),
        };
        let initialize = serde_json::json!({
            "jsonrpc":"2.0","id":"mcp-policyproxy-init","method":"initialize",
            "params":{"protocolVersion":crate::bridge::PROTOCOL_2025,"capabilities":{},"clientInfo":{"name":"mcp-policyproxy","version":env!("CARGO_PKG_VERSION")}}
        });
        let mut bytes = serde_json::to_vec(&initialize).map_err(|e| e.to_string())?;
        bytes.push(b'\n');
        process
            .stdin
            .write_all(&bytes)
            .await
            .map_err(|e| e.to_string())?;
        process.stdin.flush().await.map_err(|e| e.to_string())?;
        loop {
            let Some(line) =
                stdio::read_bounded_line(&mut process.stdout, stdio::MAX_FRAME_BYTES).await?
            else {
                return Err(format!("upstream {server} closed during initialize"));
            };
            if let Some(response) = sanitize_stdout_line(server, &line)
                && response.get("id") == Some(&initialize["id"])
            {
                break;
            }
        }
        let notification = b"{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}\n";
        process
            .stdin
            .write_all(notification)
            .await
            .map_err(|e| e.to_string())?;
        process.stdin.flush().await.map_err(|e| e.to_string())?;
        Ok(process)
    }

    async fn call_http(
        &self,
        server: &str,
        config: &ServerConfig,
        method: &str,
        mut params: Value,
        id: Value,
    ) -> Result<Value, String> {
        let transport = {
            let mut transports = self.http.lock().await;
            if let Some(transport) = transports.get(server) {
                Arc::clone(transport)
            } else {
                let url = config.url.clone().ok_or("HTTP server missing URL")?;
                let file_vars = load_env_file(config)?;
                let mut headers = reqwest::header::HeaderMap::new();
                for (key, value) in &config.headers {
                    let name = reqwest::header::HeaderName::from_bytes(key.as_bytes())
                        .map_err(|e| format!("invalid HTTP header name: {e}"))?;
                    let value = resolve_env(value, &file_vars)?;
                    let value = reqwest::header::HeaderValue::from_str(&value)
                        .map_err(|e| format!("invalid HTTP header value: {e}"))?;
                    headers.insert(name, value);
                }
                let transport = Arc::new(Mutex::new(HttpTransport::new(url, headers)?));
                transports.insert(server.to_owned(), Arc::clone(&transport));
                transport
            }
        };

        let breaker_permitted = {
            let mut breakers = self.http_breakers.lock().await;
            breakers
                .entry(server.to_owned())
                .or_insert_with(|| crate::bridge::CircuitBreaker::new(3, Duration::from_secs(30)))
                .permit()
        };
        if !breaker_permitted {
            return Err("HTTP circuit breaker is open".into());
        }

        let protocol = {
            let mut protocols = self.http_protocol.lock().await;
            if let Some(protocol) = protocols.get(server) {
                protocol.clone()
            } else {
                let mut client = transport.lock().await;
                let explicit_2026 = config.protocol == crate::bridge::PROTOCOL_2026;
                let discovery = serde_json::json!({
                    "jsonrpc":"2.0","id":"policyproxy-discover",
                    "method":"server/discover","params":{}
                });
                let initialize = serde_json::json!({
                    "jsonrpc":"2.0","id":"policyproxy-init","method":"initialize",
                    "params":{"protocolVersion":crate::bridge::PROTOCOL_2025,"capabilities":{},"clientInfo":{"name":"mcp-policyproxy","version":env!("CARGO_PKG_VERSION")}}
                });
                let discovered = if explicit_2026 {
                    client
                        .post_with_headers(
                            &discovery,
                            Duration::from_secs(5),
                            crate::bridge::PROTOCOL_2026,
                            reqwest::header::HeaderMap::new(),
                        )
                        .await
                } else {
                    client.post(&initialize, Duration::from_secs(5)).await
                };
                let selected = match discovered {
                    Ok(messages)
                        if explicit_2026 || messages.iter().any(|m| m.get("error").is_some()) =>
                    {
                        let info = if explicit_2026 {
                            Ok(messages)
                        } else {
                            client
                                .post_with_headers(
                                    &discovery,
                                    Duration::from_secs(5),
                                    crate::bridge::PROTOCOL_2026,
                                    reqwest::header::HeaderMap::new(),
                                )
                                .await
                        };
                        let info = info?;
                        let result = info
                            .iter()
                            .find(|m| m.get("result").is_some())
                            .cloned()
                            .ok_or("server/discover returned no result")?;
                        let synthesized = crate::bridge::synthesized_initialize(&result["result"]);
                        tracing::debug!(server, result = %synthesized, "bridged 2026 server discovery");
                        crate::bridge::PROTOCOL_2026.to_owned()
                    }
                    Ok(_) => crate::bridge::PROTOCOL_2025.to_owned(),
                    Err(error) if !explicit_2026 => {
                        let messages = client
                            .post_with_headers(
                                &discovery,
                                Duration::from_secs(5),
                                crate::bridge::PROTOCOL_2026,
                                reqwest::header::HeaderMap::new(),
                            )
                            .await
                            .map_err(|_| error)?;
                        if !messages.iter().any(|m| m.get("result").is_some()) {
                            return Err("server/discover returned no result".into());
                        }
                        crate::bridge::PROTOCOL_2026.to_owned()
                    }
                    Err(error) => return Err(error),
                };
                if selected == crate::bridge::PROTOCOL_2025 {
                    let initialized =
                        serde_json::json!({"jsonrpc":"2.0","method":"notifications/initialized"});
                    let _ = client.post(&initialized, Duration::from_secs(5)).await;
                }
                protocols.insert(server.to_owned(), selected.clone());
                selected
            }
        };
        if protocol == crate::bridge::PROTOCOL_2026 {
            if method == "notifications/initialized" {
                return Ok(serde_json::json!({"jsonrpc":"2.0","result":{}}));
            }
            if let Some(object) = params.as_object_mut() {
                let meta = object
                    .entry("_meta")
                    .or_insert_with(|| serde_json::json!({}));
                if !meta.is_object() {
                    *meta = serde_json::json!({});
                }
                meta["protocolVersion"] = Value::String(crate::bridge::PROTOCOL_2026.into());
            }
        }
        let mut message =
            serde_json::json!({"jsonrpc":"2.0","id":id,"method":method,"params":params});
        let mut extra_headers = reqwest::header::HeaderMap::new();
        if protocol == crate::bridge::PROTOCOL_2026 {
            extra_headers.insert(
                "Mcp-Method",
                reqwest::header::HeaderValue::from_str(method).map_err(|e| e.to_string())?,
            );
            if method == "tools/call"
                && let Some(name) = message
                    .pointer("/params/name")
                    .and_then(Value::as_str)
                    .map(str::to_owned)
            {
                let local = crate::protocol::split_exposed_name(&name)
                    .map(|(_, tool)| tool.to_owned())
                    .unwrap_or(name);
                message["params"]["name"] = Value::String(local.clone());
                extra_headers.insert(
                    "Mcp-Name",
                    reqwest::header::HeaderValue::from_str(&local).map_err(|e| e.to_string())?,
                );
            }
        }
        let timeout = if method == "tools/call" {
            Duration::from_secs(15)
        } else {
            Duration::from_secs(5)
        };
        let result = transport
            .lock()
            .await
            .post_with_headers(&message, timeout, &protocol, extra_headers)
            .await
            .and_then(|messages| {
                messages
                    .into_iter()
                    .find(|m| m.get("id") == Some(&message["id"]))
                    .ok_or_else(|| {
                        "HTTP upstream returned no matching JSON-RPC response".to_owned()
                    })
            });
        let mut breakers = self.http_breakers.lock().await;
        let breaker = breakers
            .entry(server.to_owned())
            .or_insert_with(|| crate::bridge::CircuitBreaker::new(3, Duration::from_secs(30)));
        if result.is_ok() {
            breaker.success();
        } else if breaker_permitted {
            breaker.transport_failure();
        }
        result
    }
}

fn resolve_env(value: &str, file_vars: &HashMap<String, String>) -> Result<String, String> {
    let mut resolved = String::new();
    let mut rest = value;
    while let Some(start) = rest.find("${") {
        resolved.push_str(&rest[..start]);
        let suffix = &rest[start + 2..];
        let end = suffix
            .find('}')
            .ok_or("unterminated environment variable reference")?;
        let name = &suffix[..end];
        let value = file_vars
            .get(name)
            .cloned()
            .or_else(|| std::env::var(name).ok())
            .ok_or_else(|| format!("unresolved environment variable {name}"))?;
        resolved.push_str(&value);
        rest = &suffix[end + 1..];
    }
    resolved.push_str(rest);
    Ok(resolved)
}

fn expand_home(path: &std::path::Path) -> std::path::PathBuf {
    let text = path.to_string_lossy();
    if let Some(rest) = text.strip_prefix("~/")
        && let Some(home) = std::env::var_os("HOME")
    {
        return std::path::PathBuf::from(home).join(rest);
    }
    path.to_owned()
}

fn load_env_file(config: &ServerConfig) -> Result<HashMap<String, String>, String> {
    let Some(path) = config.env_file.as_ref() else {
        return Ok(HashMap::new());
    };
    let contents = std::fs::read_to_string(expand_home(path))
        .map_err(|e| format!("read server env_file: {e}"))?;
    serde_json::from_str(&contents).map_err(|e| format!("parse env_file JSON: {e}"))
}
