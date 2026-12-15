use crate::{
    config::ServerConfig,
    transport::http::HttpTransport,
    transport::stdio::{self, sanitize_stdout_line},
};
use serde_json::Value;
use std::{
    collections::HashMap,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};
use tokio::{
    io::{AsyncWriteExt, BufReader},
    process::{Child, ChildStdin, ChildStdout},
    sync::Mutex,
};

struct StdioProcess {
    child: Child,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
    initialize_result: Value,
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

pub struct UpstreamManager {
    stdio: Mutex<HashMap<String, Arc<Mutex<StdioProcess>>>>,
    http: Mutex<HashMap<String, Arc<Mutex<HttpTransport>>>>,
    http_protocol: Mutex<HashMap<String, String>>,
    http_breakers: Mutex<HashMap<String, crate::bridge::CircuitBreaker>>,
    stdio_breakers: Mutex<HashMap<String, crate::bridge::CircuitBreaker>>,
    server_instructions: Mutex<HashMap<String, Value>>,
    notifications: Mutex<Vec<(String, Value)>>,
    /// Monotonic internal JSON-RPC id counter. Client-visible ids are never
    /// placed on the wire, which prevents id collisions with server->client
    /// requests and makes response matching unambiguous.
    next_id: AtomicU64,
    list_timeout: Duration,
    call_timeout: Duration,
    breaker_failures: usize,
    breaker_cooldown: Duration,
    max_frame_bytes: usize,
}

impl Default for UpstreamManager {
    fn default() -> Self {
        Self::with_options(5_000, 15_000, 3, 30)
    }
}

impl UpstreamManager {
    pub fn with_options(
        list_timeout_ms: u64,
        call_timeout_ms: u64,
        breaker_failures: usize,
        breaker_cooldown_s: u64,
    ) -> Self {
        Self::with_durations(
            Duration::from_millis(list_timeout_ms.max(1)),
            Duration::from_millis(call_timeout_ms.max(1)),
            breaker_failures,
            Duration::from_secs(breaker_cooldown_s),
        )
    }

    pub fn with_durations(
        list_timeout: Duration,
        call_timeout: Duration,
        breaker_failures: usize,
        breaker_cooldown: Duration,
    ) -> Self {
        Self {
            stdio: Mutex::new(HashMap::new()),
            http: Mutex::new(HashMap::new()),
            http_protocol: Mutex::new(HashMap::new()),
            http_breakers: Mutex::new(HashMap::new()),
            stdio_breakers: Mutex::new(HashMap::new()),
            server_instructions: Mutex::new(HashMap::new()),
            notifications: Mutex::new(Vec::new()),
            next_id: AtomicU64::new(1),
            list_timeout,
            call_timeout,
            breaker_failures: breaker_failures.max(1),
            breaker_cooldown,
            max_frame_bytes: stdio::MAX_FRAME_BYTES,
        }
    }

    pub fn set_max_frame_bytes(&mut self, max_frame_bytes: usize) {
        self.max_frame_bytes = max_frame_bytes.max(1);
    }

    pub async fn take_notifications(&self) -> Vec<(String, Value)> {
        std::mem::take(&mut *self.notifications.lock().await)
    }

    /// Send a JSON-RPC error back to a stdio upstream that issued a
    /// server-to-client request. Denying is fail-closed and keeps the
    /// upstream from waiting forever on a reply it will never receive.
    pub async fn deny_request(&self, server: &str, id: Value, code: i64, message: &str) {
        let response = serde_json::json!({
            "jsonrpc":"2.0","id":id,
            "error":{"code":code,"message":message}
        });
        let process = self.stdio.lock().await.get(server).cloned();
        if let Some(process) = process {
            let mut process = process.lock().await;
            if let Ok(mut bytes) = serde_json::to_vec(&response) {
                bytes.push(b'\n');
                let _ = process.stdin.write_all(&bytes).await;
                let _ = process.stdin.flush().await;
            }
        }
    }

    /// Terminate every stdio child process group and reap it. Called on
    /// proxy shutdown so no zombie children are left behind.
    pub async fn shutdown(&self) {
        let processes = {
            let mut map = self.stdio.lock().await;
            std::mem::take(&mut *map)
        };
        for (_, process) in processes {
            let mut process = process.lock().await;
            terminate(&mut process).await;
        }
    }

    pub async fn instructions(&self, server: &str) -> Option<Value> {
        self.server_instructions.lock().await.get(server).cloned()
    }

    fn internal_id(&self) -> Value {
        Value::from(self.next_id.fetch_add(1, Ordering::Relaxed))
    }

    pub async fn call(
        &self,
        server: &str,
        config: &ServerConfig,
        method: &str,
        params: Value,
        id: Value,
    ) -> Result<Value, String> {
        self.call_with_upstream_id(server, config, method, params, id)
            .await
            .map(|(response, _upstream_id)| response)
    }

    /// Like `call`, also returning the internal JSON-RPC id that was put on
    /// the wire towards the upstream (for audit v2 `upstream_request_id`).
    pub async fn call_with_upstream_id(
        &self,
        server: &str,
        config: &ServerConfig,
        method: &str,
        params: Value,
        id: Value,
    ) -> Result<(Value, String), String> {
        let upstream_id = self.internal_id();
        if config.transport == "http" {
            let value = self
                .call_http(server, config, method, params, id, upstream_id.clone())
                .await?;
            return Ok((value, upstream_id.to_string()));
        }
        if config.transport != "stdio" {
            return Err("unsupported upstream transport".into());
        }
        let (permitted, half_open_probe) = {
            let mut breakers = self.stdio_breakers.lock().await;
            let breaker = breakers.entry(server.to_owned()).or_insert_with(|| {
                crate::bridge::CircuitBreaker::new(self.breaker_failures, self.breaker_cooldown)
            });
            let probe = matches!(breaker.state(), crate::bridge::CircuitState::HalfOpen);
            (breaker.permit(), probe)
        };
        if !permitted {
            return Err("stdio circuit breaker is open".into());
        }
        let timeout = if method == "tools/call" {
            self.call_timeout
        } else {
            self.list_timeout
        };
        let outcome = tokio::time::timeout(
            timeout,
            self.call_stdio(server, config, method, params, id, upstream_id.clone()),
        )
        .await;
        let result = match outcome {
            Ok(Ok(value)) => Ok((value, upstream_id.to_string())),
            Ok(Err(error)) => {
                // A crashed or closed child must be evicted so the next call
                // can respawn it instead of being permanently stuck.
                self.evict_stdio(server).await;
                Err(error)
            }
            Err(_) => {
                self.evict_stdio(server).await;
                Err(format!("upstream {server} timed out after {timeout:?}"))
            }
        };
        let mut breakers = self.stdio_breakers.lock().await;
        let breaker = breakers.entry(server.to_owned()).or_insert_with(|| {
            crate::bridge::CircuitBreaker::new(self.breaker_failures, self.breaker_cooldown)
        });
        // Only a successful tool call proves the transport healthy again.
        // `tools/list`/`prompts/list` refreshes must not silently reset the
        // failure streak after a crashing call.
        match &result {
            Ok(_) if method == "tools/call" || half_open_probe => breaker.success(),
            Ok(_) => {}
            Err(_) => breaker.transport_failure(),
        }
        result
    }

    /// Fetch every page of a paginated MCP list method. MCP servers expose
    /// `nextCursor` on `tools/list`, `prompts/list`, `resources/list` and
    /// `resources/templates/list`; page 2+ must not disappear behind a
    /// lockfile that only pinned page 1.
    pub async fn list_all(
        &self,
        server: &str,
        config: &ServerConfig,
        method: &str,
        result_key: &str,
    ) -> Result<Vec<Value>, String> {
        const MAX_PAGES: usize = 100;
        let mut items = Vec::new();
        let mut cursor: Option<String> = None;
        for _ in 0..MAX_PAGES {
            let params = cursor
                .as_ref()
                .map(|cursor| serde_json::json!({"cursor":cursor}))
                .unwrap_or_else(|| serde_json::json!({}));
            let response = self
                .call(server, config, method, params, Value::Null)
                .await?;
            if let Some(error) = response.get("error") {
                return Err(format!(
                    "upstream {server} {method} error {}: {}",
                    error.get("code").and_then(Value::as_i64).unwrap_or(0),
                    error
                        .get("message")
                        .and_then(Value::as_str)
                        .unwrap_or("unknown error")
                ));
            }
            let result = response
                .get("result")
                .ok_or_else(|| format!("upstream {server} {method} returned no result"))?;
            if let Some(page) = result.get(result_key).and_then(Value::as_array) {
                items.extend(page.iter().cloned());
            }
            cursor = result
                .get("nextCursor")
                .and_then(Value::as_str)
                .filter(|cursor| !cursor.is_empty())
                .map(str::to_owned);
            if cursor.is_none() {
                return Ok(items);
            }
        }
        Err(format!(
            "upstream {server} {method} pagination exceeded {MAX_PAGES} pages"
        ))
    }

    async fn evict_stdio(&self, server: &str) {
        // Dropping the process kills (and reaps) it on a background drop of
        // the Arc once any in-flight reference is gone.
        let process = self.stdio.lock().await.remove(server);
        if let Some(process) = process {
            let mut process = process.lock().await;
            terminate(&mut process).await;
        }
    }

    async fn call_stdio(
        &self,
        server: &str,
        config: &ServerConfig,
        method: &str,
        params: Value,
        id: Value,
        internal_id: Value,
    ) -> Result<Value, String> {
        let connection = {
            let existing = self.stdio.lock().await.get(server).cloned();
            match existing {
                Some(process) => process,
                None => {
                    let process = self.spawn(server, config).await?;
                    self.server_instructions.lock().await.insert(
                        server.to_owned(),
                        process
                            .initialize_result
                            .get("instructions")
                            .cloned()
                            .unwrap_or(Value::Null),
                    );
                    let process = Arc::new(Mutex::new(process));
                    self.stdio
                        .lock()
                        .await
                        .insert(server.to_owned(), Arc::clone(&process));
                    process
                }
            }
        };
        let request =
            serde_json::json!({"jsonrpc":"2.0","id":internal_id,"method":method,"params":params});
        let mut process = connection.lock().await;
        if process
            .child
            .try_wait()
            .map_err(|e| e.to_string())?
            .is_some()
        {
            return Err(format!("upstream {server} exited"));
        }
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
                stdio::read_bounded_line(&mut process.stdout, self.max_frame_bytes).await?
            else {
                return Err(format!("upstream {server} closed stdout"));
            };
            match sanitize_stdout_line(server, &line) {
                Some(response)
                    if response.get("id") == Some(&internal_id)
                        && response.get("method").is_none()
                        && (response.get("result").is_some()
                            || response.get("error").is_some()) =>
                {
                    let mut response = response;
                    response["id"] = id;
                    return Ok(response);
                }
                Some(message) if message.get("method").is_some() => {
                    if let Some(request_id) = message.get("id") {
                        // Server->client request: deny INLINE in the read
                        // loop. Waiting for the response to bubble up through
                        // the proxy would deadlock the single-threaded call
                        // path (we hold the process lock).
                        let method = message.get("method").and_then(Value::as_str);
                        tracing::warn!(server, method, "server-to-client request denied inline");
                        let denial = serde_json::json!({
                            "jsonrpc":"2.0","id":request_id,
                            "error":{"code":-32601,"message":"server-to-client request denied"}
                        });
                        if let Ok(mut denial) = serde_json::to_vec(&denial) {
                            denial.push(b'\n');
                            let _ = tokio::time::timeout(Duration::from_millis(250), async {
                                let _ = process.stdin.write_all(&denial).await;
                                let _ = process.stdin.flush().await;
                            })
                            .await;
                        }
                    } else {
                        self.notifications
                            .lock()
                            .await
                            .push((server.to_owned(), message));
                    }
                }
                _ => {}
            }
        }
    }

    async fn spawn(&self, server: &str, config: &ServerConfig) -> Result<StdioProcess, String> {
        let (program, args) = config
            .cmd
            .split_first()
            .ok_or("stdio server has no command")?;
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
        // `${VAR}`/`${VAR:-default}` must keep working after `wrap` moved a
        // literal value into the generated env file. Embedded references
        // expand too; unknown/malformed ones stay literal so shell scripts and
        // templates keep their own `${...}` syntax.
        let program = resolve_arg(program, &file_vars);
        let mut command = tokio::process::Command::new(&program);
        command
            .args(
                args.iter()
                    .map(|arg| resolve_arg(arg, &file_vars))
                    .collect::<Vec<_>>(),
            )
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped());
        // Never inherit the IDE/proxy environment (`ANTHROPIC_API_KEY`, cloud
        // creds, ...). Only an explicit safe allowlist plus configured env
        // reaches the child.
        command.env_clear();
        for (key, value) in std::env::vars_os() {
            let name = key.to_string_lossy();
            if safe_env_key(&name) {
                command.env(&key, &value);
            }
        }
        for (key, value) in &config.env {
            command.env(key, resolve_env(value, &file_vars)?);
        }
        // Never inject every env_file variable into every child: multiple
        // servers may share one wrap-generated secrets file, and Server A
        // must not receive Server B's credentials. Only explicitly declared
        // `config.env` entries (resolved against the file) are passed.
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
            initialize_result: Value::Null,
        };
        let outcome = tokio::time::timeout(
            self.list_timeout,
            handshake(&mut process, server, self.max_frame_bytes),
        )
        .await;
        match outcome {
            Ok(Ok(())) => Ok(process),
            Ok(Err(error)) => {
                terminate(&mut process).await;
                Err(error)
            }
            Err(_) => {
                terminate(&mut process).await;
                Err(format!("upstream {server} timed out during initialize"))
            }
        }
    }

    async fn call_http(
        &self,
        server: &str,
        config: &ServerConfig,
        method: &str,
        params: Value,
        id: Value,
        internal_id: Value,
    ) -> Result<Value, String> {
        let (permitted, half_open_probe) = {
            let mut breakers = self.http_breakers.lock().await;
            let breaker = breakers.entry(server.to_owned()).or_insert_with(|| {
                crate::bridge::CircuitBreaker::new(self.breaker_failures, self.breaker_cooldown)
            });
            let probe = matches!(breaker.state(), crate::bridge::CircuitState::HalfOpen);
            (breaker.permit(), probe)
        };
        if !permitted {
            return Err("HTTP circuit breaker is open".into());
        }
        let mut result = self
            .call_http_inner(
                server,
                config,
                method,
                params.clone(),
                id.clone(),
                internal_id.clone(),
            )
            .await;
        if result
            .as_ref()
            .is_err_and(|error| crate::transport::http::is_session_expired(error))
        {
            // The upstream restarted or expired our Mcp-Session-Id. Throw away
            // the cached protocol/session and re-initialize once, then retry
            // the original call.
            tracing::warn!(
                server,
                "HTTP session lost; re-initializing and retrying once"
            );
            self.reset_http_session(server).await;
            result = self
                .call_http_inner(server, config, method, params, id, internal_id)
                .await;
        }
        let mut breakers = self.http_breakers.lock().await;
        let breaker = breakers.entry(server.to_owned()).or_insert_with(|| {
            crate::bridge::CircuitBreaker::new(self.breaker_failures, self.breaker_cooldown)
        });
        // Only a successful tool call proves the transport healthy again.
        // 4xx responses are configuration/authentication errors, not transport
        // failures, and must neither open nor reset the breaker.
        match &result {
            Ok(_) if method == "tools/call" || half_open_probe => breaker.success(),
            Ok(_) => {}
            Err(error) if is_http_client_error(error) => {}
            Err(_) => breaker.transport_failure(),
        }
        result
    }

    async fn reset_http_session(&self, server: &str) {
        self.http_protocol.lock().await.remove(server);
        self.server_instructions.lock().await.remove(server);
        let transport = self.http.lock().await.get(server).cloned();
        if let Some(transport) = transport {
            transport.lock().await.clear_session();
        }
    }

    async fn call_http_inner(
        &self,
        server: &str,
        config: &ServerConfig,
        method: &str,
        mut params: Value,
        id: Value,
        internal_id: Value,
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
                let transport = Arc::new(Mutex::new(HttpTransport::with_limit(
                    url,
                    headers,
                    self.max_frame_bytes,
                )?));
                transports.insert(server.to_owned(), Arc::clone(&transport));
                transport
            }
        };

        // Never hold the protocol-map lock across network I/O: discovery can
        // take up to `list_timeout` and would serialize every server.
        let cached = self.http_protocol.lock().await.get(server).cloned();
        let protocol = match cached {
            Some(protocol) => protocol,
            None => {
                let mut client = transport.lock().await;
                let explicit_2026 = config.protocol == crate::bridge::PROTOCOL_2026;
                let selected = if explicit_2026 {
                    let discovery = discover_2026(&mut client, self.list_timeout).await?;
                    self.server_instructions.lock().await.insert(
                        server.to_owned(),
                        discovery
                            .get("instructions")
                            .cloned()
                            .unwrap_or(Value::Null),
                    );
                    crate::bridge::PROTOCOL_2026.to_owned()
                } else {
                    let initialize = serde_json::json!({
                        "jsonrpc":"2.0","id":"policyproxy-init","method":"initialize",
                        "params":{"protocolVersion":crate::bridge::PROTOCOL_2025,"capabilities":{},"clientInfo":{"name":"mcp-policyproxy","version":env!("CARGO_PKG_VERSION")}}
                    });
                    match client.post(&initialize, self.list_timeout).await {
                        Ok(messages) => {
                            if let Some(result) =
                                messages.iter().find(|m| m.get("result").is_some())
                            {
                                self.server_instructions.lock().await.insert(
                                    server.to_owned(),
                                    result["result"]
                                        .get("instructions")
                                        .cloned()
                                        .unwrap_or(Value::Null),
                                );
                                let initialized = serde_json::json!({"jsonrpc":"2.0","method":"notifications/initialized"});
                                let _ = client.post(&initialized, self.list_timeout).await;
                                crate::bridge::PROTOCOL_2025.to_owned()
                            } else {
                                let discovery =
                                    discover_2026(&mut client, self.list_timeout).await?;
                                self.server_instructions.lock().await.insert(
                                    server.to_owned(),
                                    discovery
                                        .get("instructions")
                                        .cloned()
                                        .unwrap_or(Value::Null),
                                );
                                crate::bridge::PROTOCOL_2026.to_owned()
                            }
                        }
                        Err(_) => {
                            let discovery = discover_2026(&mut client, self.list_timeout).await?;
                            self.server_instructions.lock().await.insert(
                                server.to_owned(),
                                discovery
                                    .get("instructions")
                                    .cloned()
                                    .unwrap_or(Value::Null),
                            );
                            crate::bridge::PROTOCOL_2026.to_owned()
                        }
                    }
                };
                drop(client);
                self.http_protocol
                    .lock()
                    .await
                    .insert(server.to_owned(), selected.clone());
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
            serde_json::json!({"jsonrpc":"2.0","id":internal_id,"method":method,"params":params});
        let mut extra_headers = reqwest::header::HeaderMap::new();
        if protocol == crate::bridge::PROTOCOL_2026 {
            extra_headers.insert(
                "Mcp-Method",
                reqwest::header::HeaderValue::from_str(method).map_err(|e| e.to_string())?,
            );
            // `Mcp-Method` is always required; `Mcp-Name` only accompanies
            // methods that address a concrete primitive. The `server__`
            // namespace is stripped before the header is written.
            let primitive_name = match method {
                "tools/call" => message
                    .pointer("/params/name")
                    .and_then(Value::as_str)
                    .map(str::to_owned)
                    .map(|raw| {
                        // The proxy normally hands upstreams the local tool
                        // name already. Strip `server__` defensively, but
                        // only when the prefix is this server's id so tool
                        // names that themselves contain `__` survive.
                        let local = match raw.split_once("__") {
                            Some((prefix, tool)) if prefix == server => tool.to_owned(),
                            _ => raw,
                        };
                        message["params"]["name"] = Value::String(local.clone());
                        local
                    }),
                "prompts/get" => message
                    .pointer("/params/name")
                    .and_then(Value::as_str)
                    .map(str::to_owned),
                "resources/read" => message
                    .pointer("/params/uri")
                    .and_then(Value::as_str)
                    .map(str::to_owned),
                _ => None,
            };
            if let Some(name) = primitive_name {
                extra_headers.insert(
                    "Mcp-Name",
                    reqwest::header::HeaderValue::from_str(&name).map_err(|e| e.to_string())?,
                );
            }
        }
        let timeout = if method == "tools/call" {
            self.call_timeout
        } else {
            self.list_timeout
        };
        let expected_id = message["id"].clone();
        let result = transport
            .lock()
            .await
            .post_with_headers(&message, timeout, &protocol, extra_headers)
            .await
            .map(|messages| {
                let mut response = None;
                let mut notifications = Vec::new();
                for message in messages {
                    let is_response = message.get("id") == Some(&expected_id)
                        && message.get("method").is_none()
                        && (message.get("result").is_some() || message.get("error").is_some());
                    if is_response {
                        response = Some(message);
                    } else if message.get("method").is_some() {
                        notifications.push(message);
                    }
                }
                (response, notifications)
            });
        let (response, notifications) = result?;
        if !notifications.is_empty() {
            self.notifications.lock().await.extend(
                notifications
                    .into_iter()
                    .map(|message| (server.to_owned(), message)),
            );
        }
        let mut response = response
            .ok_or_else(|| "HTTP upstream returned no matching JSON-RPC response".to_owned())?;
        response["id"] = id;
        Ok(response)
    }
}

fn safe_env_key(name: &str) -> bool {
    matches!(name, "PATH" | "HOME" | "USER" | "LANG" | "TMPDIR" | "TERM") || name.starts_with("LC_")
}

async fn handshake(
    process: &mut StdioProcess,
    server: &str,
    max_frame_bytes: usize,
) -> Result<(), String> {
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
        let Some(line) = stdio::read_bounded_line(&mut process.stdout, max_frame_bytes).await?
        else {
            return Err(format!("upstream {server} closed during initialize"));
        };
        if let Some(response) = sanitize_stdout_line(server, &line) {
            if response.get("id") == Some(&initialize["id"]) && response.get("method").is_none() {
                if response.get("error").is_some() {
                    return Err(format!("upstream {server} rejected initialize"));
                }
                process.initialize_result = response.get("result").cloned().unwrap_or(Value::Null);
                break;
            }
            if let Some(request_id) = response.get("id")
                && response.get("method").is_some()
            {
                let denial = serde_json::json!({
                    "jsonrpc":"2.0","id":request_id,
                    "error":{"code":-32601,"message":"server-to-client request denied"}
                });
                if let Ok(mut denial) = serde_json::to_vec(&denial) {
                    denial.push(b'\n');
                    let _ = tokio::time::timeout(Duration::from_millis(250), async {
                        let _ = process.stdin.write_all(&denial).await;
                        let _ = process.stdin.flush().await;
                    })
                    .await;
                }
            }
        }
    }
    let notification = b"{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}\n";
    process
        .stdin
        .write_all(notification)
        .await
        .map_err(|e| e.to_string())?;
    process.stdin.flush().await.map_err(|e| e.to_string())?;
    Ok(())
}

async fn terminate(process: &mut StdioProcess) {
    #[cfg(unix)]
    if let Some(pid) = process.child.id() {
        let _ = nix::sys::signal::killpg(
            nix::unistd::Pid::from_raw(pid as i32),
            nix::sys::signal::Signal::SIGKILL,
        );
    }
    #[cfg(not(unix))]
    {
        let _ = process.child.kill().await;
    }
    let _ = tokio::time::timeout(Duration::from_secs(2), process.child.wait()).await;
}

async fn discover_2026(client: &mut HttpTransport, timeout: Duration) -> Result<Value, String> {
    let message = serde_json::json!({
        "jsonrpc":"2.0","id":"policyproxy-discover",
        "method":"server/discover","params":{}
    });
    let mut headers = reqwest::header::HeaderMap::new();
    headers.insert(
        "Mcp-Method",
        reqwest::header::HeaderValue::from_static("server/discover"),
    );
    let responses = client
        .post_with_headers(&message, timeout, crate::bridge::PROTOCOL_2026, headers)
        .await?;
    let response = responses
        .iter()
        .find(|response| response.get("id") == Some(&message["id"]))
        .ok_or("server/discover returned no matching JSON-RPC response")?;
    if response.get("error").is_some() {
        return Err("server/discover rejected".into());
    }
    Ok(crate::bridge::synthesized_initialize(
        response.get("result").unwrap_or(&Value::Null),
    ))
}

fn is_http_client_error(error: &str) -> bool {
    error.starts_with("upstream HTTP 4")
}

/// Expand `${NAME}`, `${env:NAME}`, `${NAME:-default}` and `${NAME-default}`
/// in an env value or HTTP header. Unknown/malformed references and escaped
/// `$${...}` are left literal (Claude Code/Cursor semantics); empty values
/// remain empty. Expansion is recursive and never fails startup.
fn resolve_env(value: &str, file_vars: &HashMap<String, String>) -> Result<String, String> {
    Ok(expand_env(value, file_vars, 0))
}

/// Command arguments are expanded like `env` values, including embedded
/// `${VAR}`/`${env:VAR}`/`${VAR:-default}` references. Unknown/malformed
/// references and `$${...}` escapes stay literal, so shell/template syntax
/// that the proxy does not know still reaches the child untouched.
fn resolve_arg(arg: &str, file_vars: &HashMap<String, String>) -> String {
    expand_env(arg, file_vars, 0)
}

fn expand_env(value: &str, file_vars: &HashMap<String, String>, depth: usize) -> String {
    if depth > 8 {
        return value.to_owned();
    }
    let mut output = String::new();
    let mut index = 0usize;
    while index < value.len() {
        let rest = &value[index..];
        let Some(ch) = rest.chars().next() else {
            break;
        };
        if ch != '$' {
            output.push(ch);
            index += ch.len_utf8();
            continue;
        }
        if rest.starts_with("$${") {
            // Escape: `$${HOME}` becomes the literal `${HOME}`.
            output.push_str("${");
            index += 3;
            continue;
        }
        if rest.starts_with("$$") {
            // Preserve a literal double dollar that is not an escape.
            output.push_str("$$");
            index += 2;
            continue;
        }
        if !rest.starts_with("${") {
            output.push('$');
            index += 1;
            continue;
        }
        let Some(close) = rest[2..].find('}') else {
            // Unterminated reference: keep the remainder literal.
            output.push_str(rest);
            break;
        };
        let end = index + 2 + close;
        let expression = &value[index + 2..end];
        output.push_str(&expand_expression(expression, file_vars, depth));
        index = end + 1;
    }
    output
}

fn expand_expression(
    expression: &str,
    file_vars: &HashMap<String, String>,
    depth: usize,
) -> String {
    let (name, default) = if let Some((name, default)) = expression.split_once(":-") {
        (name, Some(default))
    } else if let Some((name, default)) = expression.split_once('-') {
        (name, Some(default))
    } else {
        (expression, None)
    };
    let name = name.trim();
    let found = if let Some(env_name) = name.strip_prefix("env:") {
        std::env::var(env_name).ok()
    } else {
        file_vars
            .get(name)
            .cloned()
            .or_else(|| std::env::var(name).ok())
    };
    match found {
        Some(found) if !found.is_empty() => expand_env(&found, file_vars, depth + 1),
        Some(_) => match default {
            Some(default) => expand_env(default, file_vars, depth + 1),
            None => String::new(),
        },
        None => match default {
            Some(default) => expand_env(default, file_vars, depth + 1),
            None => format!("${{{expression}}}"),
        },
    }
}

fn expand_home(path: &std::path::Path) -> std::path::PathBuf {
    let text = path.to_string_lossy();
    if let Some(rest) = text.strip_prefix("~/")
        && let Some(home) = std::env::var_os("HOME")
    {
        // Trim leading separators before joining: `Path::join` would replace
        // `HOME` entirely for `~//x`, so `env_file: "~//secrets.json"` must
        // mean `$HOME/secrets.json` rather than `/secrets.json`.
        let rest = rest.trim_start_matches(['/', '\\']);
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tilde_expansion_with_extra_separators_stays_under_home() {
        let Some(home) = std::env::var_os("HOME").map(std::path::PathBuf::from) else {
            return;
        };
        for variant in ["~//secrets.json", "~///secrets.json", "~/\\secrets.json"] {
            let expanded = expand_home(std::path::Path::new(variant));
            assert!(
                expanded.starts_with(&home),
                "{variant} expanded to {expanded:?}, outside {home:?}"
            );
        }
        assert_eq!(
            expand_home(std::path::Path::new("~//secrets.json")),
            home.join("secrets.json")
        );
    }

    #[test]
    fn env_expansion_resolves_file_values_recursively_and_defaults() {
        let mut vars = HashMap::new();
        vars.insert("FILE_VAR".to_string(), "file-value".to_string());
        vars.insert("NESTED".to_string(), "${FILE_VAR}-nested".to_string());
        assert_eq!(resolve_env("${FILE_VAR}", &vars).unwrap(), "file-value");
        assert_eq!(
            resolve_env("${NESTED:-fallback}", &vars).unwrap(),
            "file-value-nested"
        );
        assert_eq!(
            resolve_env("${MISSING:-fallback}", &vars).unwrap(),
            "fallback"
        );
        assert_eq!(resolve_env("plain", &vars).unwrap(), "plain");
        // Unknown values stay literal instead of failing startup.
        assert_eq!(resolve_env("${MISSING}", &vars).unwrap(), "${MISSING}");
        vars.insert("EMPTY".to_string(), String::new());
        assert_eq!(resolve_env("${EMPTY}", &vars).unwrap(), "");
        assert_eq!(
            resolve_env("${EMPTY:-fallback}", &vars).unwrap(),
            "fallback"
        );
        // Malformed literals from client configs survive untouched.
        assert_eq!(resolve_env("pa${ss", &vars).unwrap(), "pa${ss");
        assert_eq!(resolve_env("Pa${w0rd}!", &vars).unwrap(), "Pa${w0rd}!");
        // Cursor-style `${env:NAME}` and `$${...}` escaping.
        assert_eq!(
            resolve_env("${env:MISSING_ENV_VALUE:-fallback}", &vars).unwrap(),
            "fallback"
        );
        assert_eq!(resolve_env("$${HOME}", &vars).unwrap(), "${HOME}");
        assert_eq!(resolve_env("cost $$5", &vars).unwrap(), "cost $$5");
    }

    #[test]
    fn embedded_argument_references_expand_but_unknown_and_literal_values_survive() {
        let mut vars = HashMap::new();
        vars.insert("FILE_VAR".to_string(), "file-value".to_string());
        vars.insert("EMPTY".to_string(), String::new());
        assert_eq!(resolve_arg("${FILE_VAR}", &vars), "file-value");
        assert_eq!(resolve_arg("${MISSING_ARG:-fallback}", &vars), "fallback");
        assert_eq!(resolve_arg("plain", &vars), "plain");
        // Claude Code/Cursor-style embedded references expand.
        assert_eq!(resolve_arg("--x=${FILE_VAR}", &vars), "--x=file-value");
        assert_eq!(
            resolve_arg("Authorization: Bearer ${FILE_VAR}", &vars),
            "Authorization: Bearer file-value"
        );
        assert_eq!(resolve_arg("${FILE_VAR}/sub", &vars), "file-value/sub");
        assert_eq!(resolve_arg("${EMPTY}", &vars), "");
        // Unknown/malformed shell syntax is untouched.
        assert_eq!(resolve_arg("X=1; echo ${X}", &vars), "X=1; echo ${X}");
        assert_eq!(resolve_arg("pa${ss", &vars), "pa${ss");
        assert_eq!(resolve_arg("$${FILE_VAR}", &vars), "${FILE_VAR}");
    }
}
