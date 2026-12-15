use crate::{
    audit::{AuditEvent, AuditLog},
    config::{Config, ServerConfig},
    dlp::Dlp,
    lazy::{SearchTool, search_tools},
    lockfile::Lockfile,
    policy, protocol,
    session::Session,
    upstream::UpstreamManager,
};
use serde_json::{Value, json};
use std::{collections::HashMap, path::PathBuf, sync::Arc, time::Instant};
use tokio::sync::Mutex;

pub struct Proxy {
    pub config: Arc<Config>,
    pub lockfile: Arc<Lockfile>,
    pub upstreams: Arc<UpstreamManager>,
    pub session: Arc<Mutex<Session>>,
    pub dlp: Dlp,
    pub audit: AuditLog,
    /// Exact protected files and move-protected directories for self-protect.
    pub protected: policy::ProtectedPaths,
    pub client_rpc: Option<Arc<crate::client::ClientRpc>>,
    compiled: policy::CompiledPolicy,
    surface_signatures: Mutex<HashMap<String, String>>,
}

struct AuditContext {
    request_id: Option<String>,
    started: Instant,
}

impl AuditContext {
    fn new(id: &Value) -> Self {
        Self {
            request_id: crate::audit::hash_request_id(id),
            started: Instant::now(),
        }
    }

    fn duration_ms(&self) -> u64 {
        u64::try_from(self.started.elapsed().as_millis()).unwrap_or(u64::MAX)
    }
}

fn apply_audit_context(event: &mut AuditEvent, ctx: Option<&AuditContext>) {
    if let Some(ctx) = ctx {
        event.request_id = ctx.request_id.clone();
        event.duration_ms = Some(ctx.duration_ms());
    }
}

/// Only short ASCII identifiers from client/upstream input may be written to
/// `event.tool`; arbitrary method or tool names are dropped instead of being
/// echoed into the audit log.
fn safe_audit_identifier(value: &str) -> Option<&str> {
    let safe = !value.is_empty()
        && value.len() <= 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"_.-/".contains(&byte));
    safe.then_some(value)
}

fn session_labels_snapshot(session: &Session) -> Vec<String> {
    let mut labels = session.labels.iter().cloned().collect::<Vec<_>>();
    if session.secret_seen && !labels.iter().any(|label| label == "secret_seen") {
        labels.push("secret_seen".into());
    }
    labels.sort();
    labels
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ConfirmationOutcome {
    Approved,
    Declined,
    Cancelled,
    Timeout,
    Unsupported,
}

impl ConfirmationOutcome {
    fn as_str(self) -> &'static str {
        match self {
            Self::Approved => "approved",
            Self::Declined => "declined",
            Self::Cancelled => "cancelled",
            Self::Timeout => "timeout",
            Self::Unsupported => "unsupported",
        }
    }
}

struct DenialDetails<'a> {
    rule: Option<&'a str>,
    elicitation: Option<ConfirmationOutcome>,
    session_labels: Vec<String>,
}

impl<'a> DenialDetails<'a> {
    fn rule(rule: Option<&'a str>) -> Self {
        Self {
            rule,
            elicitation: None,
            session_labels: Vec::new(),
        }
    }
}

struct ConfirmationResult {
    allowed: bool,
    rule: Option<String>,
    elicitation: Option<ConfirmationOutcome>,
    session_labels: Vec<String>,
}

impl Proxy {
    pub fn new(config: Config, lockfile: Lockfile, config_path: PathBuf) -> Self {
        let base = config_path
            .parent()
            .unwrap_or_else(|| std::path::Path::new("."))
            .to_path_buf();
        let lock_path = if config.lockfile.path.is_relative() {
            base.join(&config.lockfile.path)
        } else {
            config.lockfile.path.clone()
        }
        .to_string_lossy()
        .to_string();
        let audit_path = base.join("audit.jsonl").to_string_lossy().to_string();
        let env_paths: Vec<String> = config
            .servers
            .values()
            .filter_map(|s| s.env_file.as_ref())
            .map(|p| {
                if p.is_relative() {
                    base.join(p)
                } else {
                    p.clone()
                }
                .to_string_lossy()
                .into_owned()
            })
            .collect();
        let dlp = Dlp::with_settings(
            config.dlp.max_scan_bytes,
            config.dlp.detectors.clone(),
            usize::from(config.dlp.decode_depth),
            crate::dlp::EntropySettings {
                min_len: config.dlp.entropy.min_len,
                threshold_bits: config.dlp.entropy.threshold_bits,
            },
        );
        let compiled = policy::CompiledPolicy::compile(&config).unwrap_or_else(|error| {
            tracing::error!(%error, "policy compilation failed; denying every call");
            policy::CompiledPolicy::fail_closed(&config)
        });
        let mut upstreams = UpstreamManager::with_options(
            config.defaults.list_timeout_ms,
            config.defaults.call_timeout_ms,
            config.defaults.circuit_breaker.failures,
            config.defaults.circuit_breaker.cooldown_s,
        );
        upstreams.set_max_frame_bytes(config.defaults.max_frame_bytes);
        let upstreams = Arc::new(upstreams);
        let mut raw_protected: Vec<String> =
            std::iter::once(config_path.to_string_lossy().to_string())
                .chain(std::iter::once(lock_path))
                .chain(std::iter::once(audit_path.clone()))
                .chain(env_paths)
                .collect();
        raw_protected.extend(
            config
                .protected_paths
                .iter()
                .map(|path| path.to_string_lossy().into_owned()),
        );
        raw_protected.extend(policy::default_client_protected_paths());
        for directory in policy::managed_state_directories(&base) {
            raw_protected.extend(policy::managed_peer_paths(&directory));
        }
        let registry = config
            .state_registry
            .clone()
            .or_else(policy::default_registry_path);
        if let Some(registry) = &registry {
            raw_protected.push(registry.to_string_lossy().into_owned());
            raw_protected.extend(policy::read_registry_paths(registry));
        }
        let mut protected = policy::canonical_protected_paths(&raw_protected);
        protected.bases.push(
            std::fs::canonicalize(&base)
                .unwrap_or_else(|_| base.clone())
                .to_string_lossy()
                .into_owned(),
        );
        if let Some(root) = policy::default_state_root() {
            protected.protect_root(&root);
        }
        Self {
            config: Arc::new(config),
            lockfile: Arc::new(lockfile),
            upstreams,
            session: Arc::new(Mutex::new(Session::default())),
            dlp,
            audit: AuditLog::new(audit_path.clone()),
            protected,
            client_rpc: None,
            compiled,
            surface_signatures: Mutex::new(HashMap::new()),
        }
    }

    pub async fn handle(&self, message: Value) -> Vec<Value> {
        if let Err(error) = protocol::validate_rpc(&message) {
            return vec![protocol::error_response(
                protocol::id(&message),
                -32600,
                error,
            )];
        }
        let Some(method) = protocol::method(&message) else {
            return vec![protocol::error_response(
                protocol::id(&message),
                -32600,
                "invalid request",
            )];
        };
        let id = protocol::id(&message);
        let params = message.get("params").cloned().unwrap_or_else(|| json!({}));
        let ctx = AuditContext::new(&id);
        if method == "initialize" {
            let supported = params.pointer("/capabilities/elicitation").is_some();
            self.session.lock().await.elicitation_supported = supported;
        }
        let mut previous_surfaces = self.surface_signatures.lock().await.clone();
        let mut outgoing = self
            .process_upstream_notifications(
                self.upstreams.take_notifications().await,
                &mut previous_surfaces,
            )
            .await;
        // JSON-RPC notifications never get a response. Unknown client
        // notifications are ignored instead of producing `id: null` errors.
        if method.starts_with("notifications/") {
            return outgoing;
        }
        let response = match method {
            "initialize" => Some(protocol::result_response(
                id,
                json!({
                    "protocolVersion": params.get("protocolVersion").cloned().unwrap_or(json!("2025-11-25")),
                    "capabilities":{
                        "tools":{"listChanged":true},
                        "prompts":{"listChanged":true},
                        "resources":{"listChanged":true,"subscribe":false}
                    },
                    "serverInfo":{"name":"mcp-policyproxy","version":env!("CARGO_PKG_VERSION")}
                }),
            )),
            "notifications/initialized" | "notifications/cancelled" => None,
            "ping" => Some(protocol::result_response(id, json!({}))),
            "tools/list" => Some(protocol::result_response(
                id,
                self.list_tools(false, Some(&ctx)).await,
            )),
            "tools/call" => Some(self.direct_call(id, &params, &ctx).await),
            "prompts/list" | "resources/list" | "resources/templates/list" => Some(
                protocol::result_response(id, self.list_surface(method, Some(&ctx)).await),
            ),
            "prompts/get" | "resources/read" => {
                Some(self.read_surface(id, method, &params, &ctx).await)
            }
            "sampling/createMessage" | "elicitation/create" | "roots/list" => {
                self.audit_denied(
                    Some(&ctx),
                    "method",
                    None,
                    Some(method),
                    "server-to-client request denied",
                    Some("server_to_client"),
                );
                Some(protocol::error_response(
                    id,
                    -32601,
                    "server-to-client request denied",
                ))
            }
            _ => {
                self.audit_denied(
                    Some(&ctx),
                    "method",
                    None,
                    safe_audit_identifier(method),
                    "unknown method denied",
                    Some("unknown_method"),
                );
                Some(protocol::error_response(
                    id,
                    -32601,
                    "unknown method denied",
                ))
            }
        };
        if let Some(response) = response {
            outgoing.push(response);
        }
        outgoing.extend(
            self.process_upstream_notifications(
                self.upstreams.take_notifications().await,
                &mut previous_surfaces,
            )
            .await,
        );
        outgoing
    }

    fn audit_denied(
        &self,
        ctx: Option<&AuditContext>,
        action: &str,
        server: Option<&str>,
        tool: Option<&str>,
        detail: &str,
        rule: Option<&str>,
    ) {
        self.audit_denied_with(ctx, action, server, tool, detail, DenialDetails::rule(rule));
    }

    fn audit_denied_with(
        &self,
        ctx: Option<&AuditContext>,
        action: &str,
        server: Option<&str>,
        tool: Option<&str>,
        detail: &str,
        details: DenialDetails<'_>,
    ) {
        let mut event = AuditEvent::new(action, "denied");
        event.server = server.map(str::to_owned);
        event.tool = tool.map(str::to_owned);
        event.detail = Some(detail.into());
        event.rule = details.rule.map(str::to_owned);
        event.elicitation = details
            .elicitation
            .map(|outcome| outcome.as_str().to_owned());
        event.session_labels = details.session_labels;
        apply_audit_context(&mut event, ctx);
        let _ = self.audit.append(event);
    }

    async fn list_tools(&self, internal: bool, ctx: Option<&AuditContext>) -> Value {
        let mut tools: Vec<Value> = Vec::new();
        for (server, config) in &self.config.servers {
            let catalog = match self
                .upstreams
                .list_all(server, config, "tools/list", "tools")
                .await
            {
                Ok(tools) => tools,
                Err(error) => {
                    tracing::warn!(server, error = %error, "tools/list failed closed");
                    continue;
                }
            };
            if !self.instructions_match(server).await {
                tracing::warn!(server, "server quarantined by instructions lock mismatch");
                self.audit_denied(
                    ctx,
                    "quarantine",
                    Some(server),
                    None,
                    "instructions lock mismatch",
                    Some("lockfile:quarantine"),
                );
                continue;
            }
            for tool in &catalog {
                let Some(name) = tool.get("name").and_then(Value::as_str) else {
                    continue;
                };
                if !protocol::valid_tool_name(name) {
                    self.audit_denied(
                        ctx,
                        "quarantine",
                        Some(server),
                        safe_audit_identifier(name),
                        "reserved tool name",
                        Some("policy:reserved_tool_name"),
                    );
                    continue;
                }
                let Ok(()) = self.lockfile.verify_tool(server, tool) else {
                    tracing::warn!(server, tool = name, "tool quarantined by lockfile");
                    self.audit_denied(
                        ctx,
                        "quarantine",
                        Some(server),
                        Some(name),
                        "tool missing or changed in enforced lockfile",
                        Some("lockfile:quarantine"),
                    );
                    continue;
                };
                let read_only = self.lockfile.tool_is_read_only(server, name);
                if !self
                    .compiled
                    .server(server)
                    .is_some_and(|compiled| compiled.allowed(name, read_only))
                {
                    continue;
                }
                // Forward only the fields covered by the lockfile. Anything
                // not pinned (icons, execution, unknown extras) is stripped.
                let mut exposed = crate::lockfile::covered_tool(tool);
                if let Some(obj) = exposed.as_object_mut() {
                    obj.insert(
                        "name".into(),
                        Value::String(protocol::exposed_name(server, name)),
                    );
                }
                tools.push(exposed);
            }
        }
        let active = match self.config.lazy_loading.mode.as_str() {
            "always" => true,
            "off" => false,
            _ => tools.len() > self.config.lazy_loading.threshold_tools,
        };
        let context_saved_tokens =
            if active {
                tools
                    .iter()
                    .filter(|tool| {
                        !self.config.lazy_loading.pin_tools.iter().any(|pin| {
                            tool["name"] == protocol::exposed_name(&pin.server, &pin.tool)
                        })
                    })
                    .map(|tool| serde_json::to_vec(tool).map_or(0, |bytes| bytes.len() / 4))
                    .sum()
            } else {
                0
            };
        let exposed = if active {
            let pinned = self
                .config
                .lazy_loading
                .pin_tools
                .iter()
                .filter_map(|pin| {
                    tools
                        .iter()
                        .find(|t| t["name"] == protocol::exposed_name(&pin.server, &pin.tool))
                        .cloned()
                })
                .collect::<Vec<_>>();
            let summary = self
                .config
                .servers
                .keys()
                .map(|server| {
                    let prefix = format!("{server}__");
                    let count = tools
                        .iter()
                        .filter(|tool| {
                            tool["name"]
                                .as_str()
                                .is_some_and(|name| name.starts_with(&prefix))
                        })
                        .count();
                    format!("{server} ({count} tools)")
                })
                .collect::<Vec<_>>()
                .join(", ");
            let meta_tools = vec![
                json!({"name":"policyproxy_find_tool","description":format!("Find verified tools. Connected servers: {summary}"),"inputSchema":{"type":"object","properties":{"query":{"type":"string"},"limit":{"type":"integer"}},"required":["query"]}}),
                json!({"name":"policyproxy_call_tool","description":"Call a verified tool by structured server/tool identity.","inputSchema":{"type":"object","properties":{"server":{"type":"string"},"tool":{"type":"string"},"arguments":{"type":"object"}},"required":["server","tool","arguments"]}}),
            ];
            let meta_overhead = meta_tools
                .iter()
                .map(|tool| serde_json::to_vec(tool).map_or(0, |bytes| bytes.len() / 4))
                .sum::<usize>();
            let mut result = pinned;
            result.extend(meta_tools);
            let exposed = json!({"tools":result});
            if !internal {
                let mut event = AuditEvent::new("tools/list", "allowed");
                event.context_saved_tokens = context_saved_tokens;
                event.overhead_tokens = meta_overhead;
                apply_audit_context(&mut event, ctx);
                let _ = self.audit.append(event);
            }
            let _ = self.set_surface_signature("tools/list", &exposed).await;
            return exposed;
        } else {
            json!({"tools":tools})
        };
        if !internal {
            let mut event = AuditEvent::new("tools/list", "allowed");
            apply_audit_context(&mut event, ctx);
            let _ = self.audit.append(event);
        }
        let _ = self.set_surface_signature("tools/list", &exposed).await;
        exposed
    }

    async fn instructions_match(&self, server: &str) -> bool {
        let Some(instructions) = self.upstreams.instructions(server).await else {
            return false;
        };
        self.lockfile
            .verify_surface(server, "instructions", &instructions)
    }

    /// Fetch all pages of a metadata surface and verify the merged result
    /// against the lockfile. Returns `None` when the server is unavailable,
    /// its instructions drifted, or the surface is not the pinned one.
    async fn verified_surface_items(
        &self,
        server: &str,
        config: &ServerConfig,
        method: &str,
        result_key: &str,
        ctx: Option<&AuditContext>,
    ) -> Option<Vec<Value>> {
        let items = match self
            .upstreams
            .list_all(server, config, method, result_key)
            .await
        {
            Ok(items) => items,
            Err(error) if error.contains("-32601") || error.contains("Method not found") => {
                // Server does not implement this optional surface.
                return None;
            }
            Err(error) => {
                tracing::warn!(server, method, error = %error, "metadata list failed closed");
                return None;
            }
        };
        if !self.instructions_match(server).await {
            return None;
        }
        if !self
            .lockfile
            .verify_surface(server, method, &json!({result_key: items}))
        {
            tracing::warn!(server, method, "metadata surface quarantined by lockfile");
            self.audit_denied(
                ctx,
                "quarantine",
                Some(server),
                None,
                &format!("{method} surface changed"),
                Some("lockfile:quarantine"),
            );
            return None;
        }
        Some(items)
    }

    async fn set_surface_signature(&self, surface: &str, value: &Value) -> Option<String> {
        let signature = crate::lockfile::hash_value(value).unwrap_or_default();
        self.surface_signatures
            .lock()
            .await
            .insert(surface.to_owned(), signature)
    }

    async fn surface_signature(&self, surface: &str) -> Option<String> {
        self.surface_signatures.lock().await.get(surface).cloned()
    }

    async fn list_surface(&self, method: &str, ctx: Option<&AuditContext>) -> Value {
        let (key, result_key) = match method {
            "prompts/list" => ("prompts/list", "prompts"),
            "resources/list" => ("resources/list", "resources"),
            "resources/templates/list" => ("resources/templates/list", "resourceTemplates"),
            _ => return json!({}),
        };
        let mut values = Vec::new();
        for (server, config) in &self.config.servers {
            let Some(items) = self
                .verified_surface_items(server, config, method, result_key, ctx)
                .await
            else {
                continue;
            };
            values.extend(items);
        }
        let exposed = json!({result_key: values});
        let _ = self.set_surface_signature(key, &exposed).await;
        exposed
    }

    /// Outbound pre-call guard shared by `tools/call`, `prompts/get` and
    /// `resources/read`: DLP transform/block, known-fingerprint check,
    /// self-protect on the *final* bytes and the taint deny check.
    async fn outbound_guard(
        &self,
        id: &Value,
        server: &str,
        tool: &str,
        params: &Value,
        schema: Option<&Value>,
        ctx: &AuditContext,
    ) -> Result<(Value, usize), Value> {
        let outbound = self
            .dlp
            .scan(params, self.config.dlp.outbound_mode == "redact");
        if outbound.oversized {
            let labels = {
                let mut session = self.session.lock().await;
                session.secret_seen = true;
                session.add_labels(self.config.labels_for(server));
                session_labels_snapshot(&session)
            };
            self.audit_denied_with(
                Some(ctx),
                "call",
                Some(server),
                Some(tool),
                "arguments exceed DLP scan limit",
                DenialDetails {
                    rule: Some("dlp:limit"),
                    elicitation: None,
                    session_labels: labels,
                },
            );
            return Err(protocol::error_response(
                id.clone(),
                -32001,
                "arguments exceed DLP scan limit",
            ));
        }
        if self.config.dlp.outbound_mode == "block"
            && (outbound.detections > 0 || !outbound.fingerprints.is_empty())
        {
            let detector = outbound
                .detectors
                .first()
                .map(String::as_str)
                .unwrap_or("unknown");
            self.audit_denied(
                Some(ctx),
                "call",
                Some(server),
                Some(tool),
                "secret detected in outbound arguments",
                Some(&format!("dlp:block:{detector}")),
            );
            return Err(protocol::error_response(
                id.clone(),
                -32001,
                "secret detected in outbound arguments",
            ));
        }
        // Fingerprints were already computed by the outbound DLP scan above;
        // compare them without holding the session lock during any decoding.
        let known_secret = {
            let session = self.session.lock().await;
            outbound
                .fingerprints
                .iter()
                .any(|fingerprint| session.secret_fingerprints.contains(fingerprint))
        };
        if known_secret {
            self.audit_denied(
                Some(ctx),
                "call",
                Some(server),
                Some(tool),
                "previously observed secret cannot be sent outbound",
                Some("dlp:fingerprint"),
            );
            return Err(protocol::error_response(
                id.clone(),
                -32001,
                "previously observed secret cannot be sent outbound",
            ));
        }
        let final_params = outbound.value;
        // Check exactly the bytes that will be forwarded, after any DLP
        // normalization/redaction (prevents check-then-transform bypasses).
        // Relative paths are resolved against the upstream server's cwd/roots
        // as well as the proxy's, so a different working directory cannot
        // bypass the tripwire.
        let server_bases = self
            .config
            .servers
            .get(server)
            .map(policy::server_path_bases)
            .unwrap_or_default();
        if policy::self_protect_with_bases_and_schema(
            &final_params,
            &self.protected,
            tool,
            &server_bases,
            schema,
        ) {
            self.audit_denied(
                Some(ctx),
                "call",
                Some(server),
                Some(tool),
                "self-protect path reference denied",
                Some("self_protect"),
            );
            return Err(protocol::error_response(
                id.clone(),
                -32001,
                "self-protect path reference denied",
            ));
        }
        let (decision, labels_snapshot) = {
            let session = self.session.lock().await;
            let decision = self.compiled.taint().deny_decision(
                &session,
                &self.config.labels_for(server),
                server,
                tool,
            );
            let labels = session_labels_snapshot(&session);
            (decision, labels)
        };
        if let Some(decision) = decision {
            let elicitation = decision
                .confirm_unsupported
                .then_some(ConfirmationOutcome::Unsupported);
            self.audit_denied_with(
                Some(ctx),
                "call",
                Some(server),
                Some(tool),
                "tool denied by taint policy",
                DenialDetails {
                    rule: Some(decision.rule.as_str()),
                    elicitation,
                    session_labels: labels_snapshot,
                },
            );
            return Err(protocol::error_response(
                id.clone(),
                -32001,
                "tool denied by taint policy",
            ));
        }
        Ok((final_params, outbound.redactions))
    }

    async fn read_surface(
        &self,
        id: Value,
        method: &str,
        params: &Value,
        ctx: &AuditContext,
    ) -> Value {
        let name_field = if method == "prompts/get" {
            "name"
        } else {
            "uri"
        };
        let Some(name) = params.get(name_field).and_then(Value::as_str) else {
            return protocol::error_response(id, -32602, "surface identifier required");
        };
        for (server, config) in &self.config.servers {
            let found = if method == "prompts/get" {
                self.verified_surface_items(server, config, "prompts/list", "prompts", Some(ctx))
                    .await
                    .is_some_and(|items| {
                        items
                            .iter()
                            .any(|item| item.get("name").and_then(Value::as_str) == Some(name))
                    })
            } else {
                // A concrete URI may be served either by a listed resource or
                // by one of the pinned resource templates.
                let exact = self
                    .verified_surface_items(
                        server,
                        config,
                        "resources/list",
                        "resources",
                        Some(ctx),
                    )
                    .await
                    .is_some_and(|items| {
                        items
                            .iter()
                            .any(|item| item.get("uri").and_then(Value::as_str) == Some(name))
                    });
                exact
                    || self
                        .verified_surface_items(
                            server,
                            config,
                            "resources/templates/list",
                            "resourceTemplates",
                            Some(ctx),
                        )
                        .await
                        .is_some_and(|items| {
                            items.iter().any(|item| {
                                item.get("uriTemplate").and_then(Value::as_str).is_some_and(
                                    |template| crate::bridge::uri_template_matches(template, name),
                                )
                            })
                        })
            };
            if !found {
                continue;
            }
            // File-backed resources are another path into the filesystem:
            // apply the same path policy as tools (deny_tools that deny read
            // tools plus every arg_constraint) after URI normalization.
            if method == "resources/read" && policy::is_file_uri(name) {
                let Some(path) = policy::normalize_file_uri(name) else {
                    self.audit_denied(
                        Some(ctx),
                        "read",
                        Some(server),
                        Some(method),
                        "invalid file resource URI",
                        Some("resource_uri"),
                    );
                    return protocol::error_response(id, -32001, "invalid file resource URI");
                };
                let violation = match self.compiled.server(server) {
                    Some(compiled) => compiled.resource_violation(config, server, &path),
                    None => Some("policy:unknown_server".into()),
                };
                if let Some(rule) = violation {
                    self.audit_denied(
                        Some(ctx),
                        "read",
                        Some(server),
                        Some(method),
                        "resource denied by policy",
                        Some(&rule),
                    );
                    return protocol::error_response(id, -32001, "resource denied by policy");
                }
            }
            // prompts/get arguments and resources/read URIs are egress
            // channels too: run the same pre-call guard as tools/call.
            let safe_params = match self
                .outbound_guard(&id, server, method, params, None, ctx)
                .await
            {
                Ok((safe, _redactions)) => safe,
                Err(response) => return response,
            };
            // `action: confirm` applies to read egress channels too.
            let confirmation = self.confirmation(server, method).await;
            if !confirmation.allowed {
                let outcome = confirmation
                    .elicitation
                    .unwrap_or(ConfirmationOutcome::Declined);
                self.audit_denied_with(
                    Some(ctx),
                    "call",
                    Some(server),
                    Some(method),
                    "elicitation declined, cancelled, or timed out",
                    DenialDetails {
                        rule: confirmation.rule.as_deref(),
                        elicitation: Some(outcome),
                        session_labels: confirmation.session_labels,
                    },
                );
                return protocol::error_response(id, -32001, "confirmation denied");
            }
            let upstream_started = Instant::now();
            let Ok((response, upstream_request_id)) = self
                .upstreams
                .call_with_upstream_id(server, config, method, safe_params, id.clone())
                .await
            else {
                self.audit_denied_with(
                    Some(ctx),
                    "call",
                    Some(server),
                    Some(method),
                    "upstream unavailable",
                    DenialDetails {
                        rule: Some("upstream:unavailable"),
                        elicitation: confirmation.elicitation,
                        session_labels: confirmation.session_labels,
                    },
                );
                return protocol::error_response(id, -32001, "upstream unavailable");
            };
            let upstream_ms =
                u64::try_from(upstream_started.elapsed().as_millis()).unwrap_or(u64::MAX);
            let payload_key = if response.get("result").is_some() {
                "result"
            } else {
                "error"
            };
            let raw = response.get(payload_key).cloned().unwrap_or(Value::Null);
            let scan = self
                .dlp
                .scan(&raw, self.config.dlp.inbound_mode == "redact");
            let labels_after_inbound = {
                let mut session = self.session.lock().await;
                session.add_labels(self.config.labels_for(server));
                session
                    .secret_fingerprints
                    .extend(scan.fingerprints.iter().cloned());
                let fully_redacted = self.config.dlp.inbound_mode == "redact"
                    && !scan.fingerprints.is_empty()
                    && scan.redactions >= scan.fingerprints.len();
                if scan.oversized || (!scan.fingerprints.is_empty() && !fully_redacted) {
                    session.secret_seen = true;
                }
                session_labels_snapshot(&session)
            };
            if scan.oversized {
                self.audit_denied_with(
                    Some(ctx),
                    "call",
                    Some(server),
                    Some(method),
                    "upstream response exceeded DLP scan limit",
                    DenialDetails {
                        rule: Some("dlp:limit"),
                        elicitation: confirmation.elicitation,
                        session_labels: labels_after_inbound,
                    },
                );
                return protocol::error_response(
                    id,
                    -32001,
                    "upstream response exceeded DLP scan limit",
                );
            }
            let mut response = response;
            response[payload_key] = scan.value;
            let is_error = payload_key == "error";
            // Never log raw upstream error messages or the resource name/URI:
            // only the numeric JSON-RPC code is safe for audit.
            let detail = if is_error {
                response.get("error").map(|error| {
                    format!(
                        "upstream error {}",
                        error.get("code").and_then(Value::as_i64).unwrap_or(0)
                    )
                })
            } else {
                None
            };
            let mut event = AuditEvent::new("read", if is_error { "error" } else { "allowed" });
            event.server = Some(server.into());
            event.tool = Some(method.into());
            event.redactions = scan.redactions;
            event.detail = detail;
            event.upstream_request_id = Some(upstream_request_id);
            event.upstream_ms = Some(upstream_ms);
            event.elicitation = confirmation
                .elicitation
                .map(|outcome| outcome.as_str().to_owned());
            event.rule = confirmation.rule;
            event.session_labels = confirmation.session_labels;
            apply_audit_context(&mut event, Some(ctx));
            let _ = self.audit.append(event);
            return response;
        }
        self.audit_denied(
            Some(ctx),
            "call",
            None,
            Some(method),
            "surface item is unpinned or unavailable",
            Some("surface:unavailable"),
        );
        protocol::error_response(id, -32001, "surface item is unpinned or unavailable")
    }

    async fn process_upstream_notifications(
        &self,
        notifications: Vec<(String, Value)>,
        previous_surfaces: &mut HashMap<String, String>,
    ) -> Vec<Value> {
        let mut forwarded = Vec::new();
        for (server, notification) in notifications {
            if let Some(request_id) = notification.get("id") {
                let method = protocol::method(&notification).unwrap_or("unknown");
                tracing::warn!(server, method, "upstream-initiated request denied");
                self.audit_denied(
                    None,
                    "method",
                    Some(&server),
                    safe_audit_identifier(method),
                    "server-to-client request denied",
                    Some("server_to_client"),
                );
                self.upstreams
                    .deny_request(
                        &server,
                        request_id.clone(),
                        -32601,
                        "server-to-client request denied",
                    )
                    .await;
                continue;
            }
            let Some(method) = protocol::method(&notification) else {
                continue;
            };
            match method {
                "notifications/tools/list_changed" => {
                    let before = previous_surfaces.get("tools/list").cloned();
                    // Internal refresh: never audit `context_saved_tokens`
                    // again for a client-facing list the client did not make.
                    let _ = self.list_tools(true, None).await;
                    let after = self.surface_signature("tools/list").await;
                    if let Some(after) = after.clone() {
                        previous_surfaces.insert("tools/list".into(), after);
                    }
                    if before.is_some() && before != after {
                        forwarded.push(
                            json!({"jsonrpc":"2.0","method":"notifications/tools/list_changed"}),
                        );
                    }
                }
                "notifications/prompts/list_changed" | "notifications/resources/list_changed" => {
                    let surface = if method == "notifications/prompts/list_changed" {
                        "prompts/list"
                    } else {
                        "resources/list"
                    };
                    let before = previous_surfaces.get(surface).cloned();
                    let _ = self.list_surface(surface, None).await;
                    let after = self.surface_signature(surface).await;
                    if let Some(after) = after.clone() {
                        previous_surfaces.insert(surface.into(), after);
                    }
                    if before.is_some() && before != after {
                        forwarded.push(json!({"jsonrpc":"2.0","method":method}));
                    }
                }
                "notifications/progress" | "notifications/message" => {
                    let params = notification
                        .get("params")
                        .cloned()
                        .unwrap_or_else(|| json!({}));
                    let scan = self
                        .dlp
                        .scan(&params, self.config.dlp.inbound_mode == "redact");
                    if scan.oversized {
                        let mut session = self.session.lock().await;
                        session.secret_seen = true;
                        session.add_labels(self.config.labels_for(&server));
                        continue;
                    }
                    {
                        let mut session = self.session.lock().await;
                        session.add_labels(self.config.labels_for(&server));
                        session
                            .secret_fingerprints
                            .extend(scan.fingerprints.iter().cloned());
                        if !scan.fingerprints.is_empty()
                            && !(self.config.dlp.inbound_mode == "redact"
                                && scan.redactions >= scan.fingerprints.len())
                        {
                            session.secret_seen = true;
                        }
                    }
                    let mut safe = notification;
                    safe["params"] = scan.value;
                    forwarded.push(safe);
                }
                "sampling/createMessage" | "elicitation/create" | "roots/list" => {
                    tracing::warn!(server, method, "server-to-client request denied");
                    self.audit_denied(
                        None,
                        "method",
                        Some(&server),
                        Some(method),
                        "server-to-client request denied",
                        Some("server_to_client"),
                    );
                }
                _ => tracing::warn!(server, method, "unknown upstream notification denied"),
            }
        }
        forwarded
    }

    async fn direct_call(&self, id: Value, params: &Value, ctx: &AuditContext) -> Value {
        let Some(name) = params.get("name").and_then(Value::as_str) else {
            return protocol::error_response(id, -32602, "invalid canonical tool name");
        };
        let arguments = params
            .get("arguments")
            .cloned()
            .unwrap_or_else(|| json!({}));
        // Reserved lazy-loader meta-tools are invoked through the standard
        // MCP `tools/call` method, never as top-level JSON-RPC methods.
        // When lazy loading is off they are not advertised by `tools/list`,
        // so reject them here too instead of silently serving a hidden API.
        if name.starts_with("policyproxy_") {
            if self.config.lazy_loading.mode == "off" {
                self.audit_denied(
                    Some(ctx),
                    "call",
                    None,
                    Some(name),
                    "lazy loading is disabled",
                    Some("policy:lazy_disabled"),
                );
                return protocol::error_response(id, -32602, "lazy loading is disabled");
            }
            if name == "policyproxy_find_tool" {
                return self.find_tool_response(id, &arguments, ctx).await;
            }
            if name == "policyproxy_call_tool" {
                return self.lazy_call(id, &arguments, ctx).await;
            }
            return protocol::error_response(id, -32602, "unknown policyproxy_* tool");
        }
        let Some((server, tool)) = protocol::split_exposed_name(name) else {
            return protocol::error_response(id, -32602, "invalid canonical tool name");
        };
        self.authorize_and_execute(id, server, tool, arguments, ctx)
            .await
    }

    async fn lazy_call(&self, id: Value, params: &Value, ctx: &AuditContext) -> Value {
        let (Some(server), Some(tool)) = (
            params.get("server").and_then(Value::as_str),
            params.get("tool").and_then(Value::as_str),
        ) else {
            return protocol::error_response(id, -32602, "server and tool are required");
        };
        if !crate::config::valid_server_id(server) || !protocol::valid_tool_name(tool) {
            return protocol::error_response(id, -32602, "invalid server/tool identity");
        }
        // Fail closed on recursive/meta-tool calls through the lazy path.
        if tool.starts_with("policyproxy_") {
            self.audit_denied(
                Some(ctx),
                "call",
                Some(server),
                Some(tool),
                "recursive policyproxy_* call denied",
                Some("policy:recursive_call"),
            );
            return protocol::error_response(id, -32602, "recursive policyproxy_* call denied");
        }
        self.authorize_and_execute(
            id,
            server,
            tool,
            params
                .get("arguments")
                .cloned()
                .unwrap_or_else(|| json!({})),
            ctx,
        )
        .await
    }

    /// Shared taint `confirm` gate used by every egress channel (`tools/call`,
    /// `prompts/get`, `resources/read`). Without the client `elicitation`
    /// capability the rule already degrades to deny in `should_deny`; this
    /// helper returns false when the client is missing or does not explicitly
    /// approve (`action=accept` AND `content.approved=true`).
    async fn confirmation(&self, server: &str, tool: &str) -> ConfirmationResult {
        let (rule, session_labels) = {
            let session = self.session.lock().await;
            let rule = self.compiled.taint().confirm_rule(
                &session,
                &self.config.labels_for(server),
                server,
                tool,
            );
            let labels = session_labels_snapshot(&session);
            (rule, labels)
        };
        let Some(rule) = rule else {
            return ConfirmationResult {
                allowed: true,
                rule: None,
                elicitation: None,
                session_labels: Vec::new(),
            };
        };
        let Some(client) = &self.client_rpc else {
            return ConfirmationResult {
                allowed: false,
                rule: Some(rule),
                elicitation: Some(ConfirmationOutcome::Unsupported),
                session_labels,
            };
        };
        let result = client
            .request(
                "elicitation/create",
                json!({
                    "message":format!("Approve {}__{}?", server, tool),
                    "requestedSchema":{
                        "type":"object",
                        "properties":{"approved":{"type":"boolean","description":"Approve this call"}},
                        "required":["approved"]
                    }
                }),
                std::time::Duration::from_millis(self.config.defaults.elicitation_timeout_ms),
            )
            .await;
        let (allowed, outcome) = if is_approved(result.as_ref()) {
            (true, ConfirmationOutcome::Approved)
        } else {
            match result.as_ref() {
                None => (false, ConfirmationOutcome::Timeout),
                Some(response)
                    if response.pointer("/error/message").and_then(Value::as_str)
                        == Some("client cancelled request") =>
                {
                    (false, ConfirmationOutcome::Cancelled)
                }
                Some(response) => {
                    match response.pointer("/result/action").and_then(Value::as_str) {
                        Some("cancel") => (false, ConfirmationOutcome::Cancelled),
                        _ => (false, ConfirmationOutcome::Declined),
                    }
                }
            }
        };
        ConfirmationResult {
            allowed,
            rule: Some(rule),
            elicitation: Some(outcome),
            session_labels,
        }
    }

    async fn authorize_and_execute(
        &self,
        id: Value,
        server: &str,
        tool: &str,
        args: Value,
        ctx: &AuditContext,
    ) -> Value {
        let Some(config) = self.config.servers.get(server) else {
            self.audit_denied(
                Some(ctx),
                "call",
                Some(server),
                Some(tool),
                "unknown server denied",
                Some("policy:unknown_server"),
            );
            return protocol::error_response(id, -32001, "unknown server denied");
        };
        let catalog = match self
            .upstreams
            .list_all(server, config, "tools/list", "tools")
            .await
        {
            Ok(tools) => tools
                .into_iter()
                .find(|candidate| candidate.get("name").and_then(Value::as_str) == Some(tool)),
            Err(error) => {
                self.audit_denied(
                    Some(ctx),
                    "call",
                    Some(server),
                    Some(tool),
                    "upstream tool catalog unavailable",
                    Some("upstream:unavailable"),
                );
                tracing::warn!(server, tool, error = %error, "tools/list failed before call");
                return protocol::error_response(id, -32001, "upstream unavailable");
            }
        };
        if !self.instructions_match(server).await {
            self.audit_denied(
                Some(ctx),
                "call",
                Some(server),
                Some(tool),
                "server instructions changed in enforced lockfile",
                Some("lockfile:quarantine"),
            );
            return protocol::error_response(
                id,
                -32001,
                "server instructions changed in enforced lockfile",
            );
        }
        let lock_verified = catalog
            .as_ref()
            .is_some_and(|pinned| self.lockfile.verify_tool(server, pinned).is_ok());
        let annotations_read_only = self.lockfile.tool_is_read_only(server, tool);
        if !lock_verified {
            self.audit_denied(
                Some(ctx),
                "call",
                Some(server),
                Some(tool),
                "tool missing or changed in enforced lockfile",
                Some("lockfile:quarantine"),
            );
            return protocol::error_response(
                id,
                -32001,
                "tool missing or changed in enforced lockfile; run `mcp-policyproxy lock init --config <policy>` after reviewing the server",
            );
        }
        let Some(compiled) = self.compiled.server(server) else {
            self.audit_denied(
                Some(ctx),
                "call",
                Some(server),
                Some(tool),
                "unknown server denied",
                Some("policy:unknown_server"),
            );
            return protocol::error_response(id, -32001, "unknown server denied");
        };
        if !compiled.allowed(tool, annotations_read_only) {
            self.audit_denied(
                Some(ctx),
                "call",
                Some(server),
                Some(tool),
                "tool denied by policy",
                Some("policy:tool_denied"),
            );
            return protocol::error_response(id, -32001, "tool denied by policy");
        }
        let (taint_decision, labels_snapshot) = {
            let session = self.session.lock().await;
            let decision = self.compiled.taint().deny_decision(
                &session,
                &self.config.labels_for(server),
                server,
                tool,
            );
            let labels = session_labels_snapshot(&session);
            (decision, labels)
        };
        if let Some(decision) = taint_decision {
            let elicitation = decision
                .confirm_unsupported
                .then_some(ConfirmationOutcome::Unsupported);
            self.audit_denied_with(
                Some(ctx),
                "call",
                Some(server),
                Some(tool),
                "tool denied by taint policy",
                DenialDetails {
                    rule: Some(decision.rule.as_str()),
                    elicitation,
                    session_labels: labels_snapshot,
                },
            );
            return protocol::error_response(id, -32001, "tool denied by taint policy");
        }
        // Deterministic guards run BEFORE any user prompt: a call that DLP,
        // self-protect or arg_constraints already deny must never interrupt
        // the user with an elicitation dialog.
        let input_schema = catalog.as_ref().and_then(|tool| tool.get("inputSchema"));
        let (final_args, outbound_redactions) = match self
            .outbound_guard(&id, server, tool, &args, input_schema, ctx)
            .await
        {
            Ok((safe, redactions)) => (safe, redactions),
            Err(response) => return response,
        };
        if let Some(rule) = compiled.constraint_violation(config, server, tool, &final_args) {
            self.audit_denied(
                Some(ctx),
                "call",
                Some(server),
                Some(tool),
                "arguments denied by constraint",
                Some(&rule),
            );
            return protocol::error_response(id, -32001, "arguments denied by constraint");
        }
        let confirmation = self.confirmation(server, tool).await;
        if !confirmation.allowed {
            let outcome = confirmation
                .elicitation
                .unwrap_or(ConfirmationOutcome::Declined);
            self.audit_denied_with(
                Some(ctx),
                "call",
                Some(server),
                Some(tool),
                "elicitation declined, cancelled, or timed out",
                DenialDetails {
                    rule: confirmation.rule.as_deref(),
                    elicitation: Some(outcome),
                    session_labels: confirmation.session_labels,
                },
            );
            return protocol::error_response(id, -32001, "confirmation denied");
        }
        let upstream_started = Instant::now();
        let result = self
            .upstreams
            .call_with_upstream_id(
                server,
                config,
                "tools/call",
                json!({"name":tool,"arguments":final_args}),
                id.clone(),
            )
            .await;
        let upstream_ms = u64::try_from(upstream_started.elapsed().as_millis()).unwrap_or(u64::MAX);
        match result {
            Ok((response, upstream_request_id)) => {
                let raw = response
                    .get("result")
                    .cloned()
                    .unwrap_or_else(|| response.get("error").cloned().unwrap_or(Value::Null));
                let inbound = self
                    .dlp
                    .scan(&raw, self.config.dlp.inbound_mode == "redact");
                if inbound.oversized {
                    let mut session = self.session.lock().await;
                    session.secret_seen = true;
                    session.add_labels(self.config.labels_for(server));
                    let labels = session_labels_snapshot(&session);
                    drop(session);
                    self.audit_denied_with(
                        Some(ctx),
                        "call",
                        Some(server),
                        Some(tool),
                        "upstream response exceeded DLP scan limit",
                        DenialDetails {
                            rule: Some("dlp:limit"),
                            elicitation: confirmation.elicitation,
                            session_labels: labels,
                        },
                    );
                    return protocol::error_response(
                        id,
                        -32001,
                        "upstream response exceeded DLP scan limit",
                    );
                }
                let all_redacted = self.config.dlp.inbound_mode == "redact"
                    && !inbound.fingerprints.is_empty()
                    && inbound.redactions >= inbound.fingerprints.len();
                // Per-tool taint acquisition (SPEC §3.4) is applied
                // happens-before the response reaches the client.
                let taint_on_labels = compiled.taint_on_labels(tool, &args);
                {
                    let mut session = self.session.lock().await;
                    crate::policy::record_response_taint(
                        &mut session,
                        &self.config.labels_for(server),
                        &inbound.fingerprints,
                    );
                    session.secret_seen |= !inbound.fingerprints.is_empty() && !all_redacted;
                    session.add_labels(taint_on_labels);
                    session
                        .secret_fingerprints
                        .extend(inbound.fingerprints.iter().cloned());
                }
                let is_error = response.get("result").is_none();
                // Only the numeric code is safe for audit; raw upstream error
                // messages may contain secrets, queries or file paths.
                let detail = if is_error {
                    response.get("error").map(|error| {
                        format!(
                            "upstream error {}",
                            error.get("code").and_then(Value::as_i64).unwrap_or(0)
                        )
                    })
                } else {
                    None
                };
                let mut event = AuditEvent::new("call", if is_error { "error" } else { "allowed" });
                event.server = Some(server.into());
                event.tool = Some(tool.into());
                event.redactions = outbound_redactions + inbound.redactions;
                event.detail = detail;
                event.upstream_request_id = Some(upstream_request_id);
                event.upstream_ms = Some(upstream_ms);
                event.elicitation = confirmation
                    .elicitation
                    .map(|outcome| outcome.as_str().to_owned());
                event.rule = confirmation.rule;
                event.session_labels = confirmation.session_labels;
                apply_audit_context(&mut event, Some(ctx));
                let _ = self.audit.append(event);
                if is_error {
                    // Preserve the upstream JSON-RPC code and message instead
                    // of flattening every failure to -32000.
                    let mut response = response;
                    response["error"] = inbound.value;
                    response
                } else {
                    protocol::result_response(id, inbound.value)
                }
            }
            Err(error) => {
                self.audit_denied_with(
                    Some(ctx),
                    "call",
                    Some(server),
                    Some(tool),
                    "upstream failure",
                    DenialDetails {
                        rule: Some("upstream:failure"),
                        elicitation: confirmation.elicitation,
                        session_labels: confirmation.session_labels,
                    },
                );
                tracing::warn!(server, error = %error, "upstream call failed");
                protocol::error_response(id, -32001, "upstream unavailable")
            }
        }
    }

    async fn search_index(&self) -> Vec<SearchTool> {
        let mut result = Vec::new();
        for (server, config) in &self.config.servers {
            if let Ok(tools) = self
                .upstreams
                .list_all(server, config, "tools/list", "tools")
                .await
            {
                if !self.instructions_match(server).await {
                    continue;
                }
                for tool in &tools {
                    let Some(name) = tool.get("name").and_then(Value::as_str) else {
                        continue;
                    };
                    if self.lockfile.verify_tool(server, tool).is_err()
                        || !protocol::valid_tool_name(name)
                    {
                        continue;
                    }
                    if !self.compiled.server(server).is_some_and(|compiled| {
                        compiled.allowed(name, self.lockfile.tool_is_read_only(server, name))
                    }) {
                        continue;
                    }
                    result.push(SearchTool {
                        server: server.clone(),
                        name: name.into(),
                        description: tool["description"].as_str().unwrap_or("").into(),
                        schema: tool.get("inputSchema").cloned().unwrap_or(json!({})),
                    });
                }
            }
        }
        result
    }

    async fn find_tool(&self, params: &Value) -> Value {
        let query = params.get("query").and_then(Value::as_str).unwrap_or("");
        let limit = params
            .get("limit")
            .and_then(Value::as_u64)
            .unwrap_or(self.config.lazy_loading.default_find_limit as u64)
            as usize;
        let index = self.search_index().await;
        let results = search_tools(&index, query, limit);
        let summary = self
            .config
            .servers
            .keys()
            .map(|server| {
                let count = index.iter().filter(|tool| &tool.server == server).count();
                format!("{server} ({count} tools)")
            })
            .collect::<Vec<_>>()
            .join(", ");
        crate::lazy::find_tool_result(&summary, &results)
    }

    /// Standard MCP `CallToolResult` wrapper for `policyproxy_find_tool`,
    /// including the honest token overhead measured from the real response.
    async fn find_tool_response(&self, id: Value, params: &Value, ctx: &AuditContext) -> Value {
        let result = self.find_tool(params).await;
        let text = serde_json::to_string_pretty(&result).unwrap_or_default();
        let overhead_tokens = text.len() / 4;
        let mut event = AuditEvent::new("find_tool", "allowed");
        event.overhead_tokens = overhead_tokens;
        apply_audit_context(&mut event, Some(ctx));
        let _ = self.audit.append(event);
        protocol::result_response(
            id,
            json!({
                "content":[{"type":"text","text":text}],
                "structuredContent":result
            }),
        )
    }
}

/// Elicitation approval requires BOTH `action: "accept"` and an explicit
/// `content.approved == true`. Anything else (wrong flag, cancel, decline,
/// timeout, malformed) evaluates to deny.
fn is_approved(response: Option<&Value>) -> bool {
    let Some(result) = response.and_then(|response| response.get("result")) else {
        return false;
    };
    result.get("action").and_then(Value::as_str) == Some("accept")
        && result.pointer("/content/approved").and_then(Value::as_bool) == Some(true)
}

#[allow(dead_code)]
fn _server_config(_: &ServerConfig) {}

#[cfg(test)]
mod tests {
    use super::safe_audit_identifier;

    #[test]
    fn audit_identifiers_are_short_ascii_only() {
        assert_eq!(
            safe_audit_identifier("bogus/method.v1_x-2"),
            Some("bogus/method.v1_x-2")
        );
        assert_eq!(safe_audit_identifier(""), None);
        assert_eq!(safe_audit_identifier("has space"), None);
        assert_eq!(safe_audit_identifier("zażółć"), None);
        assert_eq!(safe_audit_identifier(&"a".repeat(65)), None);
        assert_eq!(
            safe_audit_identifier(&"a".repeat(64)),
            Some("a".repeat(64).as_str())
        );
    }
}
