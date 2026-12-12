use crate::{
    audit::{AuditEvent, AuditLog},
    config::{Config, ServerConfig},
    dlp::Dlp,
    lazy::{SearchTool, search_tools},
    lockfile::Lockfile,
    policy, protocol,
    session::Session,
    taint,
    upstream::UpstreamManager,
};
use serde_json::{Value, json};
use std::{path::PathBuf, sync::Arc};
use tokio::sync::Mutex;

pub struct Proxy {
    pub config: Arc<Config>,
    pub lockfile: Arc<Lockfile>,
    pub upstreams: Arc<UpstreamManager>,
    pub session: Arc<Mutex<Session>>,
    pub dlp: Dlp,
    pub audit: AuditLog,
    pub protected_paths: Vec<String>,
}

impl Proxy {
    pub fn new(config: Config, lockfile: Lockfile, config_path: PathBuf) -> Self {
        let lock_path = config.lockfile.path.to_string_lossy().to_string();
        let audit_path = "audit.jsonl".to_owned();
        let env_paths: Vec<String> = config
            .servers
            .values()
            .filter_map(|s| s.env_file.as_ref())
            .map(|p| p.to_string_lossy().to_string())
            .collect();
        let dlp = Dlp::new(config.dlp.max_scan_bytes, config.dlp.detectors.clone());
        Self {
            config: Arc::new(config),
            lockfile: Arc::new(lockfile),
            upstreams: Arc::new(UpstreamManager::default()),
            session: Arc::new(Mutex::new(Session::default())),
            dlp,
            audit: AuditLog::new(audit_path.clone()),
            protected_paths: std::iter::once(config_path.to_string_lossy().to_string())
                .chain(std::iter::once(lock_path))
                .chain(std::iter::once(audit_path))
                .chain(env_paths)
                .collect(),
        }
    }

    pub async fn handle(&self, message: Value) -> Option<Value> {
        if let Err(error) = protocol::validate_rpc(&message) {
            return Some(protocol::error_response(
                protocol::id(&message),
                -32600,
                error,
            ));
        }
        let Some(method) = protocol::method(&message) else {
            return Some(protocol::error_response(
                protocol::id(&message),
                -32600,
                "invalid request",
            ));
        };
        let id = protocol::id(&message);
        let params = message.get("params").cloned().unwrap_or_else(|| json!({}));
        if method == "initialize" {
            let supported = params.pointer("/capabilities/elicitation").is_some();
            self.session.lock().await.elicitation_supported = supported;
        }
        match method {
            "initialize" => Some(protocol::result_response(
                id,
                json!({
                    "protocolVersion": params.get("protocolVersion").cloned().unwrap_or(json!("2025-11-25")),
                    "capabilities": {"tools":{"listChanged":false}},
                    "serverInfo":{"name":"mcp-policyproxy","version":env!("CARGO_PKG_VERSION")}
                }),
            )),
            "notifications/initialized" | "notifications/cancelled" => None,
            "ping" => Some(protocol::result_response(id, json!({}))),
            "tools/list" => Some(protocol::result_response(id, self.list_tools().await)),
            "tools/call" => Some(self.direct_call(id, &params).await),
            "policyproxy_find_tool" => {
                Some(protocol::result_response(id, self.find_tool(&params).await))
            }
            "policyproxy_call_tool" => Some(self.lazy_call(id, &params).await),
            "prompts/list" | "resources/list" | "resources/templates/list" => {
                Some(protocol::result_response(
                    id,
                    json!({"prompts":[],"resources":[],"resourceTemplates":[]}),
                ))
            }
            "prompts/get" | "resources/read" => Some(protocol::error_response(
                id,
                -32601,
                "no verified upstream surface available",
            )),
            "sampling/createMessage" | "elicitation/create" | "roots/list" => Some(
                protocol::error_response(id, -32601, "server-to-client request denied"),
            ),
            _ => Some(protocol::error_response(
                id,
                -32601,
                "unknown method denied",
            )),
        }
    }

    async fn list_tools(&self) -> Value {
        let mut tools = Vec::new();
        for (server, config) in &self.config.servers {
            let result = self
                .upstreams
                .call(server, config, "tools/list", json!({}), json!(1))
                .await;
            let Ok(response) = result else {
                tracing::warn!(server, "tools/list failed closed");
                continue;
            };
            let Some(items) = response.pointer("/result/tools").and_then(Value::as_array) else {
                continue;
            };
            for tool in items {
                let Some(name) = tool.get("name").and_then(Value::as_str) else {
                    continue;
                };
                if !protocol::valid_tool_name(name) {
                    continue;
                }
                let Ok(()) = self.lockfile.verify_tool(server, tool) else {
                    tracing::warn!(server, tool = name, "tool quarantined by lockfile");
                    continue;
                };
                let read_only = self.lockfile.tool_is_read_only(server, name);
                if !policy::allowed(config, name, read_only) {
                    continue;
                }
                if self.config.lazy_loading.mode == "always" {
                    let pinned = self
                        .config
                        .lazy_loading
                        .pin_tools
                        .iter()
                        .any(|r| r.server == *server && r.tool == name);
                    if !pinned {
                        continue;
                    }
                }
                let mut exposed = tool.clone();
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
        let _ = self.audit.append(AuditEvent {
            timestamp: 0,
            action: "tools/list".into(),
            server: None,
            tool: None,
            outcome: "allowed".into(),
            redactions: 0,
            context_saved_tokens,
            detail: None,
        });
        if active {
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
            let allowed = self.search_index().await;
            let summary = self.connected_summary().await;
            let mut result = pinned;
            result.push(json!({"name":"policyproxy_find_tool","description":format!("Find verified tools. {summary}"),"inputSchema":{"type":"object","properties":{"query":{"type":"string"},"limit":{"type":"integer"}},"required":["query"]}}));
            result.push(json!({"name":"policyproxy_call_tool","description":"Call a verified tool by structured server/tool identity.","inputSchema":{"type":"object","properties":{"server":{"type":"string"},"tool":{"type":"string"},"arguments":{"type":"object"}},"required":["server","tool","arguments"]}}));
            let _ = allowed;
            json!({"tools":result})
        } else {
            json!({"tools":tools})
        }
    }

    async fn direct_call(&self, id: Value, params: &Value) -> Value {
        let Some((server, tool)) = params
            .get("name")
            .and_then(Value::as_str)
            .and_then(protocol::split_exposed_name)
        else {
            return protocol::error_response(id, -32602, "invalid canonical tool name");
        };
        let args = params
            .get("arguments")
            .cloned()
            .unwrap_or_else(|| json!({}));
        self.authorize_and_execute(id, server, tool, args).await
    }

    async fn lazy_call(&self, id: Value, params: &Value) -> Value {
        let (Some(server), Some(tool)) = (
            params.get("server").and_then(Value::as_str),
            params.get("tool").and_then(Value::as_str),
        ) else {
            return protocol::error_response(id, -32602, "server and tool are required");
        };
        if !crate::config::valid_identifier(server) || !protocol::valid_tool_name(tool) {
            return protocol::error_response(id, -32602, "invalid server/tool identity");
        }
        self.authorize_and_execute(
            id,
            server,
            tool,
            params
                .get("arguments")
                .cloned()
                .unwrap_or_else(|| json!({})),
        )
        .await
    }

    async fn authorize_and_execute(
        &self,
        id: Value,
        server: &str,
        tool: &str,
        args: Value,
    ) -> Value {
        let Some(config) = self.config.servers.get(server) else {
            return protocol::error_response(id, -32001, "unknown server denied");
        };
        let catalog = self
            .upstreams
            .call(server, config, "tools/list", json!({}), json!(1))
            .await
            .ok()
            .and_then(|response| {
                response
                    .pointer("/result/tools")
                    .and_then(Value::as_array)
                    .and_then(|tools| {
                        tools
                            .iter()
                            .find(|candidate| {
                                candidate.get("name").and_then(Value::as_str) == Some(tool)
                            })
                            .cloned()
                    })
            });
        let lock_verified = catalog
            .as_ref()
            .is_some_and(|pinned| self.lockfile.verify_tool(server, pinned).is_ok());
        let annotations_read_only = self.lockfile.tool_is_read_only(server, tool);
        let deny_reason = if policy::self_protect(&args, &self.protected_paths) {
            Some("self-protect path reference denied")
        } else if !lock_verified {
            Some("tool missing or changed in enforced lockfile")
        } else if !policy::allowed(config, tool, annotations_read_only) {
            Some("tool denied by policy")
        } else if !policy::constraints_allow(config, tool, &args) {
            Some("arguments denied by constraint")
        } else {
            let session = self.session.lock().await;
            if taint::should_deny(
                &self.config.taint,
                &session,
                &self.config.labels_for(server),
                server,
                tool,
            ) {
                Some("tool denied by taint policy")
            } else {
                None
            }
        };
        if let Some(reason) = deny_reason {
            let _ = self.audit.append(AuditEvent {
                timestamp: 0,
                action: "call".into(),
                server: Some(server.into()),
                tool: Some(tool.into()),
                outcome: "denied".into(),
                redactions: 0,
                context_saved_tokens: 0,
                detail: Some(reason.into()),
            });
            return protocol::error_response(id, -32001, reason);
        }
        let outbound = self
            .dlp
            .scan(&args, self.config.dlp.outbound_mode == "redact");
        let known_secrets = {
            let session = self.session.lock().await;
            self.dlp
                .contains_known_fingerprint(&args, &session.secret_fingerprints)
        };
        if outbound.oversized {
            let mut session = self.session.lock().await;
            session.secret_seen = true;
            return protocol::error_response(id, -32001, "arguments exceed DLP scan limit");
        }
        if self.config.dlp.outbound_mode == "block" && outbound.redactions > 0 {
            return protocol::error_response(id, -32001, "secret detected in outbound arguments");
        }
        if known_secrets {
            return protocol::error_response(
                id,
                -32001,
                "previously observed secret cannot be sent outbound",
            );
        }
        let result = self
            .upstreams
            .call(
                server,
                config,
                "tools/call",
                json!({"name":tool,"arguments":outbound.value}),
                id.clone(),
            )
            .await;
        match result {
            Ok(response) => {
                let raw = response
                    .get("result")
                    .cloned()
                    .unwrap_or_else(|| response.get("error").cloned().unwrap_or(Value::Null));
                let mut inbound = self
                    .dlp
                    .scan(&raw, self.config.dlp.inbound_mode == "redact");
                if inbound.oversized {
                    let mut session = self.session.lock().await;
                    session.secret_seen = true;
                    session.add_labels(self.config.labels_for(server));
                    drop(session);
                    return protocol::error_response(
                        id,
                        -32001,
                        "upstream response exceeded DLP scan limit",
                    );
                }
                let all_redacted = self.config.dlp.inbound_mode == "redact"
                    && !inbound.fingerprints.is_empty()
                    && inbound.redactions >= inbound.fingerprints.len();
                {
                    let mut session = self.session.lock().await;
                    crate::policy::record_response_taint(
                        &mut session,
                        &self.config.labels_for(server),
                        &inbound.fingerprints,
                    );
                    session.secret_seen |= !inbound.fingerprints.is_empty() && !all_redacted;
                    session
                        .secret_fingerprints
                        .extend(inbound.fingerprints.iter().cloned());
                }
                let _ = self.audit.append(AuditEvent {
                    timestamp: 0,
                    action: "call".into(),
                    server: Some(server.into()),
                    tool: Some(tool.into()),
                    outcome: "allowed".into(),
                    redactions: outbound.redactions + inbound.redactions,
                    context_saved_tokens: 0,
                    detail: None,
                });
                if let Some(result) = response.get("result") {
                    if inbound.redactions > 0 {
                        inbound.value = redact_content_result(
                            result,
                            &self.dlp,
                            self.config.dlp.inbound_mode == "redact",
                        );
                    }
                    protocol::result_response(id, inbound.value)
                } else {
                    protocol::error_response(id, -32000, "upstream JSON-RPC error")
                }
            }
            Err(error) => {
                let _ = self.audit.append(AuditEvent {
                    timestamp: 0,
                    action: "call".into(),
                    server: Some(server.into()),
                    tool: Some(tool.into()),
                    outcome: "denied".into(),
                    redactions: outbound.redactions,
                    context_saved_tokens: 0,
                    detail: Some("upstream failure".into()),
                });
                tracing::warn!(server, error = %error, "upstream call failed");
                protocol::error_response(id, -32001, "upstream unavailable")
            }
        }
    }

    async fn search_index(&self) -> Vec<SearchTool> {
        let mut result = Vec::new();
        for (server, config) in &self.config.servers {
            if let Ok(response) = self
                .upstreams
                .call(server, config, "tools/list", json!({}), json!(1))
                .await
                && let Some(tools) = response.pointer("/result/tools").and_then(Value::as_array)
            {
                for tool in tools {
                    let Some(name) = tool.get("name").and_then(Value::as_str) else {
                        continue;
                    };
                    if self.lockfile.verify_tool(server, tool).is_err()
                        || !protocol::valid_tool_name(name)
                    {
                        continue;
                    }
                    if !policy::allowed(config, name, self.lockfile.tool_is_read_only(server, name))
                    {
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
        let results = search_tools(&self.search_index().await, query, limit);
        let summary = self.connected_summary().await;
        let _ = self.audit.append(AuditEvent {
            timestamp: 0,
            action: "find_tool".into(),
            server: None,
            tool: None,
            outcome: "allowed".into(),
            redactions: 0,
            context_saved_tokens: 0,
            detail: None,
        });
        crate::lazy::find_tool_result(&summary, &results)
    }

    async fn connected_summary(&self) -> String {
        let mut counts = Vec::new();
        for (server, config) in &self.config.servers {
            let count = self
                .upstreams
                .call(server, config, "tools/list", json!({}), json!(1))
                .await
                .ok()
                .and_then(|v| {
                    v.pointer("/result/tools")
                        .and_then(Value::as_array)
                        .map(Vec::len)
                })
                .unwrap_or(0);
            counts.push(format!("{server} ({count} tools)"));
        }
        format!("Connected servers: {}", counts.join(", "))
    }
}

fn redact_content_result(value: &Value, dlp: &Dlp, redact: bool) -> Value {
    dlp.scan(value, redact).value
}

#[allow(dead_code)]
fn _server_config(_: &ServerConfig) {}
