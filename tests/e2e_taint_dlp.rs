//! Real end-to-end tests through `Proxy::handle` / `tools/call` (no unit-only
//! shortcuts). Every call goes through the single enforcement chokepoint, the
//! real stdio `UpstreamManager`, the lockfile and `audit.jsonl`.
//!
//! The mock upstreams are POSIX shell scripts, so these tests only run on Unix.
#![cfg(unix)]

use mcp_policyproxy::{
    client::ClientRpc,
    config::{ArgConstraint, Config, ServerConfig, TaintOnRule, TaintRule},
    dlp::Dlp,
    lockfile::Lockfile,
    proxy::Proxy,
    session::Session,
    taint,
};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, HashSet},
    fs,
    path::{Path, PathBuf},
    sync::Arc,
};
use tokio::sync::mpsc;

const MOCK_SCRIPT: &str = r#"
LOG="__LOG__"
while IFS= read -r line; do
  id=$(printf '%s' "$line" | sed -n 's/.*"id":\([0-9][0-9]*\).*/\1/p')
  case "$line" in
    *'"id":"mcp-policyproxy-init"'*)
      printf '%s\n' '{"jsonrpc":"2.0","id":"mcp-policyproxy-init","result":{"instructions":"trusted"}}'
      ;;
    *'"method":"tools/list"'*)
      printf '%s\n' "{\"jsonrpc\":\"2.0\",\"id\":$id,\"result\":{\"tools\":[{\"name\":\"echo\",\"description\":\"echo\",\"inputSchema\":{\"type\":\"object\"}},{\"name\":\"leak\",\"description\":\"leak\",\"inputSchema\":{\"type\":\"object\"}},{\"name\":\"read\",\"description\":\"read\",\"inputSchema\":{\"type\":\"object\"},\"annotations\":{\"readOnlyHint\":true}},{\"name\":\"write\",\"description\":\"write\",\"inputSchema\":{\"type\":\"object\"}},{\"name\":\"read_file\",\"description\":\"read_file\",\"inputSchema\":{\"type\":\"object\"}},{\"name\":\"fail\",\"description\":\"fail\",\"inputSchema\":{\"type\":\"object\"}},{\"name\":\"fail_secret\",\"description\":\"fail_secret\",\"inputSchema\":{\"type\":\"object\"}},{\"name\":\"leak_encoded\",\"description\":\"leak_encoded\",\"inputSchema\":{\"type\":\"object\"}},{\"name\":\"leak_email\",\"description\":\"leak_email\",\"inputSchema\":{\"type\":\"object\"}}]}}"
      ;;
    *'"method":"prompts/list"'*)
      printf '%s\n' "{\"jsonrpc\":\"2.0\",\"id\":$id,\"result\":{\"prompts\":[{\"name\":\"p\",\"description\":\"safe\"}]}}"
      ;;
    *'"method":"resources/list"'*)
      printf '%s\n' "{\"jsonrpc\":\"2.0\",\"id\":$id,\"result\":{\"resources\":[{\"uri\":\"file://x\",\"name\":\"x\"}]}}"
      ;;
    *'"method":"resources/templates/list"'*)
      printf '%s\n' "{\"jsonrpc\":\"2.0\",\"id\":$id,\"result\":{\"resourceTemplates\":[{\"uriTemplate\":\"demo://resource/{id}\",\"name\":\"demo\"},{\"uriTemplate\":\"file://{+path}\",\"name\":\"file\"}]}}"
      ;;
    *'"method":"tools/call"'*)
      printf '%s\n' "$line" >> "$LOG"
      case "$line" in
        *'"name":"leak"'*)
          printf '%s\n' "{\"jsonrpc\":\"2.0\",\"id\":$id,\"result\":{\"content\":[{\"type\":\"text\",\"text\":\"AKIAIOSFODNN7EXAMPLE\"}]}}"
          ;;
        *'"name":"fail"'*)
          printf '%s\n' "{\"jsonrpc\":\"2.0\",\"id\":$id,\"error\":{\"code\":-32602,\"message\":\"bad arguments\"}}"
          ;;
        *'"name":"fail_secret"'*)
          printf '%s\n' "{\"jsonrpc\":\"2.0\",\"id\":$id,\"error\":{\"code\":-32602,\"message\":\"invalid query AKIAIOSFODNN7EXAMPLE in /srv/private/db.sqlite\"}}"
          ;;
        *'"name":"leak_encoded"'*)
          printf '%s\n' "{\"jsonrpc\":\"2.0\",\"id\":$id,\"result\":{\"content\":[{\"type\":\"text\",\"text\":\"414b4941494f53464f444e4e374558414d504c45\"}]}}"
          ;;
        *'"name":"leak_email"'*)
          printf '%s\n' "{\"jsonrpc\":\"2.0\",\"id\":$id,\"result\":{\"content\":[{\"type\":\"text\",\"text\":\"contact alice@example.com now\"}]}}"
          ;;
        *)
          printf '%s\n' "{\"jsonrpc\":\"2.0\",\"id\":$id,\"result\":{\"content\":[{\"type\":\"text\",\"text\":\"ok\"}]}}"
          ;;
      esac
      ;;
    *'"method":"prompts/get"'*)
      printf '%s\n' "{\"jsonrpc\":\"2.0\",\"id\":$id,\"result\":{\"messages\":[{\"role\":\"user\",\"content\":{\"type\":\"text\",\"text\":\"AKIAIOSFODNN7EXAMPLE\"}}]}}"
      ;;
    *'"method":"resources/read"'*)
      printf '%s\n' "{\"jsonrpc\":\"2.0\",\"id\":$id,\"result\":{\"contents\":[{\"uri\":\"file://x\",\"text\":\"ghp_abcdefghijklmnopqrstuvwxyzABCDEFGHIJKL\"}]}}"
      ;;
  esac
done
"#;

const SECRET: &str = "AKIAIOSFODNN7EXAMPLE";

fn tool(name: &str, extra: Value) -> Value {
    let mut value = json!({
        "name": name,
        "description": name,
        "inputSchema": {"type": "object"}
    });
    if let Some(extra) = extra.as_object() {
        for (key, item) in extra {
            if let Some(object) = value.as_object_mut() {
                object.insert(key.clone(), item.clone());
            }
        }
    }
    value
}

fn lockfile_for(server: &str) -> Lockfile {
    let mut lock = Lockfile {
        version: 1,
        ..Lockfile::default()
    };
    for entry in [
        tool("echo", json!({})),
        tool("leak", json!({})),
        tool("read", json!({"annotations":{"readOnlyHint":true}})),
        tool("write", json!({})),
        tool("read_file", json!({})),
        tool("fail", json!({})),
        tool("fail_secret", json!({})),
        tool("leak_encoded", json!({})),
        tool("leak_email", json!({})),
    ] {
        lock.pin_tool(server, &entry).unwrap();
    }
    lock.pin_surface(server, "instructions", &json!("trusted"))
        .unwrap();
    lock.pin_surface(
        server,
        "prompts/list",
        &json!({"prompts":[{"name":"p","description":"safe"}]}),
    )
    .unwrap();
    lock.pin_surface(
        server,
        "resources/list",
        &json!({"resources":[{"uri":"file://x","name":"x"}]}),
    )
    .unwrap();
    lock.pin_surface(
        server,
        "resources/templates/list",
        &json!({"resourceTemplates":[
            {"uriTemplate":"demo://resource/{id}","name":"demo"},
            {"uriTemplate":"file://{+path}","name":"file"}
        ]}),
    )
    .unwrap();
    lock
}

struct Harness {
    _dir: tempfile::TempDir,
    proxy: Proxy,
    log: PathBuf,
}

fn harness(setup: impl FnOnce(&mut Config)) -> Harness {
    harness_with_lockfile(setup, lockfile_for("mock"))
}

fn harness_with_lockfile(setup: impl FnOnce(&mut Config), lockfile: Lockfile) -> Harness {
    let dir = tempfile::tempdir().unwrap();
    let log = dir.path().join("calls.log");
    let script = MOCK_SCRIPT.replace("__LOG__", &log.display().to_string());
    let server = ServerConfig {
        cmd: vec!["sh".into(), "-c".into(), script],
        labels: vec!["local".into()],
        ..ServerConfig::default()
    };
    let mut config = Config {
        servers: BTreeMap::from([("mock".into(), server)]),
        ..Config::default()
    };
    config.lazy_loading.mode = "off".into();
    setup(&mut config);
    let proxy = Proxy::new(config, lockfile, dir.path().join("policy.yaml"));
    Harness {
        _dir: dir,
        proxy,
        log,
    }
}

async fn call(proxy: &Proxy, tool: &str, arguments: Value) -> Value {
    let response = proxy
        .handle(json!({
            "jsonrpc":"2.0","id":7,"method":"tools/call",
            "params":{"name":format!("mock__{tool}"),"arguments":arguments}
        }))
        .await;
    response
        .into_iter()
        .find(|message| message.get("id") == Some(&json!(7)))
        .expect("tools/call response")
}

fn logged_calls(path: &Path) -> String {
    fs::read_to_string(path).unwrap_or_default()
}

fn audit_events(dir_config: &Path) -> Vec<Value> {
    let path = dir_config
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .join("audit.jsonl");
    fs::read_to_string(path)
        .unwrap_or_default()
        .lines()
        .filter_map(|line| serde_json::from_str(line).ok())
        .collect()
}

#[tokio::test]
async fn outbound_block_denies_before_upstream_and_audits() {
    let harness = harness(|config| {
        config.dlp.outbound_mode = "block".into();
    });
    // Multi-secret string: every occurrence must be detected.
    let response = call(
        &harness.proxy,
        "echo",
        json!({"text":format!("{SECRET} and AKIAIOSFODNN7EXAMPLB")}),
    )
    .await;
    assert_eq!(response["error"]["code"], -32001, "{response:?}");
    assert!(
        response["error"]["message"]
            .as_str()
            .unwrap()
            .contains("secret detected in outbound arguments")
    );
    // Uppercase MYSQL:// must not bypass the case-insensitive pre-filter.
    let response = call(
        &harness.proxy,
        "echo",
        json!({"db":"MYSQL://ROOT:PW@DB.IO/PROD"}),
    )
    .await;
    assert_eq!(response["error"]["code"], -32001, "{response:?}");
    // A secret in a JSON object KEY is detected too.
    let response = call(&harness.proxy, "echo", json!({SECRET: true})).await;
    assert_eq!(response["error"]["code"], -32001, "{response:?}");
    assert!(
        logged_calls(&harness.log).is_empty(),
        "blocked secrets must never reach the upstream"
    );
    let audit = audit_events(harness.proxy.audit.path());
    assert!(audit.iter().any(|event| {
        event["outcome"] == "denied"
            && event["detail"]
                .as_str()
                .is_some_and(|detail| detail.contains("outbound arguments"))
    }));
}

#[tokio::test]
async fn redact_mode_sends_redacted_bytes_and_preserves_other_text() {
    let harness = harness(|config| {
        config.dlp.outbound_mode = "redact".into();
    });
    let response = call(
        &harness.proxy,
        "echo",
        json!({"text":format!("keep {SECRET} end")}),
    )
    .await;
    assert_eq!(response["result"]["content"][0]["text"], "ok");
    let calls = logged_calls(&harness.log);
    assert!(calls.contains("keep"), "{calls}");
    assert!(calls.contains("[REDACTED:aws:"), "{calls}");
    assert!(calls.contains("end"), "{calls}");
    assert!(!calls.contains(SECRET), "secret leaked upstream: {calls}");
}

#[tokio::test]
async fn lazy_meta_tools_work_through_tools_call() {
    let harness = harness(|config| {
        config.lazy_loading.mode = "always".into();
        config.lazy_loading.pin_tools.clear();
    });
    let listed = harness
        .proxy
        .handle(json!({"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}))
        .await;
    let names = listed[0]["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|tool| tool["name"].as_str())
        .collect::<Vec<_>>();
    assert_eq!(
        names,
        vec!["policyproxy_find_tool", "policyproxy_call_tool"]
    );

    let found = harness
        .proxy
        .handle(json!({
            "jsonrpc":"2.0","id":2,"method":"tools/call",
            "params":{"name":"policyproxy_find_tool","arguments":{"query":"echo"}}
        }))
        .await;
    let result = &found[0]["result"];
    assert_eq!(result["content"][0]["type"], "text");
    assert!(
        result["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("echo")
    );
    let tools = result["structuredContent"]["tools"].as_array().unwrap();
    assert!(
        tools
            .iter()
            .any(|tool| tool["name"] == "mock__echo" && tool["inputSchema"].is_object())
    );

    let called = harness
        .proxy
        .handle(json!({
            "jsonrpc":"2.0","id":3,"method":"tools/call",
            "params":{"name":"policyproxy_call_tool","arguments":{"server":"mock","tool":"echo","arguments":{}}}
        }))
        .await;
    assert_eq!(called[0]["result"]["content"][0]["text"], "ok");

    // Recursive meta-tool calls through the lazy path are blocked.
    let recursive = harness
        .proxy
        .handle(json!({
            "jsonrpc":"2.0","id":4,"method":"tools/call",
            "params":{"name":"policyproxy_call_tool","arguments":{"server":"mock","tool":"policyproxy_find_tool","arguments":{}}}
        }))
        .await;
    assert!(recursive[0].get("error").is_some());

    let audit = audit_events(harness.proxy.audit.path());
    assert!(audit.iter().any(|event| {
        event["action"] == "find_tool" && event["overhead_tokens"].as_u64().unwrap_or(0) > 0
    }));
}

#[tokio::test]
async fn taint_on_acquires_labels_before_returning() {
    let harness = harness(|config| {
        config.servers.get_mut("mock").unwrap().labels = vec!["local".into(), "egress".into()];
        config.servers.get_mut("mock").unwrap().taint_on = vec![TaintOnRule {
            tool: "read_file".into(),
            pointer: "/path".into(),
            path_glob: vec!["**/.env*".into(), "**/*.pem".into()],
            add_labels: vec!["private".into()],
        }];
    });
    let read = call(&harness.proxy, "read_file", json!({"path":"/repo/.env"})).await;
    assert_eq!(read["result"]["content"][0]["text"], "ok", "{read:?}");
    assert!(
        harness
            .proxy
            .session
            .lock()
            .await
            .labels
            .contains("private")
    );
    // The next egress call is now denied by the Lethal Trifecta rule.
    let denied = call(&harness.proxy, "echo", json!({})).await;
    assert_eq!(denied["error"]["code"], -32001, "{denied:?}");
    assert!(
        denied["error"]["message"]
            .as_str()
            .unwrap()
            .contains("taint")
    );
}

#[tokio::test]
async fn secret_seen_taints_egress_even_without_private_label() {
    let harness = harness(|config| {
        config.servers.get_mut("mock").unwrap().labels = vec!["local".into(), "egress".into()];
        config.dlp.inbound_mode = "taint_only".into();
    });
    let leak = call(&harness.proxy, "leak", json!({})).await;
    assert_eq!(leak["result"]["content"][0]["text"], SECRET);
    let session = harness.proxy.session.lock().await;
    assert!(session.secret_seen);
    assert!(!session.labels.contains("private"));
    drop(session);
    let denied = call(&harness.proxy, "echo", json!({})).await;
    assert_eq!(denied["error"]["code"], -32001, "{denied:?}");
    assert!(
        denied["error"]["message"]
            .as_str()
            .unwrap()
            .contains("taint")
    );
}

#[tokio::test]
async fn read_only_allowlist_and_readonly_hint_are_enforced() {
    let harness = harness(|config| {
        let server = config.servers.get_mut("mock").unwrap();
        server.read_only = true;
        server.allow_tools = vec!["echo".into()];
    });
    assert_eq!(
        call(&harness.proxy, "echo", json!({})).await["result"]["content"][0]["text"],
        "ok"
    );
    // `read` carries a pinned readOnlyHint=true annotation.
    assert_eq!(
        call(&harness.proxy, "read", json!({})).await["result"]["content"][0]["text"],
        "ok"
    );
    let denied = call(&harness.proxy, "write", json!({})).await;
    assert_eq!(denied["error"]["code"], -32001, "{denied:?}");
    assert!(
        denied["error"]["message"]
            .as_str()
            .unwrap()
            .contains("policy")
    );
}

#[tokio::test]
async fn arg_constraints_and_self_protect_run_on_forwarded_bytes() {
    let harness = harness(|config| {
        config.servers.get_mut("mock").unwrap().arg_constraints = vec![
            ArgConstraint {
                tool: "echo".into(),
                pointer: "/sql".into(),
                deny_regex: r"(?i)\b(drop|delete|truncate)\b".into(),
            },
            ArgConstraint {
                tool: "read_file".into(),
                pointer: "/path".into(),
                deny_regex: r"(?i)\.env$".into(),
            },
        ];
    });
    let denied = call(&harness.proxy, "echo", json!({"sql":"DROP TABLE users"})).await;
    assert_eq!(denied["error"]["code"], -32001, "{denied:?}");
    assert!(
        denied["error"]["message"]
            .as_str()
            .unwrap()
            .contains("constraint")
    );
    // Control/whitespace tricks cannot skip a path constraint.
    for path in ["/data/.env\t", "/data/.env\r", "/data/.env ", "/data/.env"] {
        let denied = call(&harness.proxy, "read_file", json!({"path": path})).await;
        assert_eq!(denied["error"]["code"], -32001, "{path:?}: {denied:?}");
    }
    let allowed = call(
        &harness.proxy,
        "read_file",
        json!({"path": "/data/report.txt"}),
    )
    .await;
    assert_eq!(allowed["result"]["content"][0]["text"], "ok", "{allowed:?}");

    let config_path = harness
        .proxy
        .protected
        .files
        .iter()
        .find(|path| path.ends_with("policy.yaml"))
        .expect("canonical config path")
        .clone();
    let direct = call(&harness.proxy, "echo", json!({"path":config_path})).await;
    assert_eq!(direct["error"]["code"], -32001, "{direct:?}");
    assert!(
        direct["error"]["message"]
            .as_str()
            .unwrap()
            .contains("self-protect")
    );
    // Full-width solidus is NFKC-normalized before matching (tripwire).
    let homoglyph = config_path.replace('/', "／");
    let bypass = call(&harness.proxy, "echo", json!({"path":homoglyph})).await;
    assert_eq!(bypass["error"]["code"], -32001, "{bypass:?}");
    assert!(
        bypass["error"]["message"]
            .as_str()
            .unwrap()
            .contains("self-protect")
    );
}

#[tokio::test]
async fn known_secret_fingerprints_block_direct_and_base64_json_fields() {
    let harness = harness(|config| {
        config.dlp.inbound_mode = "taint_only".into();
        config.dlp.outbound_mode = "redact".into();
        // Keep the egress rule out of the way; we test the fingerprint gate.
        config.taint.rules.clear();
    });
    let leak = call(&harness.proxy, "leak", json!({})).await;
    assert_eq!(leak["result"]["content"][0]["text"], SECRET);
    assert!(
        !harness
            .proxy
            .session
            .lock()
            .await
            .secret_fingerprints
            .is_empty()
    );
    let direct = call(&harness.proxy, "echo", json!({"text":SECRET})).await;
    assert_eq!(direct["error"]["code"], -32001, "{direct:?}");
    use base64::Engine;
    let encoded = base64::engine::general_purpose::STANDARD.encode(SECRET);
    let encoded_response = call(&harness.proxy, "echo", json!({"data":encoded})).await;
    assert_eq!(
        encoded_response["error"]["code"], -32001,
        "{encoded_response:?}"
    );
    assert!(
        encoded_response["error"]["message"]
            .as_str()
            .unwrap()
            .contains("previously observed secret")
    );
}

#[tokio::test]
async fn prompts_get_and_resources_read_go_through_outbound_checks() {
    let harness = harness(|config| {
        config.dlp.outbound_mode = "block".into();
        config.servers.get_mut("mock").unwrap().labels = vec!["local".into(), "egress".into()];
    });
    let denied_prompt = harness
        .proxy
        .handle(json!({
            "jsonrpc":"2.0","id":20,"method":"prompts/get",
            "params":{"name":"p","arguments":{"q":SECRET}}
        }))
        .await;
    assert_eq!(
        denied_prompt[0]["error"]["code"], -32001,
        "{denied_prompt:?}"
    );
    let denied_resource = harness
        .proxy
        .handle(json!({
            "jsonrpc":"2.0","id":21,"method":"resources/read",
            "params":{"uri":format!("file://x?token={SECRET}")}
        }))
        .await;
    // The URI is not pinned -> denied either way, never forwarded with a secret.
    assert!(denied_resource[0].get("error").is_some());
}

#[tokio::test]
async fn confirm_requires_accept_and_approved_true() {
    async fn run(approved: Value, elicitation: bool) -> Value {
        use mcp_policyproxy::config::ToolRef;

        let harness = harness(|config| {
            config.servers.get_mut("mock").unwrap().labels =
                vec!["private".into(), "egress".into()];
            config.taint.rules = vec![TaintRule {
                when_tainted: vec!["private".into()],
                on_target: vec!["egress".into()],
                action: "confirm".into(),
                exempt_tools: Vec::<ToolRef>::new(),
            }];
            config.defaults.call_timeout_ms = 1_000;
        });
        let Harness {
            _dir, mut proxy, ..
        } = harness;
        let (tx, mut rx) = mpsc::unbounded_channel();
        let client = ClientRpc::new(tx);
        proxy.client_rpc = Some(Arc::clone(&client));
        let capabilities = if elicitation {
            json!({"elicitation":{}})
        } else {
            json!({})
        };
        let initialize = proxy
            .handle(json!({
                "jsonrpc":"2.0","id":1,"method":"initialize",
                "params":{"protocolVersion":"2025-11-25","capabilities":capabilities}
            }))
            .await;
        assert!(initialize[0].get("result").is_some());
        proxy.session.lock().await.labels.insert("private".into());
        let responder = elicitation.then(|| {
            tokio::spawn(async move {
                let request = rx.recv().await.expect("elicitation request");
                let reply = if approved.is_null() {
                    json!({"jsonrpc":"2.0","id":request["id"],"result":{"action":"accept"}})
                } else {
                    json!({"jsonrpc":"2.0","id":request["id"],
                        "result":{"action":"accept","content":{"approved":approved}}})
                };
                assert!(client.dispatch_response(&reply).await);
            })
        });
        let response = proxy
            .handle(json!({
                "jsonrpc":"2.0","id":30,"method":"tools/call",
                "params":{"name":"mock__echo","arguments":{}}
            }))
            .await;
        if let Some(responder) = responder {
            responder.await.unwrap();
        }
        response[0].clone()
    }

    let allowed = run(json!(true), true).await;
    assert_eq!(allowed["result"]["content"][0]["text"], "ok", "{allowed:?}");
    let rejected_false = run(json!(false), true).await;
    assert_eq!(
        rejected_false["error"]["code"], -32001,
        "{rejected_false:?}"
    );
    let rejected_missing = run(Value::Null, true).await;
    assert_eq!(
        rejected_missing["error"]["code"], -32001,
        "{rejected_missing:?}"
    );
    let rejected_no_capability = run(json!(true), false).await;
    assert_eq!(
        rejected_no_capability["error"]["code"], -32001,
        "{rejected_no_capability:?}"
    );
}

#[tokio::test]
async fn templated_resources_are_readable_after_lock() {
    let harness = harness(|_| {});
    let response = harness
        .proxy
        .handle(json!({
            "jsonrpc":"2.0","id":22,"method":"resources/read",
            "params":{"uri":"demo://resource/42"}
        }))
        .await;
    assert!(
        response[0]["result"]["contents"][0]["text"]
            .as_str()
            .is_some_and(|text| !text.is_empty()),
        "{response:?}"
    );
}

#[tokio::test]
async fn client_notifications_never_get_an_error_reply() {
    let harness = harness(|_| {});
    for notification in [
        json!({"jsonrpc":"2.0","method":"notifications/roots/list_changed"}),
        json!({"jsonrpc":"2.0","method":"notifications/progress","params":{"progress":1}}),
    ] {
        let response = harness.proxy.handle(notification).await;
        assert!(response.is_empty(), "{response:?}");
    }
}

#[tokio::test]
async fn upstream_jsonrpc_errors_preserve_code_and_audit_as_error() {
    let harness = harness(|_| {});
    let response = call(&harness.proxy, "fail", json!({})).await;
    assert_eq!(response["error"]["code"], -32602, "{response:?}");
    assert_eq!(
        response["error"]["message"], "bad arguments",
        "{response:?}"
    );
    let audit = audit_events(harness.proxy.audit.path());
    assert!(
        audit.iter().any(|event| {
            event["tool"] == "fail"
                && event["outcome"] == "error"
                && event["detail"]
                    .as_str()
                    .is_some_and(|detail| detail.contains("-32602"))
        }),
        "{audit:?}"
    );
}

#[tokio::test]
async fn ordinary_strings_are_not_treated_as_protected_paths() {
    let harness = harness(|_| {});
    for text in [
        "settings.json",
        "policy.yaml",
        "mcp.json",
        "audit.jsonl",
        "secrets.json",
    ] {
        let response = call(&harness.proxy, "echo", json!({"message": text})).await;
        assert_eq!(
            response["result"]["content"][0]["text"], "ok",
            "{text}: {response:?}"
        );
    }
    let response = call(&harness.proxy, "echo", json!({"name": ".config"})).await;
    assert_eq!(
        response["result"]["content"][0]["text"], "ok",
        "{response:?}"
    );
    // A bare project filename in a path argument is not a protected path.
    let response = call(
        &harness.proxy,
        "read_file",
        json!({"path": "settings.json"}),
    )
    .await;
    assert_eq!(
        response["result"]["content"][0]["text"], "ok",
        "{response:?}"
    );
    let protected = harness
        .proxy
        .protected
        .files
        .iter()
        .find(|path| path.ends_with("policy.yaml"))
        .expect("protected policy")
        .clone();
    let response = call(&harness.proxy, "echo", json!({"message": protected})).await;
    assert_eq!(response["error"]["code"], -32001, "{response:?}");
    let response = call(&harness.proxy, "echo", json!({"path": protected})).await;
    assert_eq!(response["error"]["code"], -32001, "{response:?}");
}

#[tokio::test]
async fn relative_paths_resolve_against_the_upstream_working_directory() {
    let server_root = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(server_root.path().join(".cursor")).unwrap();
    let protected_file = server_root.path().join(".cursor/mcp.json.bak");
    std::fs::write(&protected_file, b"{\"secret\":true}").unwrap();
    let env_file = server_root.path().join("policy-cursor.env.json");
    std::fs::write(&env_file, b"{}").unwrap();
    let cwd = server_root.path().to_path_buf();
    let protected_paths = vec![protected_file.clone(), env_file.clone()];
    let harness = harness(move |config| {
        let server = config.servers.get_mut("mock").unwrap();
        server.cwd = Some(cwd);
        config.protected_paths = protected_paths;
    });
    for relative in [".cursor/mcp.json.bak", "policy-cursor.env.json"] {
        let response = call(&harness.proxy, "read_file", json!({"path": relative})).await;
        assert_eq!(
            response["error"]["code"], -32001,
            "{relative}: {response:?}"
        );
        assert!(
            response["error"]["message"]
                .as_str()
                .unwrap()
                .contains("self-protect"),
            "{relative}: {response:?}"
        );
    }
}

#[tokio::test]
async fn file_resource_uris_cannot_bypass_path_policy() {
    let base_harness = harness(|_| {});
    let protected = base_harness
        .proxy
        .protected
        .files
        .iter()
        .find(|path| path.ends_with("policy.yaml"))
        .expect("protected policy")
        .clone();
    let encoded = protected.replacen("policy.yaml", "%70olicy.yaml", 1);
    let base = format!("file://{protected}");
    let parent = std::path::Path::new(&protected)
        .parent()
        .unwrap()
        .to_string_lossy()
        .into_owned();
    let uris = [
        base.clone(),
        format!("file://localhost{protected}"),
        format!("{base}?x=1"),
        format!("{base}#fragment"),
        format!("file://localhost{encoded}"),
        format!("file://{encoded}?a=b#c"),
        format!("{base}\t"),
        format!("{base}\r"),
        format!("{base} "),
        format!("file://{parent}/x\\..\\policy.yaml"),
        format!("file://{parent}/%2e%2e/policy.yaml"),
        format!("file://{parent}/policy.yaml%00"),
    ];
    for uri in uris {
        let response = base_harness
            .proxy
            .handle(json!({
                "jsonrpc":"2.0","id":31,"method":"resources/read",
                "params":{"uri":uri}
            }))
            .await;
        assert_eq!(response[0]["error"]["code"], -32001, "{uri}: {response:?}");
        let message = response[0]["error"]["message"].as_str().unwrap();
        assert!(
            message.contains("self-protect") || message.contains("invalid file resource URI"),
            "{uri}: {response:?}"
        );
    }

    // deny_tools that deny the equivalent read tools deny file resources.
    let denied = harness(|config| {
        config.servers.get_mut("mock").unwrap().deny_tools = vec!["read_*".into()];
    });
    let response = denied
        .proxy
        .handle(json!({
            "jsonrpc":"2.0","id":32,"method":"resources/read",
            "params":{"uri":"file:///home/user/data/.env"}
        }))
        .await;
    assert_eq!(response[0]["error"]["code"], -32001, "{response:?}");
    assert!(
        response[0]["error"]["message"]
            .as_str()
            .unwrap()
            .contains("resource denied by policy"),
        "{response:?}"
    );

    // Path arg_constraints apply to the normalized resource path too.
    let constrained = harness(|config| {
        config.servers.get_mut("mock").unwrap().arg_constraints = vec![ArgConstraint {
            tool: "read_text_file".into(),
            pointer: "/path".into(),
            deny_regex: r"(?i)\.env$".into(),
        }];
    });
    let response = constrained
        .proxy
        .handle(json!({
            "jsonrpc":"2.0","id":33,"method":"resources/read",
            "params":{"uri":"file:///home/user/data/.env"}
        }))
        .await;
    assert_eq!(response[0]["error"]["code"], -32001, "{response:?}");
}

#[tokio::test]
async fn self_protect_does_not_block_the_project_directory() {
    let secrets_dir =
        std::env::temp_dir().join(format!("mcp-policyproxy-protect-{}", std::process::id()));
    std::fs::create_dir_all(&secrets_dir).unwrap();
    let secrets = secrets_dir.join("secrets.json");
    std::fs::write(&secrets, b"{}").unwrap();
    let harness = harness(|config| {
        config.servers.get_mut("mock").unwrap().env_file = Some(secrets.clone());
    });
    let dir = harness
        .proxy
        .audit
        .path()
        .parent()
        .expect("tempdir")
        .to_path_buf();
    // A normal file in the SAME directory as policy.yaml must be allowed.
    let allowed = call(
        &harness.proxy,
        "read_file",
        json!({"path": dir.join("src/main.rs").to_string_lossy()}),
    )
    .await;
    assert_eq!(allowed["result"]["content"][0]["text"], "ok", "{allowed:?}");
    // The proxy's own files remain protected by exact path.
    for protected in ["policy.yaml", "mcp-lock.json", "audit.jsonl"] {
        let denied = call(
            &harness.proxy,
            "read_file",
            json!({"path": dir.join(protected).to_string_lossy()}),
        )
        .await;
        assert_eq!(denied["error"]["code"], -32001, "{protected}: {denied:?}");
        assert!(
            denied["error"]["message"]
                .as_str()
                .unwrap()
                .contains("self-protect"),
            "{protected}: {denied:?}"
        );
    }
    // The env file lives elsewhere; that exact path is protected too.
    let denied = call(
        &harness.proxy,
        "read_file",
        json!({"path": secrets.to_string_lossy()}),
    )
    .await;
    assert_eq!(denied["error"]["code"], -32001, "{denied:?}");
    // P1-5: unrelated siblings with the same file names must stay readable.
    let other = dir.join("other");
    std::fs::create_dir_all(&other).unwrap();
    for sibling in ["policy.yaml", "audit.jsonl", "secrets.json.example"] {
        let path = other.join(sibling);
        std::fs::write(&path, b"not a secret").unwrap();
        let allowed = call(
            &harness.proxy,
            "read_file",
            json!({"path": path.to_string_lossy()}),
        )
        .await;
        assert_eq!(
            allowed["result"]["content"][0]["text"], "ok",
            "{sibling}: {allowed:?}"
        );
    }
    let _ = std::fs::remove_dir_all(&other);
    let _ = std::fs::remove_file(&secrets);
    let _ = std::fs::remove_dir(&secrets_dir);
    // P1-1: client configs (and backups) are protected without any policy
    // entry, because they can hold plaintext tokens.
    if std::env::var_os("HOME").is_some() {
        assert!(
            harness
                .proxy
                .protected
                .files
                .iter()
                .any(|path| path.ends_with(".claude.json"))
        );
        assert!(
            harness
                .proxy
                .protected
                .files
                .iter()
                .any(|path| path.ends_with(".claude.json.bak"))
        );
    }
}

#[tokio::test]
async fn lazy_meta_tools_are_rejected_when_lazy_loading_is_off() {
    let harness = harness(|config| {
        config.lazy_loading.mode = "off".into();
    });
    let found = harness
        .proxy
        .handle(json!({
            "jsonrpc":"2.0","id":40,"method":"tools/call",
            "params":{"name":"policyproxy_find_tool","arguments":{"query":"echo"}}
        }))
        .await;
    assert_eq!(found[0]["error"]["code"], -32602, "{found:?}");
    let called = harness
        .proxy
        .handle(json!({
            "jsonrpc":"2.0","id":41,"method":"tools/call",
            "params":{"name":"policyproxy_call_tool","arguments":{"server":"mock","tool":"echo","arguments":{}}}
        }))
        .await;
    assert_eq!(called[0]["error"]["code"], -32602, "{called:?}");
}

#[tokio::test]
async fn read_surface_confirm_requires_explicit_approval() {
    async fn run(approved: Option<bool>) -> Value {
        let harness = harness(|config| {
            config.servers.get_mut("mock").unwrap().labels =
                vec!["private".into(), "egress".into()];
            config.taint.rules = vec![TaintRule {
                when_tainted: vec!["private".into()],
                on_target: vec!["egress".into()],
                action: "confirm".into(),
                exempt_tools: Vec::new(),
            }];
            config.defaults.call_timeout_ms = 1_000;
        });
        let Harness {
            _dir, mut proxy, ..
        } = harness;
        let (tx, mut rx) = mpsc::unbounded_channel();
        let client = ClientRpc::new(tx);
        proxy.client_rpc = Some(Arc::clone(&client));
        proxy
            .handle(json!({
                "jsonrpc":"2.0","id":1,"method":"initialize",
                "params":{"protocolVersion":"2025-11-25","capabilities":{"elicitation":{}}}
            }))
            .await;
        proxy.session.lock().await.labels.insert("private".into());
        let responder = tokio::spawn(async move {
            let request = rx.recv().await.expect("elicitation request");
            let reply = match approved {
                Some(value) => json!({
                    "jsonrpc":"2.0","id":request["id"],
                    "result":{"action":"accept","content":{"approved":value}}
                }),
                None => json!({
                    "jsonrpc":"2.0","id":request["id"],"result":{"action":"accept"}
                }),
            };
            assert!(client.dispatch_response(&reply).await);
        });
        let response = proxy
            .handle(json!({
                "jsonrpc":"2.0","id":2,"method":"resources/read",
                "params":{"uri":"demo://resource/1"}
            }))
            .await;
        responder.await.unwrap();
        response[0].clone()
    }

    let allowed = run(Some(true)).await;
    assert!(allowed.get("result").is_some(), "{allowed:?}");
    let rejected_false = run(Some(false)).await;
    assert_eq!(
        rejected_false["error"]["code"], -32001,
        "{rejected_false:?}"
    );
    assert!(
        rejected_false["error"]["message"]
            .as_str()
            .unwrap()
            .contains("confirmation denied")
    );
    let rejected_missing = run(None).await;
    assert_eq!(
        rejected_missing["error"]["code"], -32001,
        "{rejected_missing:?}"
    );
}

// Keep the pure-unit checks that document the DLP/taint contracts.
#[test]
fn dlp_unit_contract_multiple_matches_and_localhost_filter() {
    let dlp = Dlp::new(
        4096,
        vec![
            "aws".into(),
            "github".into(),
            "slack_xox".into(),
            "db_url".into(),
        ],
    );
    let scan = dlp.scan(
        &json!({"text":"AKIA1234567890ABCDEF AKIA1234567890ABCDEG ghp_abcdefghijklmnopqrstuvwxyzABCDEFGHIJKL xoxb-1234567890-abcdefghijkl"}),
        true,
    );
    assert_eq!(scan.detections, 4);
    assert_eq!(scan.redactions, 4);
    let db_scan = Dlp::new(4096, vec!["db_url".into()]).scan(
        &json!({"local":"postgres://user:pass@localhost/db","remote":"postgres://user:pass@db.example/db"}),
        true,
    );
    assert_eq!(db_scan.redactions, 1);
    assert_eq!(db_scan.value["local"], "postgres://user:pass@localhost/db");
}

#[test]
fn taint_contract_secret_seen_and_default_safe_rule() {
    let config = mcp_policyproxy::config::TaintConfig::default();
    let mut session = Session {
        secret_seen: true,
        ..Session::default()
    };
    assert!(taint::should_deny(
        &config,
        &session,
        &["egress".into()],
        "fetch",
        "send"
    ));
    session.secret_seen = false;
    assert!(!taint::should_deny(
        &config,
        &session,
        &["egress".into()],
        "fetch",
        "send"
    ));
    let mut fingerprints = HashSet::new();
    let dlp = Dlp::new(4096, vec!["aws".into()]);
    let scan = dlp.scan(&json!({"text":SECRET}), false);
    fingerprints.extend(scan.fingerprints);
    assert!(dlp.contains_known_fingerprint(&json!({"data":SECRET}), &fingerprints));
}

fn assert_v2_common(event: &Value) {
    assert_eq!(event["schema"], 2, "{event}");
    assert!(event["ts_ms"].as_u64().unwrap_or(0) > 0, "{event}");
    assert!(
        event["request_id"]
            .as_str()
            .is_some_and(|id| id.len() == 64),
        "{event}"
    );
    assert!(event["duration_ms"].is_number(), "{event}");
}

#[tokio::test]
async fn encoded_secret_variants_are_blocked_redacted_and_taint_inbound() {
    use base64::Engine;
    let secret = SECRET;
    let hex_lower = secret
        .bytes()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    let hex_upper = hex_lower.to_ascii_uppercase();
    let hex_colon = secret
        .bytes()
        .map(|byte| format!("{byte:02x}"))
        .collect::<Vec<_>>()
        .join(":");
    let split_lines = "AKIAIOSFOD\nNN7EXAMPLE".to_owned();
    let base64 = base64::engine::general_purpose::STANDARD.encode(secret);
    let nested = base64::engine::general_purpose::STANDARD.encode(&base64);
    let percent_base64 = urlencoding::encode(&base64).into_owned();
    let mut mime76 = String::new();
    let padded = format!("{} {}", "A".repeat(40), secret);
    let padded_base64 = base64::engine::general_purpose::STANDARD.encode(padded.as_bytes());
    for chunk in padded_base64.as_bytes().chunks(76) {
        mime76.push_str(std::str::from_utf8(chunk).unwrap());
        mime76.push('\n');
    }
    let variants = [
        ("hex_lower", hex_lower.clone()),
        ("hex_upper", hex_upper),
        ("hex_colon", hex_colon.clone()),
        ("split_lines", split_lines),
        ("base64_mime76", mime76.clone()),
        ("base64_nested", nested.clone()),
        ("percent_base64", percent_base64.clone()),
    ];

    // Outbound block denies every encoded variant before it reaches upstream.
    let block_harness = harness(|config| {
        config.dlp.outbound_mode = "block".into();
    });
    for (label, encoded) in &variants {
        let response = call(&block_harness.proxy, "echo", json!({"text": encoded})).await;
        assert_eq!(response["error"]["code"], -32001, "{label}: {response:?}");
        assert!(
            response["error"]["message"]
                .as_str()
                .unwrap()
                .contains("secret detected in outbound arguments"),
            "{label}: {response:?}"
        );
    }
    assert!(
        logged_calls(&block_harness.log).is_empty(),
        "blocked encoded secrets must never reach upstream"
    );

    // Outbound redact replaces encoded variants with placeholders.
    let redact_harness = harness(|config| {
        config.dlp.outbound_mode = "redact".into();
    });
    for (label, encoded) in &variants {
        let response = call(&redact_harness.proxy, "echo", json!({"text": encoded})).await;
        assert_eq!(
            response["result"]["content"][0]["text"], "ok",
            "{label}: {response:?}"
        );
    }
    let logged = logged_calls(&redact_harness.log);
    assert!(
        logged.contains("[REDACTED:aws:"),
        "encoded secrets were not redacted: {logged}"
    );
    assert!(!logged.contains(secret), "{logged}");
    for (_, encoded) in &variants {
        assert!(
            !logged.contains(encoded),
            "encoded secret leaked: {encoded}"
        );
    }

    // Inbound taint_only detects encoded secrets in responses, and a later
    // outbound hex form of the previously observed secret is denied.
    let inbound_harness = harness(|config| {
        config.dlp.inbound_mode = "taint_only".into();
        config.dlp.outbound_mode = "redact".into();
        config.taint.rules.clear();
    });
    let leak = call(&inbound_harness.proxy, "leak_encoded", json!({})).await;
    assert_eq!(leak["result"]["content"][0]["text"], hex_lower, "{leak:?}");
    {
        let session = inbound_harness.proxy.session.lock().await;
        assert!(session.secret_seen, "encoded inbound secret must taint");
        assert!(
            !session.secret_fingerprints.is_empty(),
            "encoded inbound secret must be fingerprinted"
        );
    }
    let resend = call(&inbound_harness.proxy, "echo", json!({"text": hex_colon})).await;
    assert_eq!(resend["error"]["code"], -32001, "{resend:?}");
    assert!(
        resend["error"]["message"]
            .as_str()
            .unwrap()
            .contains("previously observed secret"),
        "{resend:?}"
    );
}

#[tokio::test]
async fn opt_in_pii_detectors_work_through_proxy_block_redact_and_taint_only() {
    fn opt_in() -> Vec<String> {
        ["email", "credit_card", "pesel", "iban", "entropy"]
            .into_iter()
            .map(str::to_owned)
            .collect()
    }
    let samples = [
        ("email", "alice@example.com"),
        ("credit_card", "4111 1111 1111 1111"),
        ("pesel", "44051401359"),
        ("iban", "GB82WEST12345698765432"),
        (
            "entropy",
            "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/",
        ),
    ];

    // Opt-in detectors must not fire under the default v0.1 detector list.
    let default_harness = harness(|config| {
        config.dlp.outbound_mode = "block".into();
    });
    for (_, sample) in &samples {
        let response = call(&default_harness.proxy, "echo", json!({"text": sample})).await;
        assert_eq!(
            response["result"]["content"][0]["text"], "ok",
            "default detectors unexpectedly flagged {sample}: {response:?}"
        );
    }

    // Outbound block with explicit opt-in detectors.
    let block_harness = harness(|config| {
        config.dlp.detectors = opt_in();
        config.dlp.outbound_mode = "block".into();
    });
    for (detector, sample) in &samples {
        let response = call(&block_harness.proxy, "echo", json!({"text": sample})).await;
        assert_eq!(
            response["error"]["code"], -32001,
            "{detector}: {response:?}"
        );
        assert!(
            response["error"]["message"]
                .as_str()
                .unwrap()
                .contains("secret detected in outbound arguments"),
            "{detector}: {response:?}"
        );
    }
    assert!(logged_calls(&block_harness.log).is_empty());
    let events = audit_events(block_harness.proxy.audit.path());
    for (detector, _) in &samples {
        assert!(
            events
                .iter()
                .any(|event| { event["rule"] == format!("dlp:block:{detector}") }),
            "missing audit rule for {detector}: {events:?}"
        );
    }

    // Outbound redact with explicit opt-in detectors.
    let redact_harness = harness(|config| {
        config.dlp.detectors = opt_in();
        config.dlp.outbound_mode = "redact".into();
    });
    for (detector, sample) in &samples {
        let response = call(&redact_harness.proxy, "echo", json!({"text": sample})).await;
        assert_eq!(
            response["result"]["content"][0]["text"], "ok",
            "{detector}: {response:?}"
        );
    }
    let logged = logged_calls(&redact_harness.log);
    for (detector, sample) in &samples {
        assert!(
            logged.contains(&format!("[REDACTED:{detector}:")),
            "missing placeholder for {detector}: {logged}"
        );
        assert!(
            !logged.contains(sample),
            "{detector} leaked raw value: {logged}"
        );
    }
    let block_audit = fs::read_to_string(block_harness.proxy.audit.path()).unwrap_or_default();
    let redact_audit = fs::read_to_string(redact_harness.proxy.audit.path()).unwrap_or_default();
    for (detector, sample) in &samples {
        assert!(
            !block_audit.contains(sample) && !redact_audit.contains(sample),
            "audit.jsonl leaked raw {detector} value"
        );
    }

    // Inbound redact email in a response preserves surrounding text.
    let inbound_redact = harness(|config| {
        config.dlp.detectors = vec!["email".into()];
        config.dlp.inbound_mode = "redact".into();
        config.dlp.outbound_mode = "redact".into();
        config.taint.rules.clear();
    });
    let response = call(&inbound_redact.proxy, "leak_email", json!({})).await;
    let text = response["result"]["content"][0]["text"].as_str().unwrap();
    assert!(text.starts_with("contact [REDACTED:email:"), "{text}");
    assert!(text.ends_with(" now"), "{text}");
    assert!(!text.contains("alice@example.com"), "{text}");
    let placeholder = text
        .strip_prefix("contact ")
        .unwrap()
        .strip_suffix(" now")
        .unwrap();
    assert_eq!(placeholder.len(), "[REDACTED:email:12345678]".len());
    let hash = &placeholder["[REDACTED:email:".len()..placeholder.len() - 1];
    assert!(hash.bytes().all(|byte| byte.is_ascii_hexdigit()), "{text}");

    // Inbound taint_only leaves file-edit payloads untouched but taints and
    // fingerprints the observed PII for later outbound calls.
    let inbound_taint = harness(|config| {
        config.dlp.detectors = opt_in();
        config.dlp.inbound_mode = "taint_only".into();
        config.dlp.outbound_mode = "redact".into();
        config.taint.rules.clear();
    });
    let response = call(&inbound_taint.proxy, "leak_email", json!({})).await;
    assert_eq!(
        response["result"]["content"][0]["text"],
        "contact alice@example.com now"
    );
    {
        let session = inbound_taint.proxy.session.lock().await;
        assert!(session.secret_seen);
        assert!(!session.secret_fingerprints.is_empty());
    }
    let resend = call(
        &inbound_taint.proxy,
        "echo",
        json!({"text": "alice@example.com"}),
    )
    .await;
    assert_eq!(resend["error"]["code"], -32001, "{resend:?}");
    assert!(
        resend["error"]["message"]
            .as_str()
            .unwrap()
            .contains("previously observed secret"),
        "{resend:?}"
    );
}

#[tokio::test]
async fn nested_base64_budget_denies_without_looping() {
    use base64::Engine;
    let mut encoded = SECRET.to_owned();
    for _ in 0..10 {
        encoded = base64::engine::general_purpose::STANDARD.encode(encoded.as_bytes());
    }
    let harness = harness(|config| {
        config.dlp.outbound_mode = "block".into();
    });
    let response = call(&harness.proxy, "echo", json!({"text": encoded})).await;
    assert_eq!(response["error"]["code"], -32001, "{response:?}");
    assert!(
        response["error"]["message"]
            .as_str()
            .unwrap()
            .contains("DLP scan limit"),
        "{response:?}"
    );
    assert!(logged_calls(&harness.log).is_empty());
    let events = audit_events(harness.proxy.audit.path());
    assert!(
        events
            .iter()
            .any(|event| { event["outcome"] == "denied" && event["rule"] == "dlp:limit" }),
        "{events:?}"
    );
}

#[tokio::test]
async fn audit_v2_records_rules_for_every_denial_class_without_leaking_arguments() {
    // DLP block: rule names the detector, and the secret never enters audit.jsonl.
    let dlp_harness = harness(|config| {
        config.dlp.outbound_mode = "block".into();
    });
    let response = call(&dlp_harness.proxy, "echo", json!({"text": SECRET})).await;
    assert_eq!(response["error"]["code"], -32001);
    let events = audit_events(dlp_harness.proxy.audit.path());
    let event = events
        .iter()
        .find(|event| {
            event["rule"]
                .as_str()
                .is_some_and(|rule| rule.starts_with("dlp:block:"))
        })
        .expect("dlp block audit event with detector rule");
    assert_eq!(event["rule"], "dlp:block:aws");
    assert_v2_common(event);
    let raw = fs::read_to_string(dlp_harness.proxy.audit.path()).unwrap();
    assert!(!raw.contains(SECRET), "secret leaked into audit.jsonl");

    // Upstream error message containing a secret must not leak into audit; the
    // client still receives the upstream JSON-RPC error unchanged.
    let err_harness = harness(|_| {});
    let response = call(&err_harness.proxy, "fail_secret", json!({})).await;
    assert_eq!(response["error"]["code"], -32602);
    assert!(
        response["error"]["message"]
            .as_str()
            .unwrap()
            .contains(SECRET)
    );
    let raw = fs::read_to_string(err_harness.proxy.audit.path()).unwrap();
    assert!(
        !raw.contains(SECRET),
        "upstream error message leaked into audit.jsonl"
    );
    let events = audit_events(err_harness.proxy.audit.path());
    let event = events
        .iter()
        .find(|event| event["tool"] == "fail_secret" && event["outcome"] == "error")
        .expect("upstream error audit event");
    assert_eq!(event["detail"], "upstream error -32602");
    assert_v2_common(event);

    // resources/read must not log the client-supplied URI/path into detail.
    let resource_harness = harness(|_| {});
    let sensitive_uri = "file:///srv/private/customer-42/secret.sqlite";
    let response = resource_harness
        .proxy
        .handle(json!({
            "jsonrpc":"2.0","id":44,"method":"resources/read",
            "params":{"uri":sensitive_uri}
        }))
        .await;
    assert!(response[0].get("result").is_some(), "{response:?}");
    let raw = fs::read_to_string(resource_harness.proxy.audit.path()).unwrap();
    assert!(
        !raw.contains("customer-42") && !raw.contains("secret.sqlite"),
        "resource URI leaked into audit.jsonl"
    );
    let events = audit_events(resource_harness.proxy.audit.path());
    let event = events
        .iter()
        .find(|event| event["action"] == "read" && event["tool"] == "resources/read")
        .expect("read audit event");
    assert!(event["detail"].is_null(), "{event}");

    // Self-protect: protected path is denied and never logged.
    let self_harness = harness(|_| {});
    let protected_path = self_harness.proxy.audit.path().to_path_buf();
    let response = call(
        &self_harness.proxy,
        "read_file",
        json!({"path": protected_path}),
    )
    .await;
    assert_eq!(response["error"]["code"], -32001);
    let events = audit_events(self_harness.proxy.audit.path());
    let event = events
        .iter()
        .find(|event| event["rule"] == "self_protect")
        .expect("self-protect audit event");
    assert_eq!(event["outcome"], "denied");
    assert_v2_common(event);
    let raw = fs::read_to_string(self_harness.proxy.audit.path()).unwrap();
    let protected_text = protected_path.to_string_lossy();
    assert!(
        !raw.contains(protected_text.as_ref()),
        "protected path leaked into audit.jsonl"
    );

    // arg_constraints: stable rule id with server/tool/#index.
    let arg_harness = harness(|config| {
        config.servers.get_mut("mock").unwrap().arg_constraints = vec![ArgConstraint {
            tool: "read_file".into(),
            pointer: "/path".into(),
            deny_regex: "/secret/".into(),
        }];
    });
    let sent_path = "/repo/secret/data.txt";
    let response = call(&arg_harness.proxy, "read_file", json!({"path": sent_path})).await;
    assert_eq!(response["error"]["code"], -32001);
    let events = audit_events(arg_harness.proxy.audit.path());
    let event = events
        .iter()
        .find(|event| event["rule"] == "arg_constraints[mock/read_file#0]")
        .expect("arg_constraints audit event");
    assert_v2_common(event);
    let raw = fs::read_to_string(arg_harness.proxy.audit.path()).unwrap();
    assert!(
        !raw.contains(sent_path),
        "argument path leaked into audit.jsonl"
    );

    // Lockfile quarantine.
    let lock_harness = harness_with_lockfile(
        |_| {},
        Lockfile {
            version: 1,
            ..Lockfile::default()
        },
    );
    let response = call(&lock_harness.proxy, "echo", json!({})).await;
    assert_eq!(response["error"]["code"], -32001);
    let events = audit_events(lock_harness.proxy.audit.path());
    let event = events
        .iter()
        .find(|event| event["rule"] == "lockfile:quarantine")
        .expect("lockfile quarantine audit event");
    assert_v2_common(event);

    // Taint deny: rule index plus session labels, and allowed call has
    // upstream_request_id/upstream_ms for comparison.
    let taint_harness = harness(|config| {
        config.servers.get_mut("mock").unwrap().labels = vec!["private".into(), "egress".into()];
        config.taint.rules = vec![TaintRule {
            when_tainted: vec!["private".into()],
            on_target: vec!["egress".into()],
            action: "deny".into(),
            exempt_tools: Vec::new(),
        }];
    });
    let allowed = call(&taint_harness.proxy, "echo", json!({})).await;
    assert_eq!(allowed["result"]["content"][0]["text"], "ok");
    let events = audit_events(taint_harness.proxy.audit.path());
    let allowed_event = events
        .iter()
        .find(|event| event["outcome"] == "allowed" && event["action"] == "call")
        .expect("allowed call audit event");
    assert_v2_common(allowed_event);
    assert!(allowed_event["upstream_request_id"].is_string());
    assert!(allowed_event["upstream_ms"].is_number());
    let response = call(&taint_harness.proxy, "echo", json!({})).await;
    assert_eq!(response["error"]["code"], -32001);
    let events = audit_events(taint_harness.proxy.audit.path());
    let event = events
        .iter()
        .find(|event| event["rule"] == "taint[0]" && event["outcome"] == "denied")
        .expect("taint deny audit event");
    assert_v2_common(event);
    let labels = event["session_labels"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(Value::as_str)
        .collect::<Vec<_>>();
    assert!(labels.contains(&"private"), "{event}");
    assert!(labels.contains(&"egress"), "{event}");

    // Unknown method.
    let unknown_harness = harness(|_| {});
    let response = unknown_harness
        .proxy
        .handle(json!({"jsonrpc":"2.0","id":99,"method":"bogus/method"}))
        .await;
    assert_eq!(response[0]["error"]["code"], -32601);
    let events = audit_events(unknown_harness.proxy.audit.path());
    let event = events
        .iter()
        .find(|event| event["rule"] == "unknown_method")
        .expect("unknown method audit event");
    assert_eq!(event["outcome"], "denied");
    assert_eq!(event["tool"], "bogus/method");
    assert_v2_common(event);

    // Unsafe/long client method names are not echoed into audit.
    let long_method = format!("evil method {} {}", "x".repeat(200), SECRET);
    let response = unknown_harness
        .proxy
        .handle(json!({"jsonrpc":"2.0","id":100,"method":long_method}))
        .await;
    assert_eq!(response[0]["error"]["code"], -32601);
    let raw = fs::read_to_string(unknown_harness.proxy.audit.path()).unwrap();
    assert!(!raw.contains(SECRET));
    assert!(!raw.contains(&"x".repeat(65)));
    let events = audit_events(unknown_harness.proxy.audit.path());
    let event = events
        .iter()
        .rev()
        .find(|event| event["rule"] == "unknown_method")
        .expect("unknown method audit event");
    assert!(event["tool"].is_null(), "{event}");
}
