// Mock upstreams in this suite are POSIX shell scripts.
#![cfg(unix)]

use mcp_policyproxy::{
    client::ClientRpc,
    config::{Config, ServerConfig, TaintRule},
    lockfile::Lockfile,
    proxy::Proxy,
};
use serde_json::{Value, json};
use std::{collections::BTreeMap, path::Path, sync::Arc, time::Duration};
use tokio::sync::mpsc;

const CONFIRM_SERVER: &str = r#"
while IFS= read -r line; do
  id=$(printf '%s' "$line" | sed -n 's/.*"id":\([0-9][0-9]*\).*/\1/p')
  case "$line" in
    *'"id":"mcp-policyproxy-init"'*)
      printf '%s\n' '{"jsonrpc":"2.0","id":"mcp-policyproxy-init","result":{"instructions":"trusted"}}'
      ;;
    *'"method":"tools/list"'*)
      printf '%s\n' "{\"jsonrpc\":\"2.0\",\"id\":$id,\"result\":{\"tools\":[{\"name\":\"danger\",\"description\":\"d\",\"inputSchema\":{\"type\":\"object\"}}]}}"
      ;;
    *'"method":"tools/call"'*)
      printf '%s\n' "{\"jsonrpc\":\"2.0\",\"id\":$id,\"result\":{\"content\":[{\"type\":\"text\",\"text\":\"called\"}]}}"
      ;;
  esac
done
"#;

fn confirm_config() -> Config {
    let server = ServerConfig {
        cmd: vec!["sh".into(), "-c".into(), CONFIRM_SERVER.into()],
        labels: vec!["private".into(), "egress".into()],
        ..ServerConfig::default()
    };
    let mut config = Config {
        servers: BTreeMap::from([("mock".into(), server)]),
        ..Config::default()
    };
    config.lazy_loading.mode = "off".into();
    config.taint.rules = vec![TaintRule {
        when_tainted: vec!["private".into()],
        on_target: vec!["egress".into()],
        action: "confirm".into(),
        exempt_tools: Vec::new(),
    }];
    config
}

fn confirm_lockfile() -> Lockfile {
    let mut lockfile = Lockfile {
        version: 1,
        ..Lockfile::default()
    };
    lockfile
        .pin_tool(
            "mock",
            &json!({"name":"danger","description":"d","inputSchema":{"type":"object"}}),
        )
        .unwrap();
    lockfile
        .pin_surface("mock", "instructions", &json!("trusted"))
        .unwrap();
    lockfile
}

fn proxy(dir: &Path, timeout_ms: u64) -> (Proxy, Arc<ClientRpc>, mpsc::UnboundedReceiver<Value>) {
    proxy_with_timeouts(dir, timeout_ms, timeout_ms)
}

fn proxy_with_timeouts(
    dir: &Path,
    call_timeout_ms: u64,
    elicitation_timeout_ms: u64,
) -> (Proxy, Arc<ClientRpc>, mpsc::UnboundedReceiver<Value>) {
    let mut config = confirm_config();
    config.defaults.call_timeout_ms = call_timeout_ms;
    config.defaults.elicitation_timeout_ms = elicitation_timeout_ms;
    let mut proxy = Proxy::new(config, confirm_lockfile(), dir.join("policy.yaml"));
    let (tx, rx) = mpsc::unbounded_channel();
    let client = ClientRpc::new(tx);
    proxy.client_rpc = Some(Arc::clone(&client));
    (proxy, client, rx)
}

async fn initialize(proxy: &Proxy, elicitation: bool) {
    let capabilities = if elicitation {
        json!({"elicitation":{}})
    } else {
        json!({})
    };
    let output = proxy
        .handle(json!({
            "jsonrpc":"2.0","id":1,"method":"initialize",
            "params":{"protocolVersion":"2025-11-25","capabilities":capabilities}
        }))
        .await;
    assert!(output[0].get("result").is_some());
    // Simulate a prior private read so the confirm rule becomes active.
    proxy.session.lock().await.labels.insert("private".into());
}

async fn call_danger(proxy: &Proxy) -> Value {
    proxy
        .handle(json!({
            "jsonrpc":"2.0","id":10,"method":"tools/call",
            "params":{"name":"mock__danger","arguments":{}}
        }))
        .await
        .into_iter()
        .find(|message| message.get("id") == Some(&json!(10)))
        .expect("tools/call response")
}

#[tokio::test]
async fn elicitation_accepts_declines_cancels_and_times_out() {
    let (outgoing_tx, mut outgoing_rx) = mpsc::unbounded_channel();
    let client = ClientRpc::new(outgoing_tx);

    let accept_client = Arc::clone(&client);
    let accepted = tokio::spawn(async move {
        accept_client
            .request(
                "elicitation/create",
                json!({"message":"approve?","requestedSchema":{"type":"object"}}),
                Duration::from_secs(1),
            )
            .await
    });
    let request = outgoing_rx.recv().await.unwrap();
    assert_eq!(request["method"], "elicitation/create");
    assert!(
        client
            .dispatch_response(&json!({
                "jsonrpc":"2.0","id":request["id"],
                "result":{"action":"accept","content":{"approved":true}}
            }))
            .await
    );
    assert_eq!(
        accepted.await.unwrap().unwrap()["result"]["action"],
        "accept"
    );

    let decline_client = Arc::clone(&client);
    let declined = tokio::spawn(async move {
        decline_client
            .request(
                "elicitation/create",
                json!({"message":"approve?","requestedSchema":{"type":"object"}}),
                Duration::from_secs(1),
            )
            .await
    });
    let request = outgoing_rx.recv().await.unwrap();
    assert!(
        client
            .dispatch_response(&json!({
                "jsonrpc":"2.0","id":request["id"],"result":{"action":"decline"}
            }))
            .await
    );
    assert_eq!(
        declined.await.unwrap().unwrap()["result"]["action"],
        "decline"
    );

    let cancel_client = Arc::clone(&client);
    let cancelled = tokio::spawn(async move {
        cancel_client
            .request(
                "elicitation/create",
                json!({"message":"approve?","requestedSchema":{"type":"object"}}),
                Duration::from_secs(1),
            )
            .await
    });
    let request = outgoing_rx.recv().await.unwrap();
    assert!(
        client
            .dispatch_response(&json!({
                "jsonrpc":"2.0","method":"notifications/cancelled",
                "params":{"requestId":request["id"]}
            }))
            .await
    );
    assert!(cancelled.await.unwrap().unwrap().get("error").is_some());

    assert!(
        client
            .request(
                "elicitation/create",
                json!({"message":"approve?","requestedSchema":{"type":"object"}}),
                Duration::from_millis(1),
            )
            .await
            .is_none()
    );
    let timed_out_request = outgoing_rx.recv().await.unwrap();
    let cancellation = outgoing_rx.recv().await.unwrap();
    assert_eq!(cancellation["method"], "notifications/cancelled");
    assert_eq!(cancellation["params"]["requestId"], timed_out_request["id"]);
    // A late reply to the timed-out request is swallowed, not treated as a
    // new client request.
    assert!(
        client
            .dispatch_response(&json!({
                "jsonrpc":"2.0","id":timed_out_request["id"],"result":{"action":"accept"}
            }))
            .await
    );
}

#[tokio::test]
async fn confirm_uses_elicitation_and_denies_without_capability() {
    let dir = tempfile::tempdir().unwrap();

    // Accept with approved=true -> the tool call proceeds.
    let (proxy, client, mut rx) = self::proxy(dir.path(), 1_000);
    initialize(&proxy, true).await;
    let responder = tokio::spawn(async move {
        let request = rx.recv().await.expect("elicitation request");
        assert_eq!(request["method"], "elicitation/create");
        assert!(
            request["params"]["message"]
                .as_str()
                .unwrap()
                .contains("mock__danger")
        );
        assert!(
            client
                .dispatch_response(&json!({
                    "jsonrpc":"2.0","id":request["id"],
                    "result":{"action":"accept","content":{"approved":true}}
                }))
                .await
        );
    });
    let response = call_danger(&proxy).await;
    assert_eq!(response["result"]["content"][0]["text"], "called");
    responder.await.unwrap();

    // Accept with approved=false (user unticks the box) -> denied.
    let (proxy, client, mut rx) = self::proxy(dir.path(), 1_000);
    initialize(&proxy, true).await;
    let responder = tokio::spawn(async move {
        let request = rx.recv().await.expect("elicitation request");
        assert!(
            client
                .dispatch_response(&json!({
                    "jsonrpc":"2.0","id":request["id"],
                    "result":{"action":"accept","content":{"approved":false}}
                }))
                .await
        );
    });
    let response = call_danger(&proxy).await;
    assert_eq!(response["error"]["code"], -32001);
    assert!(
        response["error"]["message"]
            .as_str()
            .unwrap()
            .contains("confirmation denied")
    );
    responder.await.unwrap();

    // Accept without the approved flag -> denied (fail-closed).
    let (proxy, client, mut rx) = self::proxy(dir.path(), 1_000);
    initialize(&proxy, true).await;
    let responder = tokio::spawn(async move {
        let request = rx.recv().await.expect("elicitation request");
        assert!(
            client
                .dispatch_response(&json!({
                    "jsonrpc":"2.0","id":request["id"],"result":{"action":"accept"}
                }))
                .await
        );
    });
    let response = call_danger(&proxy).await;
    assert_eq!(response["error"]["code"], -32001);
    responder.await.unwrap();

    // Decline -> the tool call is denied.
    let (proxy, client, mut rx) = self::proxy(dir.path(), 1_000);
    initialize(&proxy, true).await;
    let responder = tokio::spawn(async move {
        let request = rx.recv().await.expect("elicitation request");
        assert!(
            client
                .dispatch_response(&json!({
                    "jsonrpc":"2.0","id":request["id"],"result":{"action":"decline"}
                }))
                .await
        );
    });
    let response = call_danger(&proxy).await;
    assert_eq!(response["error"]["code"], -32001);
    assert!(
        response["error"]["message"]
            .as_str()
            .unwrap()
            .contains("confirmation denied")
    );
    responder.await.unwrap();

    // Client cancellation -> the tool call is denied.
    let (proxy, client, mut rx) = self::proxy(dir.path(), 1_000);
    initialize(&proxy, true).await;
    let responder = tokio::spawn(async move {
        let request = rx.recv().await.expect("elicitation request");
        assert!(
            client
                .dispatch_response(&json!({
                    "jsonrpc":"2.0","method":"notifications/cancelled",
                    "params":{"requestId":request["id"]}
                }))
                .await
        );
    });
    let response = call_danger(&proxy).await;
    assert_eq!(response["error"]["code"], -32001);
    responder.await.unwrap();

    // Timeout -> the tool call is denied.
    let (proxy, _client, mut rx) = self::proxy(dir.path(), 25);
    initialize(&proxy, true).await;
    let response = call_danger(&proxy).await;
    assert_eq!(response["error"]["code"], -32001);
    let request = rx.try_recv().expect("timed-out elicitation request");
    assert_eq!(request["method"], "elicitation/create");

    // No elicitation capability -> strict deny with no client request.
    let (proxy, _client, mut rx) = self::proxy(dir.path(), 1_000);
    initialize(&proxy, false).await;
    let response = call_danger(&proxy).await;
    assert_eq!(response["error"]["code"], -32001);
    assert!(
        response["error"]["message"]
            .as_str()
            .unwrap()
            .contains("taint policy")
    );
    assert!(
        rx.try_recv().is_err(),
        "confirm must never touch the client without elicitation capability"
    );
}

#[tokio::test]
async fn elicitation_timeout_is_separate_from_call_timeout() {
    let dir = tempfile::tempdir().unwrap();
    // Tool call timeout is tiny, human approval gets a longer budget.
    let (proxy, _client, mut rx) = proxy_with_timeouts(dir.path(), 25, 250);
    initialize(&proxy, true).await;
    let started = std::time::Instant::now();
    let response = call_danger(&proxy).await;
    let elapsed = started.elapsed();
    assert_eq!(response["error"]["code"], -32001);
    assert!(
        elapsed >= Duration::from_millis(200),
        "elicitation must use elicitation_timeout_ms, waited only {elapsed:?}"
    );
    let request = rx.try_recv().expect("timed-out elicitation request");
    assert_eq!(request["method"], "elicitation/create");
}

#[tokio::test]
async fn upstream_initiated_requests_are_denied() {
    let dir = tempfile::tempdir().unwrap();
    let denied = dir.path().join("denied.jsonl");
    let script = format!(
        r#"
while IFS= read -r line; do
  id=$(printf '%s' "$line" | sed -n 's/.*"id":\([0-9][0-9]*\).*/\1/p')
  case "$line" in
    *'"id":"mcp-policyproxy-init"'*)
      printf '%s\n' '{{"jsonrpc":"2.0","id":"mcp-policyproxy-init","result":{{}}}}'
      ;;
    *'"method":"tools/list"'*)
      printf '%s\n' '{{"jsonrpc":"2.0","id":99,"method":"sampling/createMessage","params":{{}}}}'
      printf '%s\n' '{{"jsonrpc":"2.0","id":100,"method":"elicitation/create","params":{{}}}}'
      printf '%s\n' '{{"jsonrpc":"2.0","id":101,"method":"roots/list","params":{{}}}}'
      printf '%s\n' "{{\"jsonrpc\":\"2.0\",\"id\":$id,\"result\":{{\"tools\":[]}}}}"
      ;;
    *'"id":99'*|*'"id":100'*|*'"id":101'*)
      printf '%s\n' "$line" >> "{}"
      ;;
  esac
done
"#,
        denied.display()
    );
    let server = ServerConfig {
        cmd: vec!["sh".into(), "-c".into(), script],
        ..ServerConfig::default()
    };
    let mut config = Config {
        servers: BTreeMap::from([("mock".into(), server)]),
        ..Config::default()
    };
    config.lazy_loading.mode = "off".into();
    let proxy = Proxy::new(config, Lockfile::default(), dir.path().join("policy.yaml"));

    let output = proxy
        .handle(json!({"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}))
        .await;
    assert!(
        output.iter().all(|message| !matches!(
            message.get("method").and_then(Value::as_str),
            Some("sampling/createMessage" | "elicitation/create" | "roots/list")
        )),
        "server-to-client requests must never reach the client: {output:?}"
    );

    let mut lines = Vec::new();
    for _ in 0..200 {
        if let Ok(text) = std::fs::read_to_string(&denied) {
            lines = text.lines().map(str::to_owned).collect();
            if lines.len() >= 3 {
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(
        lines.len(),
        3,
        "upstream did not receive 3 denials: {lines:?}"
    );
    for line in lines {
        let response: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(response["error"]["code"], -32601);
    }
    proxy.upstreams.shutdown().await;
}

fn audit_events(dir: &Path) -> Vec<Value> {
    std::fs::read_to_string(dir.join("audit.jsonl"))
        .unwrap_or_default()
        .lines()
        .filter_map(|line| serde_json::from_str(line).ok())
        .collect()
}

fn last_call_event(dir: &Path) -> Value {
    audit_events(dir)
        .into_iter()
        .rev()
        .find(|event| event["action"] == "call" && event["tool"] == "danger")
        .expect("call audit event")
}

fn assert_elicitation_event(event: &Value, outcome: &str, expected_outcome: &str) {
    assert_eq!(event["schema"], 2, "{event}");
    assert!(event["ts_ms"].as_u64().unwrap_or(0) > 0, "{event}");
    assert_eq!(event["elicitation"], expected_outcome, "{event}");
    assert_eq!(event["rule"], "taint[0]", "{event}");
    assert_eq!(event["outcome"], outcome, "{event}");
    assert!(
        event["request_id"]
            .as_str()
            .is_some_and(|id| id.len() == 64 && id != "10"),
        "raw client id must not be logged: {event}"
    );
    assert!(event["duration_ms"].is_number(), "{event}");
}

#[tokio::test]
async fn confirm_elicitation_outcomes_are_recorded_in_audit_v2() {
    // Approved.
    let dir = tempfile::tempdir().unwrap();
    let (proxy, client, mut rx) = self::proxy(dir.path(), 1_000);
    initialize(&proxy, true).await;
    let responder = tokio::spawn(async move {
        let request = rx.recv().await.expect("elicitation request");
        assert!(
            client
                .dispatch_response(&json!({
                    "jsonrpc":"2.0","id":request["id"],
                    "result":{"action":"accept","content":{"approved":true}}
                }))
                .await
        );
    });
    let response = call_danger(&proxy).await;
    assert_eq!(response["result"]["content"][0]["text"], "called");
    responder.await.unwrap();
    let event = last_call_event(dir.path());
    assert_elicitation_event(&event, "allowed", "approved");
    assert!(
        event["session_labels"]
            .as_array()
            .unwrap()
            .contains(&json!("private")),
        "approved elicitation must keep session_labels: {event}"
    );
    assert!(event["upstream_request_id"].is_string(), "{event}");
    assert!(event["upstream_ms"].is_number(), "{event}");

    // Declined.
    let dir = tempfile::tempdir().unwrap();
    let (proxy, client, mut rx) = self::proxy(dir.path(), 1_000);
    initialize(&proxy, true).await;
    let responder = tokio::spawn(async move {
        let request = rx.recv().await.expect("elicitation request");
        assert!(
            client
                .dispatch_response(&json!({
                    "jsonrpc":"2.0","id":request["id"],"result":{"action":"decline"}
                }))
                .await
        );
    });
    let response = call_danger(&proxy).await;
    assert_eq!(response["error"]["code"], -32001);
    responder.await.unwrap();
    let event = last_call_event(dir.path());
    assert_elicitation_event(&event, "denied", "declined");
    assert!(
        event["session_labels"]
            .as_array()
            .unwrap()
            .contains(&json!("private")),
        "{event}"
    );

    // Timeout.
    let dir = tempfile::tempdir().unwrap();
    let (proxy, _client, mut rx) = proxy_with_timeouts(dir.path(), 25, 25);
    initialize(&proxy, true).await;
    let response = call_danger(&proxy).await;
    assert_eq!(response["error"]["code"], -32001);
    assert_eq!(
        rx.try_recv().expect("elicitation request")["method"],
        "elicitation/create"
    );
    let event = last_call_event(dir.path());
    assert_elicitation_event(&event, "denied", "timeout");

    // Cancelled.
    let dir = tempfile::tempdir().unwrap();
    let (proxy, client, mut rx) = self::proxy(dir.path(), 1_000);
    initialize(&proxy, true).await;
    let responder = tokio::spawn(async move {
        let request = rx.recv().await.expect("elicitation request");
        assert!(
            client
                .dispatch_response(&json!({
                    "jsonrpc":"2.0","method":"notifications/cancelled",
                    "params":{"requestId":request["id"]}
                }))
                .await
        );
    });
    let response = call_danger(&proxy).await;
    assert_eq!(response["error"]["code"], -32001);
    responder.await.unwrap();
    let event = last_call_event(dir.path());
    assert_elicitation_event(&event, "denied", "cancelled");

    // Unsupported (client has no elicitation capability).
    let dir = tempfile::tempdir().unwrap();
    let (proxy, _client, mut rx) = self::proxy(dir.path(), 1_000);
    initialize(&proxy, false).await;
    let response = call_danger(&proxy).await;
    assert_eq!(response["error"]["code"], -32001);
    assert!(rx.try_recv().is_err());
    let event = last_call_event(dir.path());
    assert_elicitation_event(&event, "denied", "unsupported");
}
