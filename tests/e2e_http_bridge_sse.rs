use mcp_policyproxy::{
    bridge::{CircuitBreaker, CircuitState},
    config::ServerConfig,
    upstream::UpstreamManager,
};
use serde_json::{Value, json};
use std::{
    collections::HashMap,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
};

struct MockRequest {
    path: String,
    headers: HashMap<String, String>,
    body: Value,
}

#[tokio::test]
async fn real_http_bridge_sse_sessions_headers_and_breaker_recovery() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let slow_calls = Arc::new(AtomicUsize::new(0));
    let initialized_requests = Arc::new(AtomicUsize::new(0));
    let expire_inits = Arc::new(AtomicUsize::new(0));
    let counts = Arc::clone(&slow_calls);
    let initialized = Arc::clone(&initialized_requests);
    let expirations = Arc::clone(&expire_inits);
    tokio::spawn(async move {
        loop {
            let Ok((socket, _)) = listener.accept().await else {
                break;
            };
            let counts = Arc::clone(&counts);
            let initialized = Arc::clone(&initialized);
            let expirations = Arc::clone(&expirations);
            tokio::spawn(async move {
                serve_request(socket, counts, initialized, expirations).await;
            });
        }
    });

    let manager = UpstreamManager::with_durations(
        Duration::from_secs(1),
        Duration::from_secs(1),
        3,
        Duration::from_secs(1),
    );

    // ---- 2026-07-28 one-way bridge with SSE responses -----------------
    let mut bridge = http_config(format!("http://{address}/mcp"));
    bridge.protocol = "2026-07-28".into();

    let discovered = manager
        .call("mock", &bridge, "tools/list", json!({}), json!(7))
        .await
        .unwrap();
    assert_eq!(discovered["id"], 7);
    assert_eq!(discovered["result"]["tools"][0]["name"], "read_file");
    // Intermediate SSE progress events are surfaced as notifications while
    // only the final JSON-RPC response is returned to the caller.
    let notifications = manager.take_notifications().await;
    assert_eq!(notifications.len(), 1);
    assert_eq!(notifications[0].1["method"], "notifications/progress");

    let called = manager
        .call(
            "mock",
            &bridge,
            "tools/call",
            json!({"name":"mock__read_file","arguments":{"path":"a.txt"}}),
            json!(8),
        )
        .await
        .unwrap();
    assert_eq!(called["result"]["content"][0]["text"], "ok");

    // The client's `notifications/initialized` is swallowed for a
    // 2026-07-28 upstream and never forwarded.
    let swallowed = manager
        .call(
            "mock",
            &bridge,
            "notifications/initialized",
            json!({}),
            Value::Null,
        )
        .await
        .unwrap();
    assert!(swallowed.get("result").is_some());
    assert_eq!(initialized_requests.load(Ordering::SeqCst), 0);

    // ---- 2025-11-25 stateful JSON ------------------------------------
    let classic = http_config(format!("http://{address}/classic"));
    let json_list = manager
        .call("classic", &classic, "tools/list", json!({}), json!(9))
        .await
        .unwrap();
    assert_eq!(json_list["result"]["tools"][0]["name"], "classic_tool");

    // ---- 2025-11-25 stateful SSE -------------------------------------
    let sse = http_config(format!("http://{address}/classic-sse"));
    let sse_list = manager
        .call("sse", &sse, "tools/list", json!({}), json!(10))
        .await
        .unwrap();
    assert_eq!(sse_list["result"]["tools"][0]["name"], "sse_tool");
    let notifications = manager.take_notifications().await;
    assert_eq!(notifications.len(), 1);
    assert_eq!(notifications[0].1["method"], "notifications/progress");

    // ---- HTTP session loss (404) -> re-initialize and retry once --------
    let expire = http_config(format!("http://{address}/expire"));
    let after_restart = manager
        .call("expire", &expire, "tools/list", json!({}), json!(13))
        .await
        .unwrap();
    assert_eq!(after_restart["result"]["tools"][0]["name"], "after_restart");
    assert!(
        expire_inits.load(Ordering::SeqCst) >= 2,
        "proxy did not re-initialize after the 404 session loss"
    );
    let split_manager = UpstreamManager::with_durations(
        Duration::from_millis(25),
        Duration::from_secs(1),
        5,
        Duration::from_secs(1),
    );
    let mut split = http_config(format!("http://{address}/split"));
    split.protocol = "2026-07-28".into();
    let list_timeout = split_manager
        .call("split", &split, "tools/list", json!({}), json!(11))
        .await
        .unwrap_err();
    assert!(
        list_timeout.contains("error sending request"),
        "{list_timeout}"
    );
    let call_ok = split_manager
        .call(
            "split",
            &split,
            "tools/call",
            json!({"name":"x"}),
            json!(12),
        )
        .await
        .unwrap();
    assert_eq!(call_ok["result"]["ok"], true);

    // ---- HTTP 4xx never trips the breaker ----------------------------
    let mut broken = http_config(format!("http://{address}/reject"));
    broken.protocol = "2026-07-28".into();
    for id in 0..5 {
        let error = manager
            .call("reject", &broken, "tools/list", json!({}), json!(id))
            .await
            .unwrap_err();
        assert!(
            error.contains("upstream HTTP 400"),
            "unexpected error: {error}"
        );
    }

    // ---- 3x timeout -> open -> half-open single-probe recovery -------
    let flaky_manager = UpstreamManager::with_durations(
        Duration::from_millis(25),
        Duration::from_millis(25),
        3,
        Duration::from_millis(100),
    );
    let mut flaky = http_config(format!("http://{address}/flaky"));
    flaky.protocol = "2026-07-28".into();
    for id in 1..=3 {
        assert!(
            flaky_manager
                .call(
                    "flaky",
                    &flaky,
                    "tools/call",
                    json!({"name":"teapot__slow"}),
                    json!(id)
                )
                .await
                .is_err()
        );
    }
    let opened = flaky_manager
        .call(
            "flaky",
            &flaky,
            "tools/call",
            json!({"name":"teapot__slow"}),
            json!(4),
        )
        .await
        .unwrap_err();
    assert!(opened.contains("circuit breaker is open"), "{opened}");
    tokio::time::sleep(Duration::from_millis(120)).await;
    assert!(
        flaky_manager
            .call(
                "flaky",
                &flaky,
                "tools/call",
                json!({"name":"teapot__slow"}),
                json!(5)
            )
            .await
            .is_ok()
    );

    // A JSON-RPC application error is not a transport failure.
    let applied = flaky_manager
        .call("flaky", &flaky, "tools/error", json!({}), json!(6))
        .await
        .unwrap();
    assert_eq!(applied["error"]["code"], -32601);
    assert!(
        flaky_manager
            .call("flaky", &flaky, "tools/call", json!({"name":"x"}), json!(7))
            .await
            .is_ok()
    );

    // A successful tools/list must not reset the tool-call failure streak.
    let reset_manager = UpstreamManager::with_durations(
        Duration::from_secs(1),
        Duration::from_millis(25),
        3,
        Duration::from_secs(1),
    );
    let reset = http_config(format!("http://{address}/breaker"));
    for id in 1..=2 {
        assert!(
            reset_manager
                .call(
                    "reset",
                    &reset,
                    "tools/call",
                    json!({"name":"slow"}),
                    json!(id)
                )
                .await
                .is_err()
        );
    }
    assert!(
        reset_manager
            .call("reset", &reset, "tools/list", json!({}), json!(3))
            .await
            .is_ok()
    );
    assert!(
        reset_manager
            .call(
                "reset",
                &reset,
                "tools/call",
                json!({"name":"slow"}),
                json!(4)
            )
            .await
            .is_err()
    );
    let opened = reset_manager
        .call(
            "reset",
            &reset,
            "tools/call",
            json!({"name":"slow"}),
            json!(5),
        )
        .await
        .unwrap_err();
    assert!(opened.contains("circuit breaker is open"), "{opened}");

    let mut breaker = CircuitBreaker::new(2, Duration::ZERO);
    breaker.transport_failure();
    breaker.transport_failure();
    assert_eq!(breaker.state(), CircuitState::HalfOpen);
    assert!(breaker.permit());
    assert!(!breaker.permit());
    breaker.success();
    assert_eq!(breaker.state(), CircuitState::Closed);
}

fn http_config(url: String) -> ServerConfig {
    ServerConfig {
        transport: "http".into(),
        url: Some(url),
        ..ServerConfig::default()
    }
}

fn header_is(headers: &HashMap<String, String>, name: &str, expected: &str) -> bool {
    headers.get(name).map(String::as_str) == Some(expected)
}

async fn serve_request(
    mut socket: TcpStream,
    slow_calls: Arc<AtomicUsize>,
    initialized_requests: Arc<AtomicUsize>,
    expire_inits: Arc<AtomicUsize>,
) {
    let Some(request) = read_request(&mut socket).await else {
        return;
    };
    let path = request.path.as_str();
    let method = request.body["method"].as_str().unwrap_or("");
    let headers = &request.headers;
    let id = &request.body["id"];

    // Enforce exact protocol metadata on the 2026-07-28 mock and answer
    // with HTTP 400 (never a JSON-RPC error) on any mismatch.
    if matches!(path, "/mcp" | "/flaky" | "/split") {
        if !header_is(headers, "mcp-protocol-version", "2026-07-28") {
            return bad_request(&mut socket, "bad protocol version").await;
        }
        if method != "server/discover" && !header_is(headers, "mcp-method", method) {
            return bad_request(&mut socket, "bad Mcp-Method").await;
        }
    }

    let response = match (path, method) {
        ("/mcp" | "/flaky" | "/split", "server/discover") => {
            if !header_is(headers, "mcp-method", "server/discover")
                || headers.contains_key("mcp-name")
            {
                return bad_request(&mut socket, "bad discover headers").await;
            }
            json!({
                "jsonrpc":"2.0","id":id,
                "result":{
                    "serverInfo":{"name":"mock","version":"1"},
                    "instructions":"trusted",
                    "capabilities":{"tools":{}}
                }
            })
        }
        ("/mcp", "notifications/initialized") => {
            initialized_requests.fetch_add(1, Ordering::SeqCst);
            return bad_request(&mut socket, "initialized must be swallowed").await;
        }
        ("/mcp", "tools/list") => {
            if request.body["params"]["_meta"]["protocolVersion"] != "2026-07-28"
                || headers.contains_key("mcp-name")
                || !header_is(headers, "mcp-session-id", "session-123")
            {
                return bad_request(&mut socket, "bad tools/list metadata").await;
            }
            let events = format!(
                "event: message\r\ndata: {}\r\n\r\nevent: message\r\ndata: {}\r\n\r\n",
                json!({"jsonrpc":"2.0","method":"notifications/progress","params":{"progress":1}}),
                json!({"jsonrpc":"2.0","id":id,"result":{"tools":[{"name":"read_file","inputSchema":{"type":"object"}}]}})
            );
            return write_response(
                &mut socket,
                200,
                "text/event-stream",
                events.as_bytes(),
                Some("session-123"),
            )
            .await;
        }
        ("/mcp", "tools/call") if request.body["params"]["name"] == "read_file" => {
            if !header_is(headers, "mcp-name", "read_file")
                || request.body["params"]["_meta"]["protocolVersion"] != "2026-07-28"
                || !header_is(headers, "mcp-session-id", "session-123")
            {
                return bad_request(&mut socket, "bad tools/call metadata").await;
            }
            json!({"jsonrpc":"2.0","id":id,"result":{"content":[{"type":"text","text":"ok"}]}})
        }
        ("/split", "tools/list") => {
            tokio::time::sleep(Duration::from_millis(100)).await;
            json!({"jsonrpc":"2.0","id":id,"result":{"tools":[]}})
        }
        ("/split", "tools/call") => {
            tokio::time::sleep(Duration::from_millis(50)).await;
            json!({"jsonrpc":"2.0","id":id,"result":{"ok":true}})
        }
        ("/flaky", "tools/call") => {
            let name = request.body["params"]["name"].as_str().unwrap_or("");
            if !header_is(headers, "mcp-name", name) {
                return bad_request(&mut socket, "bad Mcp-Name").await;
            }
            let attempt = slow_calls.fetch_add(1, Ordering::SeqCst);
            if attempt < 3 {
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            json!({"jsonrpc":"2.0","id":id,"result":{"ok":true}})
        }
        ("/flaky", "tools/error") => {
            json!({"jsonrpc":"2.0","id":id,"error":{"code":-32601,"message":"denied"}})
        }
        ("/classic", "initialize") => {
            if request.body["params"]["protocolVersion"] != "2025-11-25" {
                return bad_request(&mut socket, "bad initialize version").await;
            }
            json!({
                "jsonrpc":"2.0","id":id,
                "result":{"protocolVersion":"2025-11-25","serverInfo":{"name":"classic","version":"1"}}
            })
        }
        ("/classic" | "/classic-sse", "notifications/initialized") => {
            return write_response(
                &mut socket,
                202,
                "application/json",
                b"",
                Some("session-123"),
            )
            .await;
        }
        ("/classic", "tools/list") => {
            if !header_is(headers, "mcp-session-id", "session-123") {
                return bad_request(&mut socket, "missing session id").await;
            }
            json!({"jsonrpc":"2.0","id":id,"result":{"tools":[{"name":"classic_tool"}]}})
        }
        ("/classic-sse", "initialize") => {
            json!({
                "jsonrpc":"2.0","id":id,
                "result":{"protocolVersion":"2025-11-25","serverInfo":{"name":"sse","version":"1"}}
            })
        }
        ("/classic-sse", "tools/list") => {
            if !header_is(headers, "mcp-session-id", "session-123") {
                return bad_request(&mut socket, "missing session id").await;
            }
            let events = format!(
                "event: message\ndata: {}\n\nevent: message\ndata: {}\n\n",
                json!({"jsonrpc":"2.0","method":"notifications/progress","params":{"progress":2}}),
                json!({"jsonrpc":"2.0","id":id,"result":{"tools":[{"name":"sse_tool"}]}})
            );
            return write_response(
                &mut socket,
                200,
                "text/event-stream",
                events.as_bytes(),
                Some("session-123"),
            )
            .await;
        }
        ("/expire", "initialize") => {
            let count = expire_inits.fetch_add(1, Ordering::SeqCst);
            let session = if count == 0 { "stale" } else { "fresh" };
            return write_response(
                &mut socket,
                200,
                "application/json",
                &serde_json::to_vec(&json!({
                    "jsonrpc":"2.0","id":id,
                    "result":{"protocolVersion":"2025-11-25","serverInfo":{"name":"expire","version":"1"}}
                }))
                .unwrap(),
                Some(session),
            )
            .await;
        }
        ("/expire", "notifications/initialized") => {
            return write_response(&mut socket, 202, "application/json", b"", None).await;
        }
        ("/expire", "tools/list") => {
            if !header_is(headers, "mcp-session-id", "fresh") {
                return write_response(&mut socket, 404, "text/plain", b"unknown session", None)
                    .await;
            }
            json!({"jsonrpc":"2.0","id":id,"result":{"tools":[{"name":"after_restart"}]}})
        }
        ("/breaker", "initialize") => {
            json!({
                "jsonrpc":"2.0","id":id,
                "result":{"protocolVersion":"2025-11-25","serverInfo":{"name":"breaker","version":"1"}}
            })
        }
        ("/breaker", "notifications/initialized") => {
            return write_response(
                &mut socket,
                202,
                "application/json",
                b"",
                Some("session-123"),
            )
            .await;
        }
        ("/breaker", "tools/list") => {
            json!({"jsonrpc":"2.0","id":id,"result":{"tools":[]}})
        }
        ("/breaker", "tools/call") => {
            tokio::time::sleep(Duration::from_millis(100)).await;
            json!({"jsonrpc":"2.0","id":id,"result":{"ok":true}})
        }
        ("/reject", _) => {
            return bad_request(&mut socket, "unexpected method").await;
        }
        _ => {
            return bad_request(&mut socket, "unexpected route").await;
        }
    };
    write_response(
        &mut socket,
        200,
        "application/json",
        &serde_json::to_vec(&response).unwrap(),
        Some("session-123"),
    )
    .await;
}

async fn bad_request(socket: &mut TcpStream, reason: &str) {
    write_response(
        socket,
        400,
        "text/plain",
        reason.as_bytes(),
        Some("session-123"),
    )
    .await;
}

async fn read_request(socket: &mut TcpStream) -> Option<MockRequest> {
    let mut bytes = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        let read = socket.read(&mut chunk).await.ok()?;
        if read == 0 {
            return None;
        }
        bytes.extend_from_slice(&chunk[..read]);
        let Some(end) = bytes.windows(4).position(|w| w == b"\r\n\r\n") else {
            continue;
        };
        let header_end = end + 4;
        let header_text = std::str::from_utf8(&bytes[..end]).ok()?;
        let mut lines = header_text.lines();
        let path = lines
            .next()?
            .split_whitespace()
            .nth(1)
            .unwrap_or("/")
            .to_owned();
        let headers = lines
            .filter_map(|line| line.split_once(':'))
            .map(|(key, value)| (key.trim().to_ascii_lowercase(), value.trim().to_owned()))
            .collect::<HashMap<_, _>>();
        let content_length = headers
            .get("content-length")
            .and_then(|value| value.parse::<usize>().ok())
            .unwrap_or(0);
        if bytes.len() < header_end + content_length {
            continue;
        }
        let body = serde_json::from_slice(&bytes[header_end..header_end + content_length]).ok()?;
        return Some(MockRequest {
            path,
            headers,
            body,
        });
    }
}

async fn write_response(
    socket: &mut TcpStream,
    status: u16,
    content_type: &str,
    body: &[u8],
    session_id: Option<&str>,
) {
    let reason = match status {
        200 => "OK",
        202 => "Accepted",
        400 => "Bad Request",
        _ => "Error",
    };
    let mut headers = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n",
        body.len()
    );
    if let Some(session_id) = session_id {
        headers.push_str(&format!("Mcp-Session-Id: {session_id}\r\n"));
    }
    headers.push_str("\r\n");
    let _ = socket.write_all(headers.as_bytes()).await;
    let _ = socket.write_all(body).await;
    let _ = socket.flush().await;
}
