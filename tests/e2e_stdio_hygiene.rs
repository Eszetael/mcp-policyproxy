use mcp_policyproxy::transport::stdio::{read_bounded_line, read_frame, sanitize_stdout_line};
#[cfg(unix)]
use mcp_policyproxy::{config::ServerConfig, upstream::UpstreamManager};
use serde_json::json;
use std::io::Cursor;
#[cfg(unix)]
use std::{fs, time::Duration};
use tokio::io::BufReader;

#[tokio::test]
async fn validates_json_rpc_and_enforces_frame_cap() {
    let mut reader = BufReader::new(Cursor::new(b"{\"jsonrpc\":\"2.0\",\"method\":\"ping\"}\n"));
    let value = read_frame(&mut reader, 1024).await.unwrap().unwrap();
    assert_eq!(value["method"], "ping");
    assert!(sanitize_stdout_line("test", br#"{"message":"logger output"}"#).is_none());

    let mut oversized = BufReader::new(Cursor::new(b"123456789\n"));
    assert!(read_frame(&mut oversized, 4).await.is_err());
    let mut bounded = BufReader::new(Cursor::new(
        b"0123456789\n{\"jsonrpc\":\"2.0\",\"method\":\"ping\"}\n",
    ));
    assert!(read_bounded_line(&mut bounded, 4).await.is_err());
    assert!(read_frame(&mut bounded, 1024).await.unwrap().is_some());
    assert!(sanitize_stdout_line("test", br#"{"jsonrpc":"1.0","method":"ping"}"#).is_none());
    // Duplicate keys and non-I-JSON numbers are rejected before verification.
    assert!(
        sanitize_stdout_line("test", br#"{"jsonrpc":"2.0","id":1,"id":2,"result":{}}"#).is_none()
    );
    assert!(
        sanitize_stdout_line(
            "test",
            br#"{"jsonrpc":"2.0","id":9007199254740993,"result":{}}"#
        )
        .is_none()
    );
    assert_eq!(json!({"jsonrpc":"2.0"}).as_object().unwrap().len(), 1);
}

#[cfg(unix)]
#[tokio::test]
async fn real_child_pino_logs_and_banner_do_not_break_the_proxy() {
    let script = r#"
printf '%s\n' '{"level":30,"time":1730000000,"pid":42,"hostname":"box","msg":"pino ready"}'
printf '%s\n' '=== MCP server banner: do not parse this ==='
while IFS= read -r line; do
  id=$(printf '%s' "$line" | sed -n 's/.*"id":\([0-9][0-9]*\).*/\1/p')
  case "$line" in
    *'"id":"mcp-policyproxy-init"'*)
      printf '%s\n' '{"jsonrpc":"2.0","id":"mcp-policyproxy-init","result":{"instructions":"trusted"}}'
      ;;
    *'"method":"tools/list"'*)
      printf '%s\n' "{\"jsonrpc\":\"2.0\",\"id\":$id,\"result\":{\"tools\":[]}}"
      ;;
  esac
done
"#;
    let config = ServerConfig {
        cmd: vec!["sh".into(), "-c".into(), script.into()],
        ..ServerConfig::default()
    };
    let manager = UpstreamManager::default();
    let listed = manager
        .call("junk", &config, "tools/list", json!({}), json!(1))
        .await
        .expect("stdout junk must be swallowed, not fail the call");
    assert_eq!(listed["result"]["tools"].as_array().unwrap().len(), 0);
    manager.shutdown().await;
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn stdio_children_are_killed_and_reaped() {
    let dir = tempfile::tempdir().unwrap();
    let child_pid = dir.path().join("child.pid");
    let grandchild_pid = dir.path().join("grandchild.pid");
    let script = format!(
        r#"
echo $$ > "{child}"
sleep 300 &
echo $! > "{grandchild}"
while IFS= read -r line; do
  id=$(printf '%s' "$line" | sed -n 's/.*"id":\([0-9][0-9]*\).*/\1/p')
  case "$line" in
    *'"id":"mcp-policyproxy-init"'*)
      printf '%s\n' '{{"jsonrpc":"2.0","id":"mcp-policyproxy-init","result":{{}}}}'
      ;;
    *'"method":"tools/list"'*)
      printf '%s\n' "{{\"jsonrpc\":\"2.0\",\"id\":$id,\"result\":{{\"tools\":[]}}}}"
      ;;
  esac
done
"#,
        child = child_pid.display(),
        grandchild = grandchild_pid.display(),
    );
    let config = ServerConfig {
        cmd: vec!["sh".into(), "-c".into(), script],
        ..ServerConfig::default()
    };
    let manager = UpstreamManager::default();

    let listed = manager
        .call("hygiene", &config, "tools/list", json!({}), json!(1))
        .await
        .unwrap();
    assert_eq!(listed["result"]["tools"].as_array().unwrap().len(), 0);

    let child = read_pid(&child_pid).await;
    let grandchild = read_pid(&grandchild_pid).await;
    assert_ne!(child, grandchild);

    manager.shutdown().await;
    drop(manager);

    // Both the direct child and its grandchild must be gone (not merely
    // zombies) after shutdown.
    assert_gone(child).await;
    assert_gone(grandchild).await;
}

#[cfg(unix)]
#[tokio::test]
async fn shared_env_file_secrets_are_not_leaked_across_children() {
    let dir = tempfile::tempdir().unwrap();
    let secrets = dir.path().join("secrets.json");
    fs::write(
        &secrets,
        br#"{"A_SECRET":"alpha-secret","B_SECRET":"beta-secret"}"#,
    )
    .unwrap();
    let script = |env_dump: &std::path::Path| {
        format!(
            r#"env > "{dump}"
while IFS= read -r line; do
  id=$(printf '%s' "$line" | sed -n 's/.*"id":\([0-9][0-9]*\).*/\1/p')
  case "$line" in
    *'"id":"mcp-policyproxy-init"'*)
      printf '%s\n' '{{"jsonrpc":"2.0","id":"mcp-policyproxy-init","result":{{}}}}'
      ;;
    *'"method":"tools/list"'*)
      printf '%s\n' "{{\"jsonrpc\":\"2.0\",\"id\":$id,\"result\":{{\"tools\":[]}}}}"
      ;;
  esac
done
"#,
            dump = env_dump.display()
        )
    };
    let dump_a = dir.path().join("a.env");
    let dump_b = dir.path().join("b.env");
    let mut env_a = std::collections::BTreeMap::new();
    env_a.insert("A_SECRET".to_string(), "${A_SECRET}".to_string());
    let mut env_b = std::collections::BTreeMap::new();
    env_b.insert("B_SECRET".to_string(), "${B_SECRET}".to_string());
    let config_a = ServerConfig {
        cmd: vec!["sh".into(), "-c".into(), script(&dump_a)],
        env: env_a,
        env_file: Some(secrets.clone()),
        ..ServerConfig::default()
    };
    let config_b = ServerConfig {
        cmd: vec!["sh".into(), "-c".into(), script(&dump_b)],
        env: env_b,
        env_file: Some(secrets.clone()),
        ..ServerConfig::default()
    };
    let manager = UpstreamManager::default();
    manager
        .call("a", &config_a, "tools/list", json!({}), json!(1))
        .await
        .unwrap();
    manager
        .call("b", &config_b, "tools/list", json!({}), json!(2))
        .await
        .unwrap();
    manager.shutdown().await;

    let env_a = fs::read_to_string(&dump_a).unwrap();
    let env_b = fs::read_to_string(&dump_b).unwrap();
    assert!(env_a.contains("A_SECRET=alpha-secret"), "{env_a}");
    assert!(
        !env_a.contains("B_SECRET"),
        "server A leaked B's env: {env_a}"
    );
    assert!(!env_a.contains("beta-secret"), "server A leaked B's secret");
    assert!(env_b.contains("B_SECRET=beta-secret"), "{env_b}");
    assert!(
        !env_b.contains("A_SECRET"),
        "server B leaked A's env: {env_b}"
    );
    assert!(
        !env_b.contains("alpha-secret"),
        "server B leaked A's secret"
    );
}

#[cfg(target_os = "linux")]
async fn read_pid(path: &std::path::Path) -> u32 {
    for _ in 0..300 {
        if let Ok(text) = fs::read_to_string(path)
            && let Ok(pid) = text.trim().parse()
        {
            return pid;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("pid file {} was never written", path.display());
}

#[cfg(target_os = "linux")]
fn process_state(pid: u32) -> Option<char> {
    let text = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let after_name = text.rfind(')')?;
    text[after_name + 1..].chars().find(|c| !c.is_whitespace())
}

#[cfg(target_os = "linux")]
async fn assert_gone(pid: u32) {
    for _ in 0..300 {
        if process_state(pid).is_none() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!(
        "process {pid} is still present with state {:?}",
        process_state(pid)
    );
}
