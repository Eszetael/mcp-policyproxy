use mcp_policyproxy::{
    config::ServerConfig,
    transport::stdio::{read_bounded_line, read_frame, sanitize_stdout_line},
    upstream::UpstreamManager,
};
use serde_json::json;
use std::{fs, io::Cursor, time::Duration};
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
    assert_eq!(json!({"jsonrpc":"2.0"}).as_object().unwrap().len(), 1);
}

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
  case "$line" in
    *'"id":"mcp-policyproxy-init"'*)
      printf '%s\n' '{{"jsonrpc":"2.0","id":"mcp-policyproxy-init","result":{{}}}}'
      ;;
    *'"method":"tools/list"'*)
      printf '%s\n' '{{"jsonrpc":"2.0","id":1,"result":{{"tools":[]}}}}'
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

fn process_state(pid: u32) -> Option<char> {
    let text = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let after_name = text.rfind(')')?;
    text[after_name + 1..].chars().find(|c| !c.is_whitespace())
}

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
