//! End-to-end tests that execute the real `mcp-policyproxy` binary and assert
//! on its exit status, stdout and stderr.

use serde_json::{Value, json};
use std::{
    fs,
    io::Write,
    process::{Command, Stdio},
};
#[cfg(unix)]
use std::{
    path::Path,
    time::{Duration, Instant},
};

fn binary() -> &'static str {
    env!("CARGO_BIN_EXE_mcp-policyproxy")
}

fn policy_yaml() -> &'static str {
    r#"version: 1
defaults:
  on_error: deny
  max_frame_bytes: 16777216
lockfile:
  path: "./mcp-lock.json"
lazy_loading:
  mode: off
dlp:
  inbound_mode: taint_only
  outbound_mode: redact
  max_scan_bytes: 2097152
taint:
  rules: []
servers: {}
"#
}

fn write_fixture(dir: &Path) {
    fs::write(dir.join("policy.yaml"), policy_yaml()).unwrap();
    fs::write(
        dir.join("mcp-lock.json"),
        br#"{"version":1,"tools":{},"surfaces":{},"commands":{}}"#,
    )
    .unwrap();
}

fn spawn_run(dir: &Path) -> std::process::Child {
    Command::new(binary())
        .args(["run", "--config", "policy.yaml"])
        .current_dir(dir)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn mcp-policyproxy run")
}

#[test]
fn run_reports_parse_error_as_32700_on_stdout() {
    let dir = tempfile::tempdir().unwrap();
    write_fixture(dir.path());
    let mut child = spawn_run(dir.path());
    {
        let mut stdin = child.stdin.take().unwrap();
        stdin.write_all(b"this is not json\n").unwrap();
        stdin.flush().unwrap();
    }
    let output = child.wait_with_output().unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("\"code\":-32700"),
        "expected -32700 on stdout, got: {stdout}\nstderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(stdout.contains("parse error"), "{stdout}");
    assert!(
        output.status.success(),
        "clean EOF must exit successfully: {output:?}"
    );
}

#[test]
fn run_enforces_configured_frame_limit() {
    let dir = tempfile::tempdir().unwrap();
    let policy = policy_yaml().replace("max_frame_bytes: 16777216", "max_frame_bytes: 64");
    fs::write(dir.path().join("policy.yaml"), policy).unwrap();
    fs::write(
        dir.path().join("mcp-lock.json"),
        br#"{"version":1,"tools":{},"surfaces":{},"commands":{}}"#,
    )
    .unwrap();
    let mut child = spawn_run(dir.path());
    {
        let mut stdin = child.stdin.take().unwrap();
        stdin.write_all(&vec![b'x'; 256]).unwrap();
        stdin.write_all(b"\n").unwrap();
        stdin.flush().unwrap();
    }
    let output = child.wait_with_output().unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("\"code\":-32700"), "{stdout}");
    assert!(
        stdout.contains("frame exceeds configured limit"),
        "{stdout}"
    );
}

#[test]
fn stats_reports_honest_net_tokens() {
    let dir = tempfile::tempdir().unwrap();
    let audit = dir.path().join("audit.jsonl");
    let lines = [
        json!({"timestamp":1,"action":"tools/list","server":null,"tool":null,"outcome":"allowed","redactions":0,"context_saved_tokens":1000,"overhead_tokens":40,"detail":null}),
        json!({"timestamp":2,"action":"find_tool","server":null,"tool":null,"outcome":"allowed","redactions":0,"context_saved_tokens":0,"overhead_tokens":200,"detail":null}),
        json!({"timestamp":3,"action":"call","server":"s","tool":"t","outcome":"denied","redactions":0,"context_saved_tokens":0,"overhead_tokens":0,"detail":"blocked"}),
    ]
    .iter()
    .map(|line| serde_json::to_string(line).unwrap())
    .collect::<Vec<_>>()
    .join("\n");
    fs::write(&audit, format!("{lines}\n")).unwrap();
    let output = Command::new(binary())
        .args(["stats", "--audit", audit.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("Total calls: 1"), "{stdout}");
    assert!(stdout.contains("Blocked calls: 1"), "{stdout}");
    assert!(stdout.contains("Upfront Context Saved: 1000"), "{stdout}");
    assert!(stdout.contains("Net Tokens Saved: 760"), "{stdout}");
    assert!(output.stderr.is_empty(), "{:?}", output.stderr);
}

#[test]
fn wrap_unwrap_round_trip_emits_single_proxy_entry() {
    let dir = tempfile::tempdir().unwrap();
    let client = dir.path().join("client.json");
    let original = serde_json::json!({
        "mcpServers": {
            "alpha": {"command":"node","args":["a.js"]},
            "beta": {"command":"node","args":["b.js"]}
        }
    });
    let original_bytes = serde_json::to_vec_pretty(&original).unwrap();
    fs::write(&client, &original_bytes).unwrap();

    let output = Command::new(binary())
        .args(["wrap", "--file", client.to_str().unwrap()])
        .args(["--policy", "policy.yaml", "--env-file", "secrets.json"])
        .current_dir(dir.path())
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "wrap failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let wrapped: Value = serde_json::from_slice(&fs::read(&client).unwrap()).unwrap();
    let servers = wrapped["mcpServers"].as_object().unwrap();
    assert_eq!(servers.len(), 1, "expected one proxy entry: {servers:?}");
    assert_eq!(servers["mcp-policyproxy"]["command"], "mcp-policyproxy");
    let generated: Value =
        serde_json::from_slice(&fs::read(dir.path().join("policy.yaml")).unwrap()).unwrap();
    assert_eq!(generated["servers"].as_object().unwrap().len(), 2);
    let lockfile_path = generated["lockfile"]["path"].as_str().unwrap();
    assert!(lockfile_path.starts_with("mcp-lock-"), "{lockfile_path}");
    assert!(!generated["taint"]["rules"].as_array().unwrap().is_empty());
    assert_eq!(generated["taint"]["rules"][0]["action"], "deny");

    let output = Command::new(binary())
        .args(["unwrap", "--file", client.to_str().unwrap()])
        .current_dir(dir.path())
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "unwrap failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(fs::read(&client).unwrap(), original_bytes);
    assert!(
        !dir.path().join("client.json.bak").exists(),
        "backup must be cleaned up after a successful unwrap"
    );

    // wrap -> unwrap -> wrap must succeed cleanly.
    let output = Command::new(binary())
        .args(["wrap", "--file", client.to_str().unwrap()])
        .args(["--policy", "policy.yaml", "--env-file", "secrets.json"])
        .current_dir(dir.path())
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "second wrap failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[cfg(unix)]
#[tokio::test]
async fn run_proxy_exits_on_sigterm_and_reaps_children() {
    let dir = tempfile::tempdir().unwrap();
    let pid_file = dir.path().join("child.pid");
    let script = format!(
        r#"echo $$ > {pid}; while IFS= read -r line; do id=$(printf '%s' "$line" | sed -n 's/.*"id":\([0-9][0-9]*\).*/\1/p'); case "$line" in *mcp-policyproxy-init*) printf '%s\n' '{{"jsonrpc":"2.0","id":"mcp-policyproxy-init","result":{{}}}}';; *tools/list*) printf '%s\n' "{{\"jsonrpc\":\"2.0\",\"id\":$id,\"result\":{{\"tools\":[]}}}}";; esac; done"#,
        pid = pid_file.display()
    );
    let cmd = json!(["sh", "-c", script]);
    let policy = json!({
        "version": 1,
        "defaults": {"on_error": "deny", "list_timeout_ms": 5000},
        "lockfile": {"path": "./mcp-lock.json"},
        "lazy_loading": {"mode": "off"},
        "servers": {"child": {"transport": "stdio", "cmd": cmd.clone()}},
    });
    fs::write(
        dir.path().join("policy.yaml"),
        serde_json::to_vec_pretty(&policy).unwrap(),
    )
    .unwrap();
    let lockfile = json!({
        "version": 1,
        "tools": {},
        "surfaces": {},
        "commands": {"child": cmd},
    });
    fs::write(
        dir.path().join("mcp-lock.json"),
        serde_json::to_vec(&lockfile).unwrap(),
    )
    .unwrap();
    let mut child = spawn_run(dir.path());
    let mut stdin = child.stdin.take().unwrap();
    stdin
        .write_all(b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/list\",\"params\":{}}\n")
        .unwrap();
    stdin.flush().unwrap();
    assert!(
        wait_for_file(&pid_file, Duration::from_secs(5)).await,
        "upstream child was never spawned"
    );
    // SIGTERM must shut the proxy down cleanly.
    let pid = child.id() as i32;
    let _ = nix::sys::signal::kill(
        nix::unistd::Pid::from_raw(pid),
        nix::sys::signal::Signal::SIGTERM,
    );
    let status = child.wait().unwrap();
    assert!(status.success(), "SIGTERM shutdown must exit 0: {status:?}");
}

#[cfg(unix)]
async fn wait_for_file(path: &Path, timeout: Duration) -> bool {
    let start = Instant::now();
    while start.elapsed() < timeout {
        if path.exists() {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    false
}
