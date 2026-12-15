//! End-to-end tests that execute the real `mcp-policyproxy` binary and assert
//! on its exit status, stdout and stderr.

use serde_json::{Value, json};
#[cfg(unix)]
use std::time::{Duration, Instant};
use std::{
    fs,
    io::Write,
    path::Path,
    process::{Command, Stdio},
};

fn binary() -> &'static str {
    env!("CARGO_BIN_EXE_mcp-policyproxy")
}

fn canonical_binary_for_config() -> String {
    let text = Path::new(binary())
        .canonicalize()
        .unwrap()
        .to_string_lossy()
        .into_owned();
    #[cfg(windows)]
    {
        if let Some(rest) = text.strip_prefix(r"\\?\UNC\") {
            return format!(r"\\{rest}");
        }
        if let Some(rest) = text.strip_prefix(r"\\?\") {
            return rest.to_owned();
        }
    }
    text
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
        .env("MCP_POLICYPROXY_STATE_DIR", dir.path().join("state"))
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
    assert_eq!(
        servers["mcp-policyproxy"]["command"],
        canonical_binary_for_config()
    );
    let generated: Value =
        serde_json::from_slice(&fs::read(dir.path().join("policy.yaml")).unwrap()).unwrap();
    assert_eq!(generated["servers"].as_object().unwrap().len(), 2);
    let lockfile_path = generated["lockfile"]["path"].as_str().unwrap();
    assert!(lockfile_path.starts_with("mcp-lock-"), "{lockfile_path}");
    // P0-1: generated policies must be usable for more than one call. No
    // blanket private+egress labels and no self-triggering taint rule.
    assert!(
        generated["taint"]["rules"].as_array().unwrap().is_empty(),
        "{generated}"
    );
    for server in generated["servers"].as_object().unwrap().values() {
        let labels = server["labels"].as_array().unwrap();
        assert!(
            !(labels.iter().any(|label| label == "private")
                && labels.iter().any(|label| label == "egress")),
            "server taints itself on the first call: {server}"
        );
    }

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
        .env("MCP_POLICYPROXY_STATE_DIR", dir.path().join("state"))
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

#[test]
fn wrap_defaults_are_per_client_and_never_overwrite() {
    let dir = tempfile::tempdir().unwrap();
    let config =
        |name: &str, command: &str| serde_json::json!({"mcpServers": {name: {"command": command}}});
    let a = dir.path().join("a.json");
    let b = dir.path().join("b.json");
    fs::write(&a, serde_json::to_vec_pretty(&config("a", "node")).unwrap()).unwrap();
    fs::write(&b, serde_json::to_vec_pretty(&config("b", "node")).unwrap()).unwrap();

    for path in [&a, &b] {
        let output = Command::new(binary())
            .args(["wrap", "--file", path.to_str().unwrap()])
            .env("MCP_POLICYPROXY_STATE_DIR", dir.path().join("state"))
            .current_dir(dir.path())
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "wrap failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
    let names = fs::read_dir(dir.path())
        .unwrap()
        .filter_map(Result::ok)
        .map(|entry| entry.file_name().to_string_lossy().into_owned())
        .collect::<Vec<_>>();
    let policies = names
        .iter()
        .filter(|name| name.starts_with("policy-file-") && name.ends_with(".yaml"))
        .count();
    let env_files = names
        .iter()
        .filter(|name| name.starts_with("policy-file-") && name.ends_with(".env.json"))
        .count();
    assert_eq!(policies, 2, "{names:?}");
    assert_eq!(env_files, 2, "{names:?}");
    let mut lock_paths = Vec::new();
    for name in &names {
        if name.starts_with("policy-file-") && name.ends_with(".yaml") {
            let policy: Value =
                serde_json::from_slice(&fs::read(dir.path().join(name)).unwrap()).unwrap();
            lock_paths.push(policy["lockfile"]["path"].as_str().unwrap().to_owned());
        }
    }
    lock_paths.sort();
    lock_paths.dedup();
    assert_eq!(lock_paths.len(), 2, "{lock_paths:?}");

    // Same explicit --policy for a second client is refused, not silently
    // overwritten; --force is the explicit escape hatch.
    for path in [&a, &b] {
        let output = Command::new(binary())
            .args(["unwrap", "--file", path.to_str().unwrap()])
            .current_dir(dir.path())
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
    }
    let output = Command::new(binary())
        .args(["wrap", "--file", a.to_str().unwrap()])
        .env("MCP_POLICYPROXY_STATE_DIR", dir.path().join("state"))
        .args(["--policy", "shared.yaml", "--env-file", "shared.env.json"])
        .current_dir(dir.path())
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    let output = Command::new(binary())
        .args(["unwrap", "--file", a.to_str().unwrap()])
        .current_dir(dir.path())
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    let refused = Command::new(binary())
        .args(["wrap", "--file", b.to_str().unwrap()])
        .env("MCP_POLICYPROXY_STATE_DIR", dir.path().join("state"))
        .args(["--policy", "shared.yaml", "--env-file", "shared.env.json"])
        .current_dir(dir.path())
        .output()
        .unwrap();
    assert!(!refused.status.success(), "{refused:?}");
    assert!(
        String::from_utf8_lossy(&refused.stderr).contains("refusing to overwrite"),
        "{}",
        String::from_utf8_lossy(&refused.stderr)
    );
    let forced = Command::new(binary())
        .args(["wrap", "--file", b.to_str().unwrap()])
        .env("MCP_POLICYPROXY_STATE_DIR", dir.path().join("state"))
        .args(["--policy", "shared.yaml", "--env-file", "shared.env.json"])
        .arg("--force")
        .current_dir(dir.path())
        .output()
        .unwrap();
    assert!(
        forced.status.success(),
        "{}",
        String::from_utf8_lossy(&forced.stderr)
    );
}

#[cfg(unix)]
#[test]
fn lock_init_follows_pagination() {
    let dir = tempfile::tempdir().unwrap();
    let script = r#"
while IFS= read -r line; do
  id=$(printf '%s' "$line" | sed -n 's/.*"id":\([0-9][0-9]*\).*/\1/p')
  page2=0
  case "$line" in *'"cursor":"page2"'*) page2=1;; esac
  case "$line" in
    *'"id":"mcp-policyproxy-init"'*)
      printf '%s\n' '{"jsonrpc":"2.0","id":"mcp-policyproxy-init","result":{}}'
      ;;
    *'"method":"tools/list"'*)
      if [ "$page2" = 1 ]; then
        printf '%s\n' "{\"jsonrpc\":\"2.0\",\"id\":$id,\"result\":{\"tools\":[{\"name\":\"second\",\"inputSchema\":{\"type\":\"object\"}}]}}"
      else
        printf '%s\n' "{\"jsonrpc\":\"2.0\",\"id\":$id,\"result\":{\"tools\":[{\"name\":\"first\",\"inputSchema\":{\"type\":\"object\"}}],\"nextCursor\":\"page2\"}}"
      fi
      ;;
    *'"method":"prompts/list"'*) printf '%s\n' "{\"jsonrpc\":\"2.0\",\"id\":$id,\"result\":{\"prompts\":[]}}";;
    *'"method":"resources/list"'*) printf '%s\n' "{\"jsonrpc\":\"2.0\",\"id\":$id,\"result\":{\"resources\":[]}}";;
    *'"method":"resources/templates/list"'*) printf '%s\n' "{\"jsonrpc\":\"2.0\",\"id\":$id,\"result\":{\"resourceTemplates\":[]}}";;
  esac
done
"#;
    let policy = serde_json::json!({
        "version": 1,
        "defaults": {"on_error": "deny"},
        "lockfile": {"path": "./mcp-lock.json"},
        "lazy_loading": {"mode": "off"},
        "taint": {"rules": []},
        "servers": {"page": {"transport": "stdio", "cmd": ["sh", "-c", script]}}
    });
    fs::write(
        dir.path().join("policy.yaml"),
        serde_json::to_vec_pretty(&policy).unwrap(),
    )
    .unwrap();
    let output = Command::new(binary())
        .args(["lock", "init", "--config", "policy.yaml"])
        .current_dir(dir.path())
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let lockfile: Value =
        serde_json::from_slice(&fs::read(dir.path().join("mcp-lock.json")).unwrap()).unwrap();
    let tools = lockfile["tools"].as_object().unwrap();
    assert!(tools.contains_key("page::first"), "{tools:?}");
    assert!(tools.contains_key("page::second"), "{tools:?}");
}

#[test]
fn wrap_registers_state_across_directories() {
    let root = tempfile::tempdir().unwrap();
    let state = root.path().join("state");
    let mut expected = Vec::new();
    for name in ["projA", "projB"] {
        let dir = root.path().join(name);
        fs::create_dir_all(&dir).unwrap();
        let client = dir.join("client.json");
        fs::write(
            &client,
            serde_json::to_vec(&serde_json::json!({
                "mcpServers": {name: {"command": "node", "env": {"TOKEN": name}}}
            }))
            .unwrap(),
        )
        .unwrap();
        let command = vec![
            "wrap".to_string(),
            "--file".to_string(),
            client.to_string_lossy().into_owned(),
            "--policy".to_string(),
            "policy.yaml".to_string(),
            "--env-file".to_string(),
            "secrets.json".to_string(),
        ];
        let output = Command::new(binary())
            .args(command)
            .current_dir(&dir)
            .env("MCP_POLICYPROXY_STATE_DIR", &state)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        expected.push(dir.join("policy.yaml"));
        expected.push(dir.join("secrets.json"));
    }
    let registry: Value =
        serde_json::from_slice(&fs::read(state.join("registry.json")).unwrap()).unwrap();
    let paths = registry["paths"].as_array().unwrap();
    // Registry entries may be stored in canonical form (macOS `/var` ->
    // `/private/var`) while `expected` uses the temp path spelling; compare
    // canonicalized, separator-unified paths. Windows also exposes 8.3
    // aliases (`RUNNER~1`) that only canonicalization expands.
    let canonical_text = |path: &Path| {
        std::fs::canonicalize(path)
            .unwrap_or_else(|_| path.to_path_buf())
            .to_string_lossy()
            .replace('\\', "/")
    };
    let stored = paths
        .iter()
        .filter_map(Value::as_str)
        .map(|entry| {
            std::fs::canonicalize(entry)
                .map(|path| path.to_string_lossy().replace('\\', "/"))
                .unwrap_or_else(|_| entry.replace('\\', "/"))
        })
        .collect::<Vec<_>>();
    for path in expected {
        let wanted = canonical_text(&path);
        assert!(
            stored.contains(&wanted),
            "missing {} in registry: {paths:?}",
            path.display()
        );
    }
}

#[test]
fn wrap_inside_git_repo_moves_env_to_state_root_and_registers_it() {
    let root = tempfile::tempdir().unwrap();
    let project = root.path().join("project");
    fs::create_dir_all(project.join(".git")).unwrap();
    let state = root.path().join("state");
    let client = project.join("client.json");
    fs::write(
        &client,
        serde_json::to_vec(&serde_json::json!({
            "mcpServers": {"local": {"command": "node", "env": {"TOKEN": "secret"}}}
        }))
        .unwrap(),
    )
    .unwrap();
    let output = Command::new(binary())
        .args(["wrap", "--file", client.to_str().unwrap()])
        .args(["--policy", "policy.yaml", "--env-file", "secrets.json"])
        .current_dir(&project)
        .env("MCP_POLICYPROXY_STATE_DIR", &state)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let moved_env = state.join("secrets.json");
    assert!(moved_env.exists(), "env not moved under state root");
    let policy: Value =
        serde_json::from_slice(&fs::read(project.join("policy.yaml")).unwrap()).unwrap();
    assert_eq!(
        policy["servers"]["local"]["env_file"],
        moved_env.to_string_lossy().as_ref()
    );
    let registry: Value =
        serde_json::from_slice(&fs::read(state.join("registry.json")).unwrap()).unwrap();
    assert!(
        registry["paths"]
            .as_array()
            .unwrap()
            .iter()
            .any(|entry| entry.as_str() == Some(&moved_env.to_string_lossy())),
        "{registry}"
    );
}

#[test]
fn missing_lockfile_error_points_at_lock_init() {
    let dir = tempfile::tempdir().unwrap();
    fs::write(dir.path().join("policy.yaml"), policy_yaml()).unwrap();
    let output = Command::new(binary())
        .args(["run", "--config", "policy.yaml"])
        .current_dir(dir.path())
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert!(!output.status.success(), "{output:?}");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("lock init"), "{stderr}");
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

#[test]
fn stats_reads_v1_fixture_and_reports_v2_durations_and_elicitations() {
    let dir = tempfile::tempdir().unwrap();
    let audit = dir.path().join("audit.jsonl");
    fs::write(&audit, include_str!("fixtures/v0.1.0/audit-v1.jsonl")).unwrap();
    let run = || {
        let output = Command::new(binary())
            .args(["stats", "--audit", audit.to_str().unwrap()])
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
        assert!(output.stderr.is_empty(), "{:?}", output.stderr);
        String::from_utf8_lossy(&output.stdout).into_owned()
    };
    let stdout = run();
    // Common fields match v0.1.0 counts for the old audit.jsonl fixture.
    assert!(stdout.contains("Total calls: 2"), "{stdout}");
    assert!(stdout.contains("Blocked calls: 1"), "{stdout}");
    assert!(stdout.contains("Secrets redacted: 2"), "{stdout}");
    assert!(stdout.contains("Upfront Context Saved: 1000"), "{stdout}");
    assert!(stdout.contains("Net Tokens Saved: 760"), "{stdout}");
    assert!(stdout.contains("Elicitation approved: 0"), "{stdout}");

    let mut mixed = fs::read_to_string(&audit).unwrap();
    let v2 = [
        json!({"schema":2,"timestamp":5,"ts_ms":5000,"action":"call","server":"postgres","tool":"query","outcome":"allowed","redactions":0,"context_saved_tokens":0,"overhead_tokens":0,"detail":null,"request_id":"a","upstream_request_id":"1","duration_ms":10,"upstream_ms":8,"elicitation":"approved","rule":"taint[0]","session_labels":["private"]}),
        json!({"schema":2,"timestamp":6,"ts_ms":6000,"action":"call","server":"postgres","tool":"query","outcome":"allowed","redactions":0,"context_saved_tokens":0,"overhead_tokens":0,"detail":null,"request_id":"b","upstream_request_id":"2","duration_ms":30,"upstream_ms":25,"elicitation":null,"rule":null,"session_labels":[]}),
        json!({"schema":2,"timestamp":7,"ts_ms":7000,"action":"call","server":"postgres","tool":"query","outcome":"denied","redactions":0,"context_saved_tokens":0,"overhead_tokens":0,"detail":"confirmation denied","request_id":"c","upstream_request_id":null,"duration_ms":20,"upstream_ms":null,"elicitation":"declined","rule":"taint[0]","session_labels":["private"]}),
        json!({"schema":2,"timestamp":8,"ts_ms":8000,"action":"call","server":"other","tool":"x","outcome":"allowed","redactions":0,"context_saved_tokens":0,"overhead_tokens":0,"detail":null,"request_id":"d","upstream_request_id":"3","duration_ms":5,"upstream_ms":4,"elicitation":null,"rule":null,"session_labels":[]}),
    ];
    for event in v2 {
        mixed.push_str(&serde_json::to_string(&event).unwrap());
        mixed.push('\n');
    }
    fs::write(&audit, mixed).unwrap();
    let stdout = run();
    assert!(stdout.contains("Total calls: 6"), "{stdout}");
    assert!(stdout.contains("Blocked calls: 2"), "{stdout}");
    assert!(stdout.contains("Secrets redacted: 2"), "{stdout}");
    assert!(stdout.contains("Net Tokens Saved: 760"), "{stdout}");
    assert!(
        stdout.contains("Duration postgres: p50=20ms p95=30ms (n=3)"),
        "{stdout}"
    );
    assert!(
        stdout.contains("Duration other: p50=5ms p95=5ms (n=1)"),
        "{stdout}"
    );
    assert!(stdout.contains("Elicitation approved: 1"), "{stdout}");
    assert!(stdout.contains("Elicitation declined: 1"), "{stdout}");
    assert!(stdout.contains("Elicitation timeout: 0"), "{stdout}");
    assert!(stdout.contains("Elicitation unsupported: 0"), "{stdout}");
}

#[test]
fn version_reports_the_patch_release() {
    let output = Command::new(binary()).arg("--version").output().unwrap();
    assert!(output.status.success(), "{output:?}");
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("0.1.1"), "unexpected version: {stdout}");
}

#[test]
fn wrap_command_flag_overrides_the_binary_path() {
    let dir = tempfile::tempdir().unwrap();
    let client = dir.path().join("client.json");
    let original = serde_json::json!({"mcpServers":{"alpha":{"command":"node"}}});
    fs::write(&client, serde_json::to_vec(&original).unwrap()).unwrap();
    let output = Command::new(binary())
        .args([
            "wrap",
            "--file",
            client.to_str().unwrap(),
            "--command",
            "mcp-policyproxy",
            "--policy",
            "policy.yaml",
            "--env-file",
            "secrets.json",
        ])
        .env("MCP_POLICYPROXY_STATE_DIR", dir.path().join("state"))
        .current_dir(dir.path())
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "wrap failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let wrapped: Value = serde_json::from_slice(&fs::read(&client).unwrap()).unwrap();
    assert_eq!(
        wrapped["mcpServers"]["mcp-policyproxy"]["command"],
        "mcp-policyproxy"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains(&client.display().to_string()),
        "wrap should report the selected config: {stderr}"
    );
}
