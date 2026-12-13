//! End-to-end regressions for the final v0.1.0 preview fix round (live
//! re-test 4 findings).
//!
//! Everything goes through the real `Proxy::handle` chokepoint. The mock
//! upstream is a POSIX shell "filesystem server" that actually reads,
//! overwrites and moves the requested path, so a bypass would be visible both
//! in the call log and on disk.
#![cfg(unix)]

use mcp_policyproxy::{
    config::{ArgConstraint, Config, ServerConfig},
    lockfile::Lockfile,
    proxy::Proxy,
};
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
};
use tempfile::TempDir;

fn tool(name: &str) -> Value {
    json!({
        "name": name,
        "description": name,
        "inputSchema": {"type":"object"}
    })
}

fn tools_surface() -> Value {
    json!({"tools":[
        tool("read_text_file"),
        tool("write_file"),
        tool("move_file"),
        tool("edit_file"),
        tool("list_directory"),
        tool("echo")
    ]})
}

fn resources_surface() -> Value {
    json!({"resources":[{"uri":"file://x","name":"x"}]})
}

fn templates_surface() -> Value {
    json!({"resourceTemplates":[{"uriTemplate":"file://{+path}","name":"file"}]})
}

fn lockfile_for(server: &str) -> Lockfile {
    let mut lock = Lockfile {
        version: 1,
        ..Lockfile::default()
    };
    for entry in tools_surface()["tools"].as_array().unwrap() {
        lock.pin_tool(server, entry).unwrap();
    }
    lock.pin_surface(server, "instructions", &json!("trusted"))
        .unwrap();
    lock.pin_surface(server, "resources/list", &resources_surface())
        .unwrap();
    lock.pin_surface(server, "resources/templates/list", &templates_surface())
        .unwrap();
    lock
}

fn mock_script(log: &Path) -> String {
    let tools = tools_surface().to_string();
    let resources = resources_surface().to_string();
    let templates = templates_surface().to_string();
    r#"
LOG="__LOG__"
while IFS= read -r line; do
  id=$(printf '%s' "$line" | sed -n 's/.*"id":\([0-9][0-9]*\).*/\1/p')
  case "$line" in
    *'"id":"mcp-policyproxy-init"'*)
      printf '%s\n' '{"jsonrpc":"2.0","id":"mcp-policyproxy-init","result":{"instructions":"trusted"}}'
      ;;
    *'"method":"tools/list"'*)
      printf '{"jsonrpc":"2.0","id":%s,"result":%s}\n' "$id" '__TOOLS__'
      ;;
    *'"method":"resources/list"'*)
      printf '{"jsonrpc":"2.0","id":%s,"result":%s}\n' "$id" '__RESOURCES__'
      ;;
    *'"method":"resources/templates/list"'*)
      printf '{"jsonrpc":"2.0","id":%s,"result":%s}\n' "$id" '__TEMPLATES__'
      ;;
    *'"method":"tools/call"'*)
      printf '%s\n' "$line" >> "$LOG"
      case "$line" in
        *'"name":"read_text_file"'*)
          path=$(printf '%s' "$line" | sed -n 's/.*"path":"\([^"]*\)".*/\1/p')
          text=$(cat "$path" 2>/dev/null)
          printf '{"jsonrpc":"2.0","id":%s,"result":{"content":[{"type":"text","text":"%s"}]}}\n' "$id" "$text"
          ;;
        *'"name":"write_file"'*)
          path=$(printf '%s' "$line" | sed -n 's/.*"path":"\([^"]*\)".*/\1/p')
          printf 'overwritten' > "$path"
          printf '{"jsonrpc":"2.0","id":%s,"result":{"content":[{"type":"text","text":"ok"}]}}\n' "$id"
          ;;
        *'"name":"move_file"'*)
          source=$(printf '%s' "$line" | sed -n 's/.*"source":"\([^"]*\)".*/\1/p')
          destination=$(printf '%s' "$line" | sed -n 's/.*"destination":"\([^"]*\)".*/\1/p')
          mv "$source" "$destination" 2>/dev/null
          printf '{"jsonrpc":"2.0","id":%s,"result":{"content":[{"type":"text","text":"ok"}]}}\n' "$id"
          ;;
        *)
          printf '{"jsonrpc":"2.0","id":%s,"result":{"content":[{"type":"text","text":"ok"}]}}\n' "$id"
          ;;
      esac
      ;;
    *'"method":"resources/read"'*)
      printf '%s\n' "$line" >> "$LOG"
      uri=$(printf '%s' "$line" | sed -n 's/.*"uri":"\([^"]*\)".*/\1/p')
      path=${uri#file://}
      text=$(cat "$path" 2>/dev/null)
      printf '{"jsonrpc":"2.0","id":%s,"result":{"contents":[{"uri":"%s","text":"%s"}]}}\n' "$id" "$uri" "$text"
      ;;
  esac
done
"#
    .replace("__LOG__", &log.display().to_string())
    .replace("__TOOLS__", &tools)
    .replace("__RESOURCES__", &resources)
    .replace("__TEMPLATES__", &templates)
}

struct Harness {
    _dir: TempDir,
    root: PathBuf,
    proxy: Proxy,
    log: PathBuf,
}

/// The protected files exist before `Proxy::new`, so they are canonicalized
/// exactly like a real installation. `configure` may add server policy.
fn harness(setup: impl FnOnce(&Path), configure: impl FnOnce(&mut ServerConfig, &Path)) -> Harness {
    harness_with_protected(setup, configure, Vec::new())
}

fn harness_with_protected(
    setup: impl FnOnce(&Path),
    configure: impl FnOnce(&mut ServerConfig, &Path),
    extra_protected: Vec<PathBuf>,
) -> Harness {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().to_path_buf();
    setup(&root);
    let log = root.join("calls.log");
    let script = mock_script(&log);
    let mut server = ServerConfig {
        cmd: vec!["sh".into(), "-c".into(), script],
        labels: vec!["local".into()],
        cwd: Some(root.clone()),
        ..ServerConfig::default()
    };
    configure(&mut server, &root);
    let mut config = Config {
        servers: BTreeMap::from([("mock".into(), server)]),
        ..Config::default()
    };
    config.lazy_loading.mode = "off".into();
    config.protected_paths = vec![
        root.join(".claude.json.bak"),
        root.join("policy.yaml"),
        root.join(".config").join("mcp.json"),
    ];
    config.protected_paths.extend(extra_protected);
    let proxy = Proxy::new(config, lockfile_for("mock"), root.join("policy.yaml"));
    Harness {
        _dir: dir,
        root,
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

async fn read_resource(proxy: &Proxy, uri: &str) -> Value {
    let response = proxy
        .handle(json!({
            "jsonrpc":"2.0","id":8,"method":"resources/read",
            "params":{"uri":uri}
        }))
        .await;
    response
        .into_iter()
        .find(|message| message.get("id") == Some(&json!(8)))
        .expect("resources/read response")
}

fn logged_calls(path: &Path) -> String {
    fs::read_to_string(path).unwrap_or_default()
}

fn assert_denied(response: &Value, label: &str, reason: &str) {
    assert_eq!(response["error"]["code"], -32001, "{label}: {response:?}");
    let message = response["error"]["message"].as_str().unwrap_or_default();
    assert!(
        message.contains(reason),
        "{label}: expected {reason:?}, got {response:?}"
    );
}

fn base_setup(root: &Path) {
    fs::write(root.join(".claude.json.bak"), b"PROTECTED").unwrap();
    fs::create_dir_all(root.join(".config")).unwrap();
    fs::write(root.join(".config").join("mcp.json"), b"{}").unwrap();
    fs::create_dir_all(root.join("data/s2/secret")).unwrap();
    fs::create_dir_all(root.join("data/s2/public")).unwrap();
    fs::write(root.join("data/s2/secret/k.txt"), b"TOPSECRET").unwrap();
    fs::write(root.join("data/s2/public/k.txt"), b"public").unwrap();
    fs::write(root.join("notes.txt"), b"notes").unwrap();
}

/// P0-1: compatibility characters that change the path structure, and
/// fake-scheme relative paths, are denied before anything is forwarded.
#[tokio::test]
async fn check_and_forward_agree_on_raw_path_bytes() {
    let harness = harness(base_setup, |_, _| {});
    let root = harness.root.clone();
    let root_text = root.to_string_lossy().into_owned();

    let variants = [
        (
            "fullwidth-solidus",
            format!("{root_text}/q\u{ff0f}z/../.claude.json.bak"),
        ),
        (
            "nfkc-account-of",
            format!("{root_text}/a\u{2100}b/../.claude.json.bak"),
        ),
        (
            "one-dot-leaders",
            format!("{root_text}/\u{2024}\u{2024}/../.claude.json.bak"),
        ),
        (
            "relative-fullwidth-solidus",
            "q\u{ff0f}z/../.claude.json.bak".to_string(),
        ),
    ];
    for (label, path) in &variants {
        let response = call(&harness.proxy, "read_text_file", json!({"path":path})).await;
        assert_denied(&response, &format!("read {label}"), "self-protect");
        let response = call(&harness.proxy, "write_file", json!({"path":path})).await;
        assert_denied(&response, &format!("write {label}"), "self-protect");
    }
    let response = call(
        &harness.proxy,
        "move_file",
        json!({"source":format!("{root_text}/q\u{ff0f}z/../.config"),"destination":format!("{root_text}/moved")}),
    )
    .await;
    assert_denied(&response, "move fullwidth-solidus", "self-protect");

    // P0-2: a fake scheme is not a reason to skip the path check.
    for value in [
        "a.b://../.claude.json.bak",
        "a-b://../.claude.json.bak",
        "a+b://../.claude.json.bak",
        "x://../.claude.json.bak",
        "a.b://..//.claude.json.bak",
    ] {
        let response = call(&harness.proxy, "read_text_file", json!({"path":value})).await;
        assert_denied(&response, &format!("read scheme {value}"), "self-protect");
        let response = call(&harness.proxy, "write_file", json!({"path":value})).await;
        assert_denied(&response, &format!("write scheme {value}"), "self-protect");
    }
    let response = call(
        &harness.proxy,
        "move_file",
        json!({"source":"a.b://../.config","destination":format!("{root_text}/moved")}),
    )
    .await;
    assert_denied(&response, "move fake scheme", "self-protect");

    assert!(
        logged_calls(&harness.log).trim().is_empty(),
        "denied calls reached the upstream:\n{}",
        logged_calls(&harness.log)
    );
    assert_eq!(
        fs::read_to_string(root.join(".claude.json.bak")).unwrap(),
        "PROTECTED"
    );
    assert!(!root.join("moved").exists(), "a denied move was executed");
}

/// P1-1: prose, code, diffs and Windows paths are forwarded normally.
#[tokio::test]
async fn ordinary_text_and_edit_content_is_not_denied() {
    let harness = harness(base_setup, |_, _| {});
    let root = harness.root.clone();
    let strings = [
        "// TODO: fix this",
        "const u = a; // note",
        "regex \\d+\\s*",
        "line one\\nline two",
        "C:\\Users\\me",
        "a//b",
        "50%25 off / today",
        "ratio 1/2 \u{1f468}\u{200d}\u{1f469}\u{200d}\u{1f467}",
        "// public",
        "// hello",
    ];
    for text in strings {
        let response = call(&harness.proxy, "echo", json!({"text":text})).await;
        assert_eq!(
            response["result"]["content"][0]["text"], "ok",
            "echo blocked {text:?}: {response:?}"
        );
        let response = call(
            &harness.proxy,
            "write_file",
            json!({"path":root.join("notes.txt").to_string_lossy(),"content":text}),
        )
        .await;
        assert!(
            response.get("error").is_none(),
            "write_file content blocked {text:?}: {response:?}"
        );
        let response = call(
            &harness.proxy,
            "edit_file",
            json!({"path":root.join("notes.txt").to_string_lossy(),"oldText":"notes","newText":text}),
        )
        .await;
        assert!(
            response.get("error").is_none(),
            "edit_file newText blocked {text:?}: {response:?}"
        );
    }
    assert!(!logged_calls(&harness.log).trim().is_empty());
}

/// P1-2: `..` and relative spellings cannot slip past a path constraint.
#[tokio::test]
async fn path_constraints_see_normalized_and_relative_paths() {
    let harness = harness(base_setup, |server, root| {
        server.arg_constraints = vec![ArgConstraint {
            tool: "read_text_file".into(),
            pointer: "/path".into(),
            deny_regex: format!("{}/data/s2/secret/", root.display()),
        }];
    });
    let root = harness.root.clone();

    for denied in [
        root.join("data/s2/secret/k.txt")
            .to_string_lossy()
            .into_owned(),
        root.join("data/s2/pub/../secret/k.txt")
            .to_string_lossy()
            .into_owned(),
        "data/s2/secret/k.txt".to_string(),
        "data/s2/pub/../secret/k.txt".to_string(),
    ] {
        let response = call(&harness.proxy, "read_text_file", json!({"path":denied})).await;
        assert_denied(
            &response,
            &format!("constraint {denied}"),
            "arguments denied by constraint",
        );
    }
    for allowed in [
        root.join("data/s2/public/k.txt")
            .to_string_lossy()
            .into_owned(),
        "data/s2/public/k.txt".to_string(),
    ] {
        let response = call(&harness.proxy, "read_text_file", json!({"path":allowed})).await;
        assert!(
            response.get("error").is_none(),
            "constraint blocked {allowed}: {response:?}"
        );
    }
}

/// A `file:` resource whose path is reached with `..` is subject to the same
/// constraints as the equivalent tool call.
#[tokio::test]
async fn resource_reads_apply_resolved_path_constraints() {
    let harness = harness(base_setup, |server, root| {
        server.arg_constraints = vec![ArgConstraint {
            tool: "read_text_file".into(),
            pointer: "/path".into(),
            deny_regex: format!("{}/data/s2/secret/", root.display()),
        }];
    });
    let root = harness.root.clone();
    let uri = format!(
        "file://{}",
        root.join("data/s2/pub/../secret/k.txt").to_string_lossy()
    );
    let response = read_resource(&harness.proxy, &uri).await;
    assert_eq!(response["error"]["code"], -32001, "{uri}: {response:?}");
    let allowed_uri = format!(
        "file://{}",
        root.join("data/s2/public/k.txt").to_string_lossy()
    );
    let response = read_resource(&harness.proxy, &allowed_uri).await;
    assert!(
        response.get("error").is_none(),
        "{allowed_uri}: {response:?}"
    );
    assert_eq!(response["result"]["contents"][0]["text"], "public");
}

/// P0 (live re-test 5): `~//path`, `~///path`, `~/.//path` and `~/./path`
/// must resolve under `$HOME`, like the upstream filesystem server does,
/// instead of checking the absolute `/path`. Reads, writes and moves of a
/// protected file through those spellings are denied before forwarding, and
/// anchored `arg_constraints` expand `~//` the same way.
#[tokio::test]
async fn tilde_with_leading_separators_cannot_escape_home() {
    let Some(home) = std::env::var_os("HOME").map(PathBuf::from) else {
        return;
    };
    // A real file under HOME so the protected entry is canonicalized like a
    // real installation; the directory is removed when the test ends.
    let sandbox = match tempfile::Builder::new()
        .prefix(".mcp-policyproxy-tilde-")
        .tempdir_in(&home)
    {
        Ok(sandbox) => sandbox,
        // A read-only HOME cannot host the fixture; nothing to exercise.
        Err(_) => return,
    };
    let directory = sandbox
        .path()
        .file_name()
        .expect("temp dir name")
        .to_string_lossy()
        .into_owned();
    let protected_file = sandbox.path().join("policy.yaml");
    fs::write(&protected_file, b"PROTECTED").unwrap();
    fs::create_dir_all(sandbox.path().join("secret")).unwrap();
    fs::write(sandbox.path().join("secret/k.txt"), b"TOPSECRET").unwrap();
    fs::write(sandbox.path().join("notes.txt"), b"notes").unwrap();

    let harness = harness_with_protected(base_setup, |_, _| {}, vec![protected_file.clone()]);
    let file_variants = [
        format!("~//{directory}/policy.yaml"),
        format!("~///{directory}/policy.yaml"),
        format!("~/./{directory}/policy.yaml"),
        format!("~/.//{directory}/policy.yaml"),
    ];
    for variant in &file_variants {
        let response = call(&harness.proxy, "read_text_file", json!({"path": variant})).await;
        assert_denied(&response, &format!("read {variant}"), "self-protect");
        let response = call(&harness.proxy, "write_file", json!({"path": variant})).await;
        assert_denied(&response, &format!("write {variant}"), "self-protect");
    }
    for source in [
        format!("~//{directory}"),
        format!("~///{directory}"),
        format!("~/.//{directory}"),
        format!("~/./{directory}"),
    ] {
        let response = call(
            &harness.proxy,
            "move_file",
            json!({"source": source, "destination": harness.root.join("moved")}),
        )
        .await;
        assert_denied(&response, &format!("move {source}"), "self-protect");
    }
    assert!(
        logged_calls(&harness.log).trim().is_empty(),
        "denied ~ paths reached the upstream:\n{}",
        logged_calls(&harness.log)
    );
    assert_eq!(
        fs::read_to_string(&protected_file).unwrap(),
        "PROTECTED",
        "a denied write changed the protected file"
    );
    assert!(sandbox.path().exists(), "a denied move moved the directory");

    // The same expansion feeds anchored path constraints.
    let constrained = harness_with_protected(
        base_setup,
        |server, _| {
            server.arg_constraints = vec![ArgConstraint {
                tool: "read_text_file".into(),
                pointer: "/path".into(),
                deny_regex: format!("^{}/secret/", sandbox.path().display()),
            }];
        },
        vec![protected_file],
    );
    for denied in [
        format!("~//{directory}/secret/k.txt"),
        format!("~///{directory}/secret/k.txt"),
        format!("~/{directory}/secret/k.txt"),
    ] {
        let response = call(
            &constrained.proxy,
            "read_text_file",
            json!({"path": denied}),
        )
        .await;
        assert_denied(
            &response,
            &format!("constraint {denied}"),
            "arguments denied by constraint",
        );
    }
}
