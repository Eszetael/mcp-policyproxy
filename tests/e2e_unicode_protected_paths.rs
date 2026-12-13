//! End-to-end Unicode normalization regression tests through the real
//! `Proxy::handle` chokepoint.
//!
//! The mock upstream is a POSIX shell "filesystem server": it actually reads,
//! overwrites and moves the requested paths, so a bypass is observable both in
//! the call log and on disk. Every denial therefore happens inside the proxy's
//! shared strict path/URI validator before anything reaches the server.
#![cfg(unix)]

use mcp_policyproxy::{
    config::{Config, ServerConfig},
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

const DIRECTORY: &str = "caf\u{e9}";
const MIXED_CASE_DIRECTORY: &str = "CAF\u{c9}";
const FULLWIDTH_DIRECTORY: &str = "\u{ff43}\u{ff41}\u{ff46}\u{e9}";
const FULLWIDTH_FILE: &str = "\u{ff50}\u{ff4f}\u{ff4c}\u{ff49}\u{ff43}\u{ff59}.yaml";
const POLISH_FILE: &str = "za\u{17c}\u{f3}\u{142}\u{107}.txt";
const JAPANESE_FILE: &str = "\u{65e5}\u{672c}\u{8a9e}\u{30d5}\u{30a1}\u{30a4}\u{30eb}.txt";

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

/// The protected files are created before `Proxy::new`, so they are
/// canonicalized exactly like a real installation.
fn harness(setup: impl FnOnce(&Path)) -> Harness {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().to_path_buf();
    setup(&root);
    let log = root.join("calls.log");
    let script = mock_script(&log);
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
    config.protected_paths = vec![
        root.join(DIRECTORY).join("policy.yaml"),
        root.join(DIRECTORY).join("secrets.json"),
    ];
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

fn assert_denied(response: &Value, label: &str) {
    assert_eq!(response["error"]["code"], -32001, "{label}: {response:?}");
    let message = response["error"]["message"].as_str().unwrap_or_default();
    assert!(
        message.contains("self-protect") || message.contains("invalid file resource URI"),
        "{label}: unexpected denial reason: {response:?}"
    );
}

/// Reads, writes, moves and `file:` resources cannot reach a protected file
/// through an equivalent Unicode spelling.
#[tokio::test]
async fn unicode_equivalent_names_cannot_read_write_move_or_read_resources() {
    let harness = harness(|root| {
        fs::create_dir_all(root.join(DIRECTORY)).unwrap();
        fs::write(root.join(DIRECTORY).join("policy.yaml"), b"PROTECTED").unwrap();
        fs::write(root.join(DIRECTORY).join("secrets.json"), b"SECRET").unwrap();
        fs::write(root.join(DIRECTORY).join("notes.txt"), b"notes").unwrap();
        fs::write(root.join(POLISH_FILE), b"polish").unwrap();
        fs::write(root.join(JAPANESE_FILE), b"japanese").unwrap();
    });
    let root = harness.root.clone();

    let nfd_directory = root.join("cafe\u{301}");
    let file_variants = [
        ("nfc", root.join(DIRECTORY).join("policy.yaml")),
        ("nfd-directory", nfd_directory.join("policy.yaml")),
        (
            "nfkc-fullwidth-file",
            root.join(DIRECTORY).join(FULLWIDTH_FILE),
        ),
        (
            "nfd-directory-and-fullwidth-file",
            nfd_directory.join(FULLWIDTH_FILE),
        ),
        (
            "zero-width-joiner",
            root.join(DIRECTORY).join("policy\u{200d}.yaml"),
        ),
        (
            "right-to-left-override",
            root.join(DIRECTORY).join("policy\u{202e}.yaml"),
        ),
        (
            "mixed-case",
            root.join(MIXED_CASE_DIRECTORY).join("POLICY.YAML"),
        ),
    ];
    let directory_variants = [
        ("nfc", root.join(DIRECTORY)),
        ("nfd", nfd_directory.clone()),
        ("nfkc-fullwidth", root.join(FULLWIDTH_DIRECTORY)),
        ("mixed-case", root.join(MIXED_CASE_DIRECTORY)),
    ];

    for (label, path) in &file_variants {
        let text = path.to_string_lossy().into_owned();
        let response = call(&harness.proxy, "read_text_file", json!({"path":text})).await;
        assert_denied(&response, &format!("read {label}"));
        let response = call(&harness.proxy, "write_file", json!({"path":text})).await;
        assert_denied(&response, &format!("write {label}"));
        let response = read_resource(&harness.proxy, &format!("file://{text}")).await;
        assert_denied(&response, &format!("resources/read {label}"));
    }
    for (label, directory) in &directory_variants {
        let response = call(
            &harness.proxy,
            "move_file",
            json!({"source":directory,"destination":root.join("moved")}),
        )
        .await;
        assert_denied(&response, &format!("move {label}"));
    }
    // The secrets file is reachable through the same equivalent directory
    // names, so the same spellings must be denied for it as well.
    for (label, directory) in &directory_variants {
        let text = directory
            .join("secrets.json")
            .to_string_lossy()
            .into_owned();
        let response = call(&harness.proxy, "read_text_file", json!({"path":text})).await;
        assert_denied(&response, &format!("read secrets {label}"));
    }

    // Nothing was forwarded to the filesystem server and nothing changed.
    assert!(
        logged_calls(&harness.log).trim().is_empty(),
        "denied calls reached the upstream:\n{}",
        logged_calls(&harness.log)
    );
    assert_eq!(
        fs::read_to_string(root.join(DIRECTORY).join("policy.yaml")).unwrap(),
        "PROTECTED"
    );
    assert_eq!(
        fs::read_to_string(root.join(DIRECTORY).join("secrets.json")).unwrap(),
        "SECRET"
    );
    assert!(!root.join("moved").exists(), "a denied move was executed");
    // APFS treats NFC and NFD spellings as the same directory entry, so the
    // NFD spelling exists by definition on macOS. Assert that no *separate*
    // alias object was created: if the spelling is visible, both spellings
    // must resolve to the same directory.
    if nfd_directory.exists() {
        assert_eq!(
            fs::canonicalize(&nfd_directory).ok(),
            fs::canonicalize(root.join(DIRECTORY)).ok(),
            "an NFD alias directory was created"
        );
    }
}

/// Ordinary Unicode names outside the protected set keep working, including
/// reads through the protected directory itself and `file:` resources.
#[tokio::test]
async fn ordinary_unicode_names_stay_usable_through_the_proxy() {
    let harness = harness(|root| {
        fs::create_dir_all(root.join(DIRECTORY)).unwrap();
        fs::write(root.join(DIRECTORY).join("policy.yaml"), b"PROTECTED").unwrap();
        fs::write(root.join(DIRECTORY).join("notes.txt"), b"notes").unwrap();
        fs::write(root.join(POLISH_FILE), b"polish").unwrap();
        fs::write(root.join(JAPANESE_FILE), b"japanese").unwrap();
    });
    let root = harness.root.clone();

    let allowed = [
        (
            "nfc-sibling",
            root.join(DIRECTORY).join("notes.txt"),
            "notes",
        ),
        ("polish", root.join(POLISH_FILE), "polish"),
        ("japanese", root.join(JAPANESE_FILE), "japanese"),
        (
            "nfd-outside-protected-set",
            root.join("cafe\u{301}-notes.txt"),
            "",
        ),
        (
            "nfkc-outside-protected-set",
            root.join("\u{ff5a}\u{ff41}\u{ff5a}.txt"),
            "",
        ),
    ];
    for (label, path, expected) in &allowed {
        let text = path.to_string_lossy().into_owned();
        let response = call(&harness.proxy, "read_text_file", json!({"path":text})).await;
        assert!(response.get("error").is_none(), "{label}: {response:?}");
        if !expected.is_empty() {
            assert_eq!(
                response["result"]["content"][0]["text"], *expected,
                "{label}: {response:?}"
            );
        }
    }
    let uri = format!("file://{}", root.join(POLISH_FILE).to_string_lossy());
    let response = read_resource(&harness.proxy, &uri).await;
    assert!(response.get("error").is_none(), "{uri}: {response:?}");
    assert_eq!(response["result"]["contents"][0]["text"], "polish");

    let log = logged_calls(&harness.log);
    assert!(log.contains("notes.txt"), "{log}");
    assert!(log.contains(POLISH_FILE), "{log}");
    assert!(log.contains(JAPANESE_FILE), "{log}");
    assert!(log.contains("resources/read"), "{log}");
}
