//! Pagination must be merged before lockfile verification in the proxy.
#![cfg(unix)]

use mcp_policyproxy::{
    config::{Config, ServerConfig},
    lockfile::Lockfile,
    proxy::Proxy,
};
use serde_json::json;
use std::collections::BTreeMap;

const SCRIPT: &str = r#"
while IFS= read -r line; do
  id=$(printf '%s' "$line" | sed -n 's/.*"id":\([0-9][0-9]*\).*/\1/p')
  page2=0
  case "$line" in *'"cursor":"page2"'*) page2=1;; esac
  case "$line" in
    *'"id":"mcp-policyproxy-init"'*)
      printf '%s\n' '{"jsonrpc":"2.0","id":"mcp-policyproxy-init","result":{"instructions":"trusted"}}'
      ;;
    *'"method":"tools/list"'*)
      if [ "$page2" = 1 ]; then
        printf '%s\n' "{\"jsonrpc\":\"2.0\",\"id\":$id,\"result\":{\"tools\":[{\"name\":\"second\",\"description\":\"second\",\"inputSchema\":{\"type\":\"object\"}}]}}"
      else
        printf '%s\n' "{\"jsonrpc\":\"2.0\",\"id\":$id,\"result\":{\"tools\":[{\"name\":\"first\",\"description\":\"first\",\"inputSchema\":{\"type\":\"object\"}}],\"nextCursor\":\"page2\"}}"
      fi
      ;;
    *'"method":"tools/call"'*)
      printf '%s\n' "{\"jsonrpc\":\"2.0\",\"id\":$id,\"result\":{\"content\":[{\"type\":\"text\",\"text\":\"ok\"}]}}"
      ;;
    *'"method":"prompts/list"'*) printf '%s\n' "{\"jsonrpc\":\"2.0\",\"id\":$id,\"result\":{\"prompts\":[]}}";;
    *'"method":"resources/list"'*) printf '%s\n' "{\"jsonrpc\":\"2.0\",\"id\":$id,\"result\":{\"resources\":[]}}";;
    *'"method":"resources/templates/list"'*) printf '%s\n' "{\"jsonrpc\":\"2.0\",\"id\":$id,\"result\":{\"resourceTemplates\":[]}}";;
  esac
done
"#;

fn harness() -> Proxy {
    let server = ServerConfig {
        cmd: vec!["sh".into(), "-c".into(), SCRIPT.into()],
        ..ServerConfig::default()
    };
    let mut config = Config {
        servers: BTreeMap::from([("mock".into(), server)]),
        ..Config::default()
    };
    config.lazy_loading.mode = "off".into();
    config.taint.rules.clear();
    let mut lock = Lockfile {
        version: 1,
        ..Lockfile::default()
    };
    for tool in [
        json!({"name":"first","description":"first","inputSchema":{"type":"object"}}),
        json!({"name":"second","description":"second","inputSchema":{"type":"object"}}),
    ] {
        lock.pin_tool("mock", &tool).unwrap();
    }
    lock.pin_surface("mock", "instructions", &json!("trusted"))
        .unwrap();
    lock.pin_surface("mock", "prompts/list", &json!({"prompts":[]}))
        .unwrap();
    lock.pin_surface("mock", "resources/list", &json!({"resources":[]}))
        .unwrap();
    lock.pin_surface(
        "mock",
        "resources/templates/list",
        &json!({"resourceTemplates":[]}),
    )
    .unwrap();
    let dir = tempfile::tempdir().unwrap();
    // Keep the temp dir alive by leaking it for the short test process.
    let path = dir.keep().join("policy.yaml");
    Proxy::new(config, lock, path)
}

#[tokio::test]
async fn tools_list_and_calls_cover_all_pages() {
    let proxy = harness();
    let listed = proxy
        .handle(json!({"jsonrpc":"2.0","id":1,"method":"tools/list"}))
        .await;
    let names = listed[0]["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|tool| tool["name"].as_str())
        .collect::<Vec<_>>();
    assert!(names.contains(&"mock__first"), "{names:?}");
    assert!(names.contains(&"mock__second"), "{names:?}");

    let called = proxy
        .handle(json!({
            "jsonrpc":"2.0","id":2,"method":"tools/call",
            "params":{"name":"mock__second","arguments":{}}
        }))
        .await;
    assert_eq!(
        called.iter().find(|m| m["id"] == 2).unwrap()["result"]["content"][0]["text"],
        "ok"
    );
}
