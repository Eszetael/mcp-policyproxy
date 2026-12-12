use mcp_policyproxy::wrap;
use serde_json::Value;
use std::{fs, path::Path};

#[test]
fn wrap_preserves_unknown_keys_skips_oauth_and_restores_original() {
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("client.json");
    let policy = dir.path().join("policy.yaml");
    let env = dir.path().join("secrets.json");
    let original = serde_json::json!({
        "unknown":{"keep":true},
        "mcpServers":{
            "local":{"command":"node","args":["server.js"],"env":{"TOKEN":"plaintext-secret"}},
            "oauth":{"url":"https://example.test/mcp"}
        }
    });
    fs::write(&config, serde_json::to_vec_pretty(&original).unwrap()).unwrap();
    let result = wrap::wrap(&config, &policy, &env).unwrap();
    assert_eq!(result.skipped_oauth, vec!["oauth"]);
    assert!(
        !fs::read_to_string(&policy)
            .unwrap()
            .contains("plaintext-secret")
    );
    let wrapped: Value = serde_json::from_slice(&fs::read(&config).unwrap()).unwrap();
    assert_eq!(wrapped["unknown"]["keep"], true);
    assert_eq!(wrapped["mcpServers"]["local"]["command"], "mcp-policyproxy");
    let secrets: Value = serde_json::from_slice(&fs::read(&env).unwrap()).unwrap();
    assert!(secrets.to_string().contains("plaintext-secret"));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(&env).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
    wrap::unwrap(&config).unwrap();
    let restored: Value = serde_json::from_slice(&fs::read(&config).unwrap()).unwrap();
    assert_eq!(restored["mcpServers"], original["mcpServers"]);
    assert_eq!(restored["unknown"], original["unknown"]);
    assert!(
        Path::new(&format!("{}.bak", config.display())).exists()
            || dir.path().join("client.json.bak").exists()
    );
}
