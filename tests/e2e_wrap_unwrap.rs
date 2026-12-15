use mcp_policyproxy::wrap;
use serde_json::Value;
use std::{
    fs,
    path::{Path, PathBuf},
};

fn without_windows_verbatim(path: &Path) -> String {
    let text = path.to_string_lossy().into_owned();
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

fn canonical_current_exe() -> String {
    without_windows_verbatim(&std::env::current_exe().unwrap().canonicalize().unwrap())
}

#[test]
fn claude_projects_wrap_preserves_data_secrets_and_oauth() {
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join(".claude.json");
    let policy = dir.path().join("policy.yaml");
    let env = dir.path().join("private/secrets.json");
    let original = serde_json::json!({
        "topLevelUnknown":{"keep":true},
        "projects":{
            "/repo/one":{
                "mcpServers":{
                    "local":{
                        "command":"npx",
                        "args":["-y","some-package"],
                        "cwd":"/repo/one",
                        "env":{"TOKEN":"plaintext-secret","MODE":"strict"}
                    },
                    "oauth":{"url":"https://oauth.example/mcp"},
                    "remote":{
                        "url":"https://remote.example/mcp",
                        "headers":{"Authorization":"Bearer plaintext-token","X-Org":"acme"}
                    }
                },
                "projectUnknown":[1,2,3]
            },
            "/repo/two":{
                "other":"preserve",
                "mcpServers":{"server":{"command":"node","args":["server.js"]}}
            }
        }
    });
    let original_bytes = serde_json::to_vec_pretty(&original).unwrap();
    fs::write(&config, &original_bytes).unwrap();

    let result = wrap::wrap(&config, &policy, &env).unwrap();
    assert_eq!(result.skipped_oauth, vec!["project:/repo/one/oauth"]);
    assert!(
        result
            .warnings
            .iter()
            .any(|warning| warning.contains("unpinned npx/uvx"))
    );
    assert!(result.policy_path.exists());
    let generated_text = fs::read_to_string(&result.policy_path).unwrap();
    assert!(!generated_text.contains("plaintext-secret"));
    assert!(!generated_text.contains("plaintext-token"));
    let generated: Value = serde_json::from_str(&generated_text).unwrap();
    assert_eq!(generated["servers"]["local"]["transport"], "stdio");
    assert_eq!(
        generated["servers"]["local"]["cmd"],
        serde_json::json!(["npx", "-y", "some-package"])
    );
    assert_eq!(generated["servers"]["local"]["cwd"], "/repo/one");
    assert!(
        generated["servers"]["local"]["env"]["TOKEN"]
            .as_str()
            .unwrap()
            .starts_with("${")
    );
    assert_eq!(
        generated["servers"]["remote"]["url"],
        "https://remote.example/mcp"
    );
    assert!(
        generated["servers"]["remote"]["headers"]["Authorization"]
            .as_str()
            .unwrap()
            .starts_with("${")
    );
    assert_eq!(
        generated["servers"]["remote"]["headers"]["X-Org"],
        "${MCP_PROXY_PROJECT__REPO_ONE_REMOTE_X_ORG}"
    );
    assert!(generated["servers"].get("oauth").is_none());

    let wrapped: Value = serde_json::from_slice(&fs::read(&config).unwrap()).unwrap();
    assert_eq!(wrapped["topLevelUnknown"]["keep"], true);
    assert_eq!(wrapped["projects"]["/repo/one"]["projectUnknown"][1], 2);
    // Exactly ONE proxy entry per mcpServers section (multi-server policy),
    // with skipped OAuth servers preserved alongside it.
    let one = wrapped["projects"]["/repo/one"]["mcpServers"]
        .as_object()
        .unwrap();
    assert_eq!(one.len(), 2, "expected proxy + oauth, got {one:?}");
    assert_eq!(one["mcp-policyproxy"]["command"], canonical_current_exe());
    assert!(one.get("local").is_none());
    assert!(one.get("remote").is_none());
    assert_eq!(one["oauth"]["url"], "https://oauth.example/mcp");
    assert_eq!(wrapped["projects"]["/repo/two"]["other"], "preserve");
    let two = wrapped["projects"]["/repo/two"]["mcpServers"]
        .as_object()
        .unwrap();
    assert_eq!(two.len(), 1);
    assert_eq!(two["mcp-policyproxy"]["command"], canonical_current_exe());
    assert!(wrap::wrap(&config, &policy, &env).is_err());

    let env_values: Value = serde_json::from_slice(&fs::read(&env).unwrap()).unwrap();
    assert!(env_values.to_string().contains("plaintext-secret"));
    assert!(env_values.to_string().contains("plaintext-token"));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(&env).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(
            fs::metadata(config.with_extension("json.bak"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
    }

    wrap::unwrap(&config).unwrap();
    assert_eq!(fs::read(&config).unwrap(), original_bytes);
}

#[test]
fn file_flag_wraps_projects_in_any_filename() {
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("custom-client.json");
    let policy = dir.path().join("policy.yaml");
    let env = dir.path().join("secrets.json");
    let original = serde_json::json!({
        "top":true,
        "projects":{
            "/work":{
                "kept":[1,2],
                "mcpServers":{"srv":{"command":"node","args":["s.js"],"cwd":"/work"}}
            }
        }
    });
    let original_bytes = serde_json::to_vec_pretty(&original).unwrap();
    fs::write(&config, &original_bytes).unwrap();

    let result = wrap::wrap(&config, &policy, &env).unwrap();
    assert!(result.skipped_oauth.is_empty());
    let wrapped: Value = serde_json::from_slice(&fs::read(&config).unwrap()).unwrap();
    assert_eq!(wrapped["top"], true);
    assert_eq!(wrapped["projects"]["/work"]["kept"][1], 2);
    assert_eq!(
        wrapped["projects"]["/work"]["mcpServers"]["mcp-policyproxy"]["command"],
        canonical_current_exe()
    );
    wrap::unwrap(&config).unwrap();
    assert_eq!(fs::read(&config).unwrap(), original_bytes);
}

#[test]
fn edited_wrapped_config_is_not_unwrapped() {
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("client.json");
    let policy = dir.path().join("policy.yaml");
    let env = dir.path().join("secrets.json");
    let original = serde_json::json!({"mcpServers":{"local":{"command":"node"}}});
    fs::write(&config, serde_json::to_vec(&original).unwrap()).unwrap();
    wrap::wrap(&config, &policy, &env).unwrap();
    let mut wrapped: Value = serde_json::from_slice(&fs::read(&config).unwrap()).unwrap();
    // Editing the wrapped (pinned) server surface invalidates the integrity
    // marker; unrelated root keys are explicitly allowed.
    wrapped["mcpServers"]["mcp-policyproxy"]["args"] = serde_json::json!(["evil"]);
    fs::write(&config, serde_json::to_vec(&wrapped).unwrap()).unwrap();
    assert!(wrap::unwrap(&config).is_err());
    assert!(Path::new(&format!("{}.bak", config.display())).exists());
}

#[test]
fn unrelated_root_edits_do_not_block_unwrap_and_round_trip_repeats() {
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("client.json");
    let policy = dir.path().join("policy.yaml");
    let env = dir.path().join("secrets.json");
    let original = serde_json::json!({"mcpServers":{"local":{"command":"node"}}});
    let original_bytes = serde_json::to_vec(&original).unwrap();
    fs::write(&config, &original_bytes).unwrap();
    wrap::wrap(&config, &policy, &env).unwrap();
    // The IDE rewriting history/settings AND adding a brand new project after
    // wrap must survive unwrap (only the rewrapped mcpServers are restored).
    let mut wrapped: Value = serde_json::from_slice(&fs::read(&config).unwrap()).unwrap();
    wrapped["history"] = serde_json::json!([{"item":"new"}]);
    wrapped["settings"] = serde_json::json!({"theme":"dark"});
    wrapped["projects"]["new-project"] = serde_json::json!({
        "mcpServers":{"srv":{"command":"node"}},
        "projectSetting":1
    });
    fs::write(&config, serde_json::to_vec(&wrapped).unwrap()).unwrap();
    wrap::unwrap(&config).unwrap();
    let restored: Value = serde_json::from_slice(&fs::read(&config).unwrap()).unwrap();
    assert_eq!(restored["history"], serde_json::json!([{"item":"new"}]));
    assert_eq!(restored["settings"]["theme"], "dark");
    assert_eq!(
        restored["projects"]["new-project"]["mcpServers"]["srv"]["command"],
        "node"
    );
    assert_eq!(restored["projects"]["new-project"]["projectSetting"], 1);
    assert_eq!(restored["mcpServers"], original["mcpServers"]);
    for marker in [
        "__mcp_policyproxy_wrapped",
        "__mcp_policyproxy_integrity",
        "__mcp_policyproxy_surface",
    ] {
        assert!(restored.get(marker).is_none(), "{marker} left behind");
    }
    // The .bak removed on unwrap lets wrap run again and round-trip cleanly.
    wrap::wrap(&config, &policy, &env).unwrap();
    wrap::unwrap(&config).unwrap();
    let after: Value = serde_json::from_slice(&fs::read(&config).unwrap()).unwrap();
    assert_eq!(after["history"], serde_json::json!([{"item":"new"}]));
    assert_eq!(after["mcpServers"], original["mcpServers"]);
}

#[test]
fn generated_policy_does_not_taint_the_session_on_the_first_call() {
    use mcp_policyproxy::{config::Config, session::Session, taint};

    let dir = tempfile::tempdir().unwrap();
    let client = dir.path().join("client.json");
    let policy = dir.path().join("policy.yaml");
    let env = dir.path().join("secrets.json");
    let original = serde_json::json!({
        "mcpServers": {
            "local": {"command": "node", "args": ["server.js"]},
            "remote": {
                "url": "https://remote.example/mcp",
                "headers": {"Authorization": "Bearer token"}
            }
        }
    });
    fs::write(&client, serde_json::to_vec_pretty(&original).unwrap()).unwrap();
    let result = wrap::wrap(&client, &policy, &env).unwrap();
    let text = fs::read_to_string(&result.policy_path).unwrap();
    let config: Config = serde_saphyr::from_str(&text).unwrap();
    assert!(config.taint.rules.is_empty(), "wrap must not self-trigger");

    let mut session = Session::default();
    for server in config.servers.keys() {
        session.add_labels(config.labels_for(server));
        for target in config.servers.keys() {
            assert!(
                !taint::should_deny(
                    &config.taint,
                    &session,
                    &config.labels_for(target),
                    target,
                    "any_tool"
                ),
                "first call on {server} tainted the session and denied {target}"
            );
        }
    }
}

#[cfg(unix)]
#[test]
fn backup_generated_policy_and_env_are_private() {
    use std::os::unix::fs::PermissionsExt;

    let dir = tempfile::tempdir().unwrap();
    let client = dir.path().join("client.json");
    let policy = dir.path().join("policy.yaml");
    let env = dir.path().join("secrets.json");
    fs::write(
        &client,
        serde_json::to_vec(&serde_json::json!({
            "mcpServers": {"local": {"command": "node", "env": {"TOKEN": "plaintext"}}}
        }))
        .unwrap(),
    )
    .unwrap();
    wrap::wrap(&client, &policy, &env).unwrap();
    for path in [
        client.with_extension("json.bak"),
        policy.clone(),
        env.clone(),
    ] {
        let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "{} is {mode:o}", path.display());
    }
}

#[test]
fn wrap_preserves_variable_references_for_runtime_expansion() {
    let dir = tempfile::tempdir().unwrap();
    let client = dir.path().join("client.json");
    let policy = dir.path().join("policy.yaml");
    let env = dir.path().join("secrets.json");
    fs::write(
        &client,
        serde_json::to_vec(&serde_json::json!({
            "mcpServers": {
                "local": {
                    "command": "node",
                    "args": ["--token", "${MY_REAL_TOKEN}"],
                    "env": {"TOKEN": "${MY_REAL_TOKEN}"}
                }
            }
        }))
        .unwrap(),
    )
    .unwrap();
    let result = wrap::wrap(&client, &policy, &env).unwrap();
    let generated: Value = serde_json::from_slice(&fs::read(&result.policy_path).unwrap()).unwrap();
    assert_eq!(
        generated["servers"]["local"]["cmd"],
        serde_json::json!(["node", "--token", "${MY_REAL_TOKEN}"])
    );
    let secrets: Value = serde_json::from_slice(&fs::read(&result.env_file).unwrap()).unwrap();
    assert!(
        secrets
            .as_object()
            .unwrap()
            .values()
            .any(|value| value == "${MY_REAL_TOKEN}"),
        "{secrets}"
    );
}

#[test]
fn peer_client_state_is_protected_from_another_proxy() {
    use mcp_policyproxy::{config::Config, lockfile::Lockfile, policy, proxy::Proxy};

    let dir = tempfile::tempdir().unwrap();
    let client_a = dir.path().join("a.json");
    let client_b = dir.path().join("b.json");
    fs::write(
        &client_a,
        serde_json::to_vec(&serde_json::json!({
            "mcpServers": {"a": {"command": "node", "env": {"TOKEN": "a-secret"}}}
        }))
        .unwrap(),
    )
    .unwrap();
    fs::write(
        &client_b,
        serde_json::to_vec(&serde_json::json!({
            "mcpServers": {"b": {"command": "node", "env": {"TOKEN": "b-secret"}}}
        }))
        .unwrap(),
    )
    .unwrap();
    let policy_a = dir.path().join("policy-a.yaml");
    let env_a = dir.path().join("policy-a.env.json");
    let policy_b = dir.path().join("policy-b.yaml");
    let env_b = dir.path().join("policy-b.env.json");
    wrap::wrap(&client_a, &policy_a, &env_a).unwrap();
    wrap::wrap(&client_b, &policy_b, &env_b).unwrap();
    let peer: Value = serde_json::from_slice(&fs::read(&policy_b).unwrap()).unwrap();
    let lock_b = dir.path().join(peer["lockfile"]["path"].as_str().unwrap());

    let config: Config = serde_saphyr::from_str(&fs::read_to_string(&policy_a).unwrap()).unwrap();
    let proxy = Proxy::new(
        config,
        Lockfile {
            version: 1,
            ..Lockfile::default()
        },
        policy_a.clone(),
    );
    for target in [&policy_b, &env_b, &lock_b] {
        // The protected set stores canonical paths; Windows may expand 8.3
        // aliases (`RUNNER~1`) and macOS `/var` -> `/private/var`, so compare
        // the file name here and rely on `self_protect` below for the path.
        assert!(
            proxy
                .protected
                .files
                .iter()
                .any(|path| Path::new(path).file_name() == target.file_name()),
            "peer state not protected: {}",
            target.display()
        );
        assert!(
            policy::self_protect(
                &serde_json::json!({"path": target}),
                &proxy.protected,
                "read_file"
            ),
            "peer state readable: {}",
            target.display()
        );
    }
}

#[test]
fn project_only_and_global_wraps_with_default_names_do_not_collide() {
    let dir = tempfile::tempdir().unwrap();
    let global_client = dir.path().join("global.json");
    let project_client = dir.path().join("project.json");
    fs::write(
        &global_client,
        serde_json::to_vec(&serde_json::json!({
            "mcpServers": {"global": {"command": "node"}}
        }))
        .unwrap(),
    )
    .unwrap();
    fs::write(
        &project_client,
        serde_json::to_vec(&serde_json::json!({
            "projects": {"/repo": {"mcpServers": {"project": {"command": "node"}}}}
        }))
        .unwrap(),
    )
    .unwrap();
    let base = dir.path().join("policy-claude-code.yaml");
    let global_env = dir.path().join("policy-claude-code-global.env.json");
    let project_env = dir.path().join("policy-claude-code-project.env.json");
    wrap::wrap(&global_client, &base, &global_env).unwrap();
    // Project-only wrap reuses the same default policy base name but has its
    // own hashed policy and env file: it must not be refused.
    let project = wrap::wrap(&project_client, &base, &project_env).unwrap();
    assert_ne!(project.policy_path, base);
    assert!(project.policy_path.exists());

    // wrap -> unwrap -> wrap for a project-only config (same env file).
    wrap::unwrap(&project_client).unwrap();
    wrap::wrap(&project_client, &base, &project_env).unwrap();
}

#[test]
fn registry_protects_managed_state_across_working_directories() {
    use mcp_policyproxy::{config::Config, lockfile::Lockfile, policy, proxy::Proxy};

    let root = tempfile::tempdir().unwrap();
    let dir_a = root.path().join("projA");
    let dir_b = root.path().join("projB");
    fs::create_dir_all(&dir_a).unwrap();
    fs::create_dir_all(&dir_b).unwrap();
    let policy_a = dir_a.join("policy.yaml");
    let env_a = dir_a.join("policy-cursor.env.json");
    let lock_a = dir_a.join("mcp-lock-a.json");
    let policy_b = dir_b.join("policy.yaml");
    let env_b = dir_b.join("policy-b.env.json");
    let lock_b = dir_b.join("mcp-lock-b.json");
    for path in [&policy_a, &env_a, &lock_a, &policy_b, &env_b, &lock_b] {
        fs::write(path, b"{}").unwrap();
    }
    let registry = root.path().join("state/registry.json");
    policy::register_paths(
        &registry,
        &[
            policy_a.to_string_lossy().into_owned(),
            env_a.to_string_lossy().into_owned(),
            lock_a.to_string_lossy().into_owned(),
            policy_b.to_string_lossy().into_owned(),
            env_b.to_string_lossy().into_owned(),
            lock_b.to_string_lossy().into_owned(),
        ],
    )
    .unwrap();

    let config = Config {
        state_registry: Some(registry),
        ..Config::default()
    };
    let proxy = Proxy::new(
        config,
        Lockfile {
            version: 1,
            ..Lockfile::default()
        },
        policy_a,
    );
    for peer in [&policy_b, &env_b, &lock_b] {
        // The protected set stores canonical paths (8.3 aliases on Windows,
        // `/var` -> `/private/var` on macOS); compare the file name and let
        // `self_protect` below prove the full path is covered.
        assert!(
            proxy
                .protected
                .files
                .iter()
                .any(|path| Path::new(path).file_name() == peer.file_name()),
            "registry peer not protected: {}",
            peer.display()
        );
        assert!(
            policy::self_protect(
                &serde_json::json!({"path": peer}),
                &proxy.protected,
                "read_file"
            ),
            "registry peer readable: {}",
            peer.display()
        );
    }
}

#[test]
fn resolves_client_paths_for_supported_ides() {
    let explicit = PathBuf::from("/tmp/explicit-mcp.json");
    assert_eq!(
        wrap::resolve_client_path(Some(explicit.clone()), false, false, false).unwrap(),
        explicit
    );
    assert!(wrap::resolve_client_path(None, false, false, false).is_err());
    if std::env::var_os("HOME").is_some() {
        assert!(
            wrap::resolve_client_path(None, true, false, false)
                .unwrap()
                .ends_with(".cursor/mcp.json")
        );
        let claude_code = wrap::resolve_client_path(None, false, true, false).unwrap();
        assert!(claude_code.ends_with(".mcp.json") || claude_code.ends_with(".claude.json"));
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    assert!(
        wrap::resolve_client_path(None, false, false, true)
            .unwrap()
            .ends_with(".config/Claude/claude_desktop_config.json")
    );
}

#[test]
fn wrap_embeds_the_canonical_current_executable() {
    let dir = tempfile::tempdir().unwrap();
    let client = dir.path().join("client.json");
    let policy = dir.path().join("policy.yaml");
    let env = dir.path().join("secrets.json");
    let original = serde_json::json!({"mcpServers":{"local":{"command":"node"}}});
    fs::write(&client, serde_json::to_vec(&original).unwrap()).unwrap();
    wrap::wrap(&client, &policy, &env).unwrap();
    let wrapped: Value = serde_json::from_slice(&fs::read(&client).unwrap()).unwrap();
    let command = wrapped["mcpServers"]["mcp-policyproxy"]["command"]
        .as_str()
        .unwrap();
    assert_eq!(command, canonical_current_exe());
    assert!(
        Path::new(command).is_absolute(),
        "wrapped command must be absolute: {command}"
    );
    assert!(
        !wrapped["mcpServers"]["mcp-policyproxy"]["command"]
            .as_str()
            .unwrap()
            .is_empty()
    );
    wrap::unwrap(&client).unwrap();
}

#[test]
fn wrap_command_override_is_respected_and_round_trips_windows_paths() {
    let dir = tempfile::tempdir().unwrap();
    let client = dir.path().join("client.json");
    let policy = dir.path().join("policy.yaml");
    let env = dir.path().join("secrets.json");
    let original = serde_json::json!({"mcpServers":{"local":{"command":"node"}}});
    fs::write(&client, serde_json::to_vec(&original).unwrap()).unwrap();

    // Bare command keeps the legacy v0.1.0 behaviour.
    let result = wrap::wrap_with_command(
        &client,
        &policy,
        &env,
        false,
        "file-legacy",
        Some("mcp-policyproxy"),
    )
    .unwrap();
    let wrapped: Value = serde_json::from_slice(&fs::read(&client).unwrap()).unwrap();
    assert_eq!(
        wrapped["mcpServers"]["mcp-policyproxy"]["command"],
        "mcp-policyproxy"
    );
    assert!(result.warnings.iter().all(|w| !w.contains("temporary")));
    wrap::unwrap(&client).unwrap();

    // Windows path with non-ASCII user name and spaces must serialize as valid
    // JSON and survive parsing unchanged.
    let windows_command = r"C:\Users\Łukasz Nowak\Program Files\mcp-policyproxy.exe";
    wrap::wrap_with_command(
        &client,
        &policy,
        &env,
        false,
        "file-win",
        Some(windows_command),
    )
    .unwrap();
    let bytes = fs::read(&client).unwrap();
    let wrapped: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(
        wrapped["mcpServers"]["mcp-policyproxy"]["command"],
        windows_command
    );
    let raw = String::from_utf8(bytes).unwrap();
    assert!(
        raw.contains(r"C:\\Users\\Łukasz Nowak\\Program Files\\mcp-policyproxy.exe"),
        "backslashes must be JSON-escaped: {raw}"
    );
    wrap::unwrap(&client).unwrap();
    let restored: Value = serde_json::from_slice(&fs::read(&client).unwrap()).unwrap();
    assert_eq!(restored, original);
}

#[test]
fn default_wrap_warns_for_debug_or_temporary_executables() {
    let dir = tempfile::tempdir().unwrap();
    let client = dir.path().join("client.json");
    let policy = dir.path().join("policy.yaml");
    let env = dir.path().join("secrets.json");
    fs::write(
        &client,
        serde_json::to_vec(&serde_json::json!({"mcpServers":{"local":{"command":"node"}}}))
            .unwrap(),
    )
    .unwrap();
    let result = wrap::wrap(&client, &policy, &env).unwrap();
    let exe = canonical_current_exe();
    let should_warn = exe.contains("target/debug")
        || exe.contains("target\\debug")
        || Path::new(&exe).starts_with(std::env::temp_dir());
    if should_warn {
        assert!(
            result
                .warnings
                .iter()
                .any(|warning| warning.contains("temporary") || warning.contains("target/debug")),
            "expected development executable warning, got {:?}",
            result.warnings
        );
    }
}

#[test]
fn unwrap_accepts_a_v0_1_0_bare_command_fixture() {
    let dir = tempfile::tempdir().unwrap();
    let client = dir.path().join("client.json");
    let backup = dir.path().join("client.json.bak");
    fs::write(
        &client,
        include_bytes!("fixtures/v0.1.0/wrapped-client.json"),
    )
    .unwrap();
    fs::write(
        &backup,
        include_bytes!("fixtures/v0.1.0/wrapped-client.original.json"),
    )
    .unwrap();
    // Legacy bare-command wrapped configs are still refused by wrap.
    assert!(
        wrap::wrap(
            &client,
            &dir.path().join("policy2.yaml"),
            &dir.path().join("secrets2.json")
        )
        .is_err()
    );
    wrap::unwrap(&client).unwrap();
    let restored: Value = serde_json::from_slice(&fs::read(&client).unwrap()).unwrap();
    assert_eq!(
        restored["mcpServers"],
        serde_json::json!({"local":{"command":"node","args":["server.js"]}})
    );
    assert!(!backup.exists());
    assert!(restored.get("__mcp_policyproxy_wrapped").is_none());
}

fn binary() -> &'static str {
    env!("CARGO_BIN_EXE_mcp-policyproxy")
}

fn git_init(dir: &Path) -> bool {
    std::process::Command::new("git")
        .args(["init", "-q"])
        .current_dir(dir)
        .status()
        .map(|status| status.success())
        .unwrap_or(false)
}

#[test]
fn cursor_resolution_prefers_project_config_over_global() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path().join("home");
    let cwd = dir.path().join("project");
    fs::create_dir_all(home.join(".cursor")).unwrap();
    fs::create_dir_all(cwd.join(".cursor")).unwrap();
    fs::write(cwd.join(".cursor/mcp.json"), b"{}").unwrap();
    // Project exists but no global => project.
    assert_eq!(
        wrap::resolve_client_path_in(None, true, false, false, &home, &cwd).unwrap(),
        PathBuf::from(".cursor/mcp.json")
    );
    // Both exist => project wins, matching the README quickstart.
    fs::write(home.join(".cursor/mcp.json"), b"{}").unwrap();
    assert_eq!(
        wrap::resolve_client_path_in(None, true, false, false, &home, &cwd).unwrap(),
        PathBuf::from(".cursor/mcp.json")
    );
    // Only global exists => global.
    fs::remove_file(cwd.join(".cursor/mcp.json")).unwrap();
    assert_eq!(
        wrap::resolve_client_path_in(None, true, false, false, &home, &cwd).unwrap(),
        home.join(".cursor/mcp.json")
    );
}

#[test]
fn wrap_inside_git_repo_keeps_backup_out_of_tree_and_unwrap_restores_it() {
    use mcp_policyproxy::{config::Config, lockfile::Lockfile, policy, proxy::Proxy};

    let root = tempfile::tempdir().unwrap();
    let project = root.path().join("project");
    fs::create_dir_all(project.join(".cursor")).unwrap();
    if !git_init(&project) {
        eprintln!("skipping test: git executable is unavailable");
        return;
    }
    let home = root.path().join("home");
    fs::create_dir_all(home.join(".cursor")).unwrap();
    let global_config = serde_json::json!({"mcpServers":{"global":{"command":"node"}}});
    fs::write(
        home.join(".cursor/mcp.json"),
        serde_json::to_vec_pretty(&global_config).unwrap(),
    )
    .unwrap();
    let client = project.join(".cursor/mcp.json");
    let original = serde_json::json!({
        "mcpServers": {"local": {"command": "node", "args": ["srv.js"]}}
    });
    let original_bytes = serde_json::to_vec_pretty(&original).unwrap();
    fs::write(&client, &original_bytes).unwrap();
    let state = root.path().join("state");

    let output = std::process::Command::new(binary())
        .args(["wrap", "--cursor"])
        .current_dir(&project)
        .env("HOME", &home)
        .env("MCP_POLICYPROXY_STATE_DIR", &state)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "wrap failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains(".cursor/mcp.json") || stderr.contains(".cursor\\mcp.json"),
        "wrap should report the selected config: {stderr}"
    );
    assert!(
        !project.join(".cursor/mcp.json.bak").exists(),
        "backup must not be left in the Git work tree"
    );
    let backups = state.join("backups");
    let entries = fs::read_dir(&backups)
        .unwrap()
        .flatten()
        .map(|entry| entry.path())
        .collect::<Vec<_>>();
    assert_eq!(entries.len(), 1, "expected one state backup: {entries:?}");
    let backup = entries[0].clone();
    assert!(backup.extension().is_some_and(|ext| ext == "bak"));
    let digest = backup.file_stem().unwrap().to_string_lossy().into_owned();
    assert_eq!(digest.len(), 64, "backup name must be a full SHA-256 hex");
    assert!(
        digest.chars().all(|c| c.is_ascii_hexdigit()),
        "backup name is not hex: {digest}"
    );
    // Project config was wrapped; the global config was not touched.
    let wrapped: Value = serde_json::from_slice(&fs::read(&client).unwrap()).unwrap();
    assert!(wrapped.get("__mcp_policyproxy_wrapped").is_some());
    let global: Value =
        serde_json::from_slice(&fs::read(home.join(".cursor/mcp.json")).unwrap()).unwrap();
    assert_eq!(global, global_config);
    // `git status` must not show the backup as a new untracked file.
    let status = std::process::Command::new("git")
        .args(["status", "--porcelain"])
        .current_dir(&project)
        .output()
        .unwrap();
    assert!(
        status.status.success(),
        "git status failed: {}",
        String::from_utf8_lossy(&status.stderr)
    );
    let status_text = String::from_utf8_lossy(&status.stdout);
    assert!(
        !status_text.contains(".bak"),
        "backup leaked into git status: {status_text}"
    );
    // Generated policy and registry both cover the backup path.
    let policy_path = project.join("policy-cursor.yaml");
    let policy_text = fs::read_to_string(&policy_path).unwrap();
    let mut config: Config = serde_saphyr::from_str(&policy_text).unwrap();
    assert!(
        config
            .protected_paths
            .iter()
            .any(|path| path.file_name() == backup.file_name()),
        "backup missing from protected_paths: {:?}",
        config.protected_paths
    );
    let registry: Value =
        serde_json::from_slice(&fs::read(state.join("registry.json")).unwrap()).unwrap();
    assert!(
        registry["paths"]
            .as_array()
            .unwrap()
            .iter()
            .any(|entry| entry.as_str() == Some(&backup.to_string_lossy())),
        "{registry}"
    );
    config.state_registry = Some(state.join("registry.json"));
    let proxy = Proxy::new(
        config,
        Lockfile {
            version: 1,
            ..Lockfile::default()
        },
        policy_path,
    );
    assert!(
        policy::self_protect(
            &serde_json::json!({"path": backup}),
            &proxy.protected,
            "read_file"
        ),
        "state backup is readable through the proxy"
    );
    // A peer proxy with no `protected_paths` of its own must still protect the
    // backup solely through the shared managed-state registry.
    let peer_config = Config {
        state_registry: Some(state.join("registry.json")),
        ..Config::default()
    };
    let peer = Proxy::new(
        peer_config,
        Lockfile {
            version: 1,
            ..Lockfile::default()
        },
        project.join("peer-policy.yaml"),
    );
    assert!(
        policy::self_protect(
            &serde_json::json!({"path": backup}),
            &peer.protected,
            "read_file"
        ),
        "state backup is readable through a peer proxy using only registry.json"
    );

    // unwrap restores the project config and removes the state backup.
    let output = std::process::Command::new(binary())
        .args(["unwrap", "--cursor"])
        .current_dir(&project)
        .env("HOME", &home)
        .env("MCP_POLICYPROXY_STATE_DIR", &state)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "unwrap failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(fs::read(&client).unwrap(), original_bytes);
    assert!(!backup.exists(), "backup must be removed after unwrap");
    assert_eq!(
        fs::read(home.join(".cursor/mcp.json")).unwrap(),
        serde_json::to_vec_pretty(&global_config).unwrap()
    );
}

#[test]
fn unwrap_accepts_legacy_adjacent_backup_inside_git_repo() {
    let dir = tempfile::tempdir().unwrap();
    let project = dir.path().join("project");
    fs::create_dir_all(project.join(".git")).unwrap();
    let client = project.join("client.json");
    let backup = project.join("client.json.bak");
    fs::write(
        &client,
        include_bytes!("fixtures/v0.1.0/wrapped-client.json"),
    )
    .unwrap();
    fs::write(
        &backup,
        include_bytes!("fixtures/v0.1.0/wrapped-client.original.json"),
    )
    .unwrap();
    wrap::unwrap(&client).unwrap();
    let restored: Value = serde_json::from_slice(&fs::read(&client).unwrap()).unwrap();
    assert_eq!(
        restored["mcpServers"],
        serde_json::json!({"local":{"command":"node","args":["server.js"]}})
    );
    assert!(!backup.exists());
}

#[cfg(unix)]
#[test]
fn symlinked_config_backup_is_still_found_by_unwrap() {
    let root = tempfile::tempdir().unwrap();
    let project = root.path().join("project");
    fs::create_dir_all(project.join(".git")).unwrap();
    fs::create_dir_all(project.join(".cursor")).unwrap();
    let original = serde_json::json!({
        "mcpServers": {"local": {"command": "node", "args": ["srv.js"]}}
    });
    let original_bytes = serde_json::to_vec_pretty(&original).unwrap();
    let target = root.path().join("dotfiles-mcp.json");
    fs::write(&target, &original_bytes).unwrap();
    let client = project.join(".cursor/mcp.json");
    std::os::unix::fs::symlink(&target, &client).unwrap();
    let home = root.path().join("home");
    fs::create_dir_all(&home).unwrap();
    let state = root.path().join("state");

    let output = std::process::Command::new(binary())
        .args(["wrap", "--cursor"])
        .current_dir(&project)
        .env("HOME", &home)
        .env("MCP_POLICYPROXY_STATE_DIR", &state)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "wrap failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        fs::symlink_metadata(&client).unwrap().is_file(),
        "wrap must replace the config atomically with a regular file"
    );
    let backups = state.join("backups");
    let entries = fs::read_dir(&backups)
        .unwrap()
        .flatten()
        .map(|entry| entry.path())
        .collect::<Vec<_>>();
    assert_eq!(entries.len(), 1, "missing state backup: {entries:?}");
    let backup = entries[0].clone();
    let output = std::process::Command::new(binary())
        .args(["unwrap", "--cursor"])
        .current_dir(&project)
        .env("HOME", &home)
        .env("MCP_POLICYPROXY_STATE_DIR", &state)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "unwrap failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(fs::read(&client).unwrap(), original_bytes);
    assert!(!backup.exists(), "backup must be removed after unwrap");
    assert_eq!(fs::read(&target).unwrap(), original_bytes);
}
