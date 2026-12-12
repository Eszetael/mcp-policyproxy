use mcp_policyproxy::{
    config::{TaintConfig, TaintRule, ToolRef},
    dlp::Dlp,
    session::Session,
    taint,
};
use serde_json::json;

#[test]
fn redacts_high_confidence_tokens_and_blocks_tainted_egress() {
    let dlp = Dlp::new(
        4096,
        vec!["aws".into(), "github".into(), "slack_xox".into()],
    );
    let scan = dlp.scan(&json!({"text":"AKIA1234567890ABCDEF ghp_abcdefghijklmnopqrstuvwxyzABCDEFGHIJKL xoxb-1234567890-abcdefghijkl"}), true);
    assert_eq!(scan.redactions, 3);
    assert!(
        scan.value["text"]
            .as_str()
            .unwrap()
            .contains("[REDACTED:aws:")
    );
    let clean = dlp.scan(
        &json!({"text":"550e8400-e29b-41d4-a716-446655440000 printf SHA256"}),
        true,
    );
    assert_eq!(clean.redactions, 0);

    use base64::Engine;
    let encoded = base64::engine::general_purpose::STANDARD.encode("AKIA1234567890ABCDEF");
    let encoded_result = dlp.scan(&json!({"value":encoded}), true);
    assert_eq!(encoded_result.redactions, 1);
    let db_scan = Dlp::new(4096, vec!["db_url".into()]).scan(
        &json!({"local":"postgres://user:pass@localhost/db","remote":"postgres://user:pass@db.example/db"}),
        true,
    );
    assert_eq!(db_scan.redactions, 1);
    assert_eq!(db_scan.value["local"], "postgres://user:pass@localhost/db");

    let config = TaintConfig {
        rules: vec![TaintRule {
            when_tainted: vec!["private".into()],
            on_target: vec!["egress".into()],
            action: "deny".into(),
            exempt_tools: vec![ToolRef {
                server: "git".into(),
                tool: "status".into(),
            }],
        }],
    };
    let session = Session {
        labels: ["private".to_owned()].into_iter().collect(),
        ..Session::default()
    };
    assert!(taint::should_deny(
        &config,
        &session,
        &["egress".into()],
        "fetch",
        "send"
    ));
    assert!(!taint::should_deny(
        &config,
        &session,
        &["egress".into()],
        "git",
        "status"
    ));

    let confirm_config = TaintConfig {
        rules: vec![TaintRule {
            when_tainted: vec!["private".into()],
            on_target: vec!["egress".into()],
            action: "confirm".into(),
            exempt_tools: Vec::new(),
        }],
    };
    assert!(taint::should_deny(
        &confirm_config,
        &session,
        &["egress".into()],
        "fetch",
        "send"
    ));
    let mut elicitation_session = session;
    elicitation_session.elicitation_supported = true;
    assert!(!taint::should_deny(
        &confirm_config,
        &elicitation_session,
        &["egress".into()],
        "fetch",
        "send"
    ));
    assert!(taint::should_confirm(
        &confirm_config,
        &elicitation_session,
        &["egress".into()],
        "fetch",
        "send"
    ));
}
