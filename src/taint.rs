use crate::{
    config::{ServerConfig, TaintConfig},
    session::Session,
};
use globset::{GlobBuilder, GlobMatcher};
use serde_json::Value;

pub fn should_deny(
    config: &TaintConfig,
    session: &Session,
    labels: &[String],
    server: &str,
    tool: &str,
) -> bool {
    matching_rules(config, session, labels, server, tool).any(|rule| {
        rule.action == "deny" || (rule.action == "confirm" && !session.elicitation_supported)
    })
}

pub fn should_confirm(
    config: &TaintConfig,
    session: &Session,
    labels: &[String],
    server: &str,
    tool: &str,
) -> bool {
    session.elicitation_supported
        && matching_rules(config, session, labels, server, tool)
            .any(|rule| rule.action == "confirm")
}

fn matching_rules<'a>(
    config: &'a TaintConfig,
    session: &Session,
    labels: &[String],
    server: &str,
    tool: &str,
) -> impl Iterator<Item = &'a crate::config::TaintRule> {
    config.rules.iter().filter(move |rule| {
        let exempt = rule.exempt_tools.iter().any(|item| {
            item.server.eq_ignore_ascii_case(server) && item.tool.eq_ignore_ascii_case(tool)
        });
        if exempt {
            return false;
        }
        // `secret_seen` is a synthetic taint label: an observed secret taints
        // the session even when the source server carries no `private` label.
        let secret_taint = session.secret_seen
            && rule
                .when_tainted
                .iter()
                .any(|pattern| glob_match(pattern, std::iter::once("secret_seen")));
        let tainted = secret_taint
            || rule
                .when_tainted
                .iter()
                .any(|pattern| glob_match(pattern, session.labels.iter().map(String::as_str)));
        let target = rule
            .on_target
            .iter()
            .any(|pattern| glob_match(pattern, labels.iter().map(String::as_str)));
        tainted && target
    })
}

/// Evaluate per-tool `taint_on` rules for a call and return the labels they
/// acquire. A rule matches when the tool name matches and the value at the
/// JSON Pointer matches one of `path_glob` (the raw value or its file name).
pub fn labels_from_taint_on(server: &ServerConfig, tool: &str, arguments: &Value) -> Vec<String> {
    let mut labels = Vec::new();
    for rule in &server.taint_on {
        if !rule.tool.eq_ignore_ascii_case(tool) {
            continue;
        }
        let Some(value) = arguments.pointer(&rule.pointer) else {
            continue;
        };
        let text = match value {
            Value::String(text) => text.clone(),
            other => other.to_string(),
        };
        if rule.path_glob.is_empty() || path_matches(&rule.path_glob, &text) {
            for label in &rule.add_labels {
                if !labels.iter().any(|existing| existing == label) {
                    labels.push(label.clone());
                }
            }
        }
    }
    labels
}

fn path_matches(patterns: &[String], value: &str) -> bool {
    let candidates = [
        value.to_owned(),
        crate::dlp::normalize(value),
        value.rsplit(['/', '\\']).next().unwrap_or(value).to_owned(),
    ];
    patterns.iter().any(|pattern| {
        GlobBuilder::new(pattern)
            .case_insensitive(true)
            .literal_separator(false)
            .build()
            .is_ok_and(|glob| {
                let matcher: GlobMatcher = glob.compile_matcher();
                candidates
                    .iter()
                    .any(|candidate| matcher.is_match(candidate))
            })
    })
}

fn glob_match<'a>(pattern: &str, values: impl Iterator<Item = &'a str>) -> bool {
    let Ok(glob) = GlobBuilder::new(pattern).case_insensitive(true).build() else {
        return true;
    };
    let matcher: GlobMatcher = glob.compile_matcher();
    values.into_iter().any(|v| matcher.is_match(v))
}
