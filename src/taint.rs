use crate::{
    config::{ServerConfig, TaintConfig, ToolRef},
    session::Session,
};
use globset::{GlobBuilder, GlobMatcher};
use serde_json::Value;

#[derive(Debug, Clone)]
struct CompiledRule {
    action: String,
    exempt_tools: Vec<ToolRef>,
    when_tainted: Vec<GlobMatcher>,
    on_target: Vec<GlobMatcher>,
}

/// A deny decision with the stable rule identifier recorded in audit v2.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TaintDecision {
    pub rule: String,
    /// True when a `confirm` rule degraded to deny because the client has no
    /// elicitation capability.
    pub confirm_unsupported: bool,
}

/// Taint rules compiled once at startup so no glob is built on the hot path.
#[derive(Debug, Clone)]
pub struct CompiledTaint {
    rules: Vec<CompiledRule>,
    fail_closed: bool,
}

impl CompiledTaint {
    pub fn compile(config: &TaintConfig) -> Result<Self, String> {
        let mut rules = Vec::with_capacity(config.rules.len());
        for rule in &config.rules {
            if !matches!(rule.action.as_str(), "deny" | "confirm") {
                return Err("invalid taint action".into());
            }
            let when_tainted = rule
                .when_tainted
                .iter()
                .map(|pattern| compile_taint_glob(pattern))
                .collect::<Result<Vec<_>, _>>()?;
            let on_target = rule
                .on_target
                .iter()
                .map(|pattern| compile_taint_glob(pattern))
                .collect::<Result<Vec<_>, _>>()?;
            rules.push(CompiledRule {
                action: rule.action.clone(),
                exempt_tools: rule.exempt_tools.clone(),
                when_tainted,
                on_target,
            });
        }
        Ok(Self {
            rules,
            fail_closed: false,
        })
    }

    pub fn fail_closed() -> Self {
        Self {
            rules: Vec::new(),
            fail_closed: true,
        }
    }

    pub fn deny_decision(
        &self,
        session: &Session,
        labels: &[String],
        server: &str,
        tool: &str,
    ) -> Option<TaintDecision> {
        if self.fail_closed {
            return Some(TaintDecision {
                rule: "taint:fail_closed".into(),
                confirm_unsupported: false,
            });
        }
        self.rules.iter().enumerate().find_map(|(index, rule)| {
            if !rule_matches(rule, session, labels, server, tool) {
                return None;
            }
            let deny = rule.action == "deny"
                || (rule.action == "confirm" && !session.elicitation_supported);
            deny.then(|| TaintDecision {
                rule: format!("taint[{index}]"),
                confirm_unsupported: rule.action == "confirm",
            })
        })
    }

    pub fn confirm_rule(
        &self,
        session: &Session,
        labels: &[String],
        server: &str,
        tool: &str,
    ) -> Option<String> {
        if self.fail_closed || !session.elicitation_supported {
            return None;
        }
        self.rules.iter().enumerate().find_map(|(index, rule)| {
            (rule.action == "confirm" && rule_matches(rule, session, labels, server, tool))
                .then(|| format!("taint[{index}]"))
        })
    }

    pub fn should_deny(
        &self,
        session: &Session,
        labels: &[String],
        server: &str,
        tool: &str,
    ) -> bool {
        self.deny_decision(session, labels, server, tool).is_some()
    }

    pub fn should_confirm(
        &self,
        session: &Session,
        labels: &[String],
        server: &str,
        tool: &str,
    ) -> bool {
        self.confirm_rule(session, labels, server, tool).is_some()
    }
}

fn rule_matches(
    rule: &CompiledRule,
    session: &Session,
    labels: &[String],
    server: &str,
    tool: &str,
) -> bool {
    let exempt = rule.exempt_tools.iter().any(|item| {
        item.server.eq_ignore_ascii_case(server) && item.tool.eq_ignore_ascii_case(tool)
    });
    if exempt {
        return false;
    }
    // `secret_seen` is a synthetic taint label: an observed secret taints the
    // session even when the source server carries no `private` label.
    let secret_taint = session.secret_seen
        && rule
            .when_tainted
            .iter()
            .any(|matcher| matcher.is_match("secret_seen"));
    let tainted = secret_taint
        || rule
            .when_tainted
            .iter()
            .any(|matcher| session.labels.iter().any(|label| matcher.is_match(label)));
    let target = rule
        .on_target
        .iter()
        .any(|matcher| labels.iter().any(|label| matcher.is_match(label)));
    tainted && target
}

fn compile_taint_glob(pattern: &str) -> Result<GlobMatcher, String> {
    GlobBuilder::new(pattern)
        .case_insensitive(true)
        .build()
        .map(|glob| glob.compile_matcher())
        .map_err(|error| error.to_string())
}

pub fn should_deny(
    config: &TaintConfig,
    session: &Session,
    labels: &[String],
    server: &str,
    tool: &str,
) -> bool {
    match CompiledTaint::compile(config) {
        Ok(compiled) => compiled.should_deny(session, labels, server, tool),
        Err(_) => true,
    }
}

pub fn should_confirm(
    config: &TaintConfig,
    session: &Session,
    labels: &[String],
    server: &str,
    tool: &str,
) -> bool {
    CompiledTaint::compile(config)
        .map(|compiled| compiled.should_confirm(session, labels, server, tool))
        .unwrap_or(false)
}

/// Evaluate per-tool `taint_on` rules for a call and return the labels they
/// acquire. A rule matches when the tool name matches and the value at the
/// JSON Pointer matches one of `path_glob` (the raw value or its file name).
/// Only `taint_on` is compiled, so invalid unrelated fields (allow/deny globs
/// or `arg_constraints`) cannot suppress label acquisition; if a `taint_on`
/// rule itself is invalid this helper fails closed by acquiring every
/// configured `add_labels` value. `Proxy` uses the pre-validated
/// `CompiledServerPolicy` instead.
pub fn labels_from_taint_on(server: &ServerConfig, tool: &str, arguments: &Value) -> Vec<String> {
    match crate::policy::compile_taint_on_rules(&server.taint_on) {
        Ok(rules) => crate::policy::taint_on_labels_for(&rules, tool, arguments),
        Err(_) => {
            let mut labels = Vec::new();
            for rule in &server.taint_on {
                for label in &rule.add_labels {
                    if !labels.iter().any(|existing| existing == label) {
                        labels.push(label.clone());
                    }
                }
            }
            labels
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn labels_from_taint_on_only_depends_on_taint_on_rules() {
        let mut server = ServerConfig {
            // Unrelated invalid field: the helper must not compile it.
            arg_constraints: vec![crate::config::ArgConstraint {
                tool: "read".into(),
                pointer: "/path".into(),
                deny_regex: "[".into(),
            }],
            taint_on: vec![crate::config::TaintOnRule {
                tool: "read".into(),
                pointer: "/path".into(),
                path_glob: vec!["*.txt".into()],
                add_labels: vec!["private".into()],
            }],
            ..ServerConfig::default()
        };
        assert_eq!(
            labels_from_taint_on(&server, "read", &json!({"path": "notes.txt"})),
            vec!["private".to_string()]
        );
        // Invalid taint_on fails closed by acquiring its labels.
        server.taint_on[0].path_glob = vec!["[".into()];
        assert_eq!(
            labels_from_taint_on(&server, "read", &json!({"path": "notes.txt"})),
            vec!["private".to_string()]
        );
    }
}
