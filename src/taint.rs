use crate::{config::TaintConfig, session::Session};
use globset::{GlobBuilder, GlobMatcher};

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
        let tainted = rule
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

fn glob_match<'a>(pattern: &str, values: impl Iterator<Item = &'a str>) -> bool {
    let Ok(glob) = GlobBuilder::new(pattern).case_insensitive(true).build() else {
        return true;
    };
    let matcher: GlobMatcher = glob.compile_matcher();
    values.into_iter().any(|v| matcher.is_match(v))
}
