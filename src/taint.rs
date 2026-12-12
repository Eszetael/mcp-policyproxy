use crate::{
    config::{TaintConfig, ToolRef},
    session::Session,
};
use globset::{Glob, GlobMatcher};

pub fn should_deny(
    config: &TaintConfig,
    session: &Session,
    labels: &[String],
    server: &str,
    tool: &str,
) -> bool {
    config.rules.iter().any(|rule| {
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
        // v0.1 does not have a safe non-blocking client request path yet, so
        // confirm is treated as deny even when the client advertises elicitation.
        tainted && target && (rule.action == "deny" || rule.action == "confirm")
    })
}

fn glob_match<'a>(pattern: &str, values: impl Iterator<Item = &'a str>) -> bool {
    let Ok(glob) = Glob::new(pattern) else {
        return true;
    };
    let matcher: GlobMatcher = glob.compile_matcher();
    values.into_iter().any(|v| matcher.is_match(v))
}

#[allow(dead_code)]
fn _tool_ref_shape(_: &ToolRef) {}
