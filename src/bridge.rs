use serde_json::{Value, json};

pub const PROTOCOL_2025: &str = "2025-11-25";
pub const PROTOCOL_2026: &str = "2026-07-28";

pub fn synthesized_initialize(discovery: &Value) -> Value {
    let server_info = discovery
        .get("serverInfo")
        .cloned()
        .unwrap_or_else(|| json!({"name":"upstream","version":"unknown"}));
    let instructions = discovery
        .get("instructions")
        .cloned()
        .unwrap_or(Value::Null);
    let mut result = json!({
        "protocolVersion": PROTOCOL_2025,
        "capabilities": discovery.get("capabilities").cloned().unwrap_or_else(|| json!({})),
        "serverInfo": server_info
    });
    if !instructions.is_null() {
        result["instructions"] = instructions;
    }
    result
}

pub fn translate_method(method: &str, exposed_tool: Option<&str>) -> (String, Option<String>) {
    let mut headers = None;
    let method = if method == "tools/call" {
        if let Some(name) = exposed_tool
            && let Some((_, local)) = crate::protocol::split_exposed_name(name)
        {
            headers = Some(local.to_owned());
        }
        method.to_owned()
    } else {
        method.to_owned()
    };
    (method, headers)
}

pub fn parse_sse(text: &str) -> Vec<Value> {
    text.replace("\r\n", "\n")
        .split("\n\n")
        .filter_map(|event| {
            let data = event
                .lines()
                .filter_map(|line| line.strip_prefix("data:"))
                .map(str::trim_start)
                .collect::<Vec<_>>()
                .join("\n");
            if data.is_empty() || data == "[DONE]" {
                None
            } else {
                crate::lockfile::validate_upstream_json(data.as_bytes()).ok()?;
                serde_json::from_str(&data).ok()
            }
        })
        .collect()
}

/// Match a concrete URI against an RFC 6570 URI template as used by MCP
/// `resourceTemplates`. Covers the operators MCP servers commonly emit
/// (`{var}`, `{+var}`, `{#var}`, `{/var}`, `{?var}`, `{&var}`); expansion is
/// matched at the segment/query level rather than by full RFC 6570 parsing.
pub fn uri_template_matches(template: &str, uri: &str) -> bool {
    let mut pattern = String::from("^");
    let mut rest = template;
    while let Some(open) = rest.find('{') {
        pattern.push_str(&regex::escape(&rest[..open]));
        let Some(close_rel) = rest[open + 1..].find('}') else {
            pattern.push_str(&regex::escape(&rest[open..]));
            rest = "";
            break;
        };
        let close = open + 1 + close_rel;
        let expression = &rest[open + 1..close];
        let operator = expression.chars().next().unwrap_or(' ');
        match operator {
            '+' => pattern.push_str(".+"),
            '#' => pattern.push_str("#.*"),
            '/' => pattern.push_str("(?:/[^/?#]*)"),
            '.' => pattern.push_str("(?:\\.[^./?#]*)"),
            ';' => pattern.push_str("(?:;[^?#]*)"),
            '?' => pattern.push_str("(?:\\?[^#]*)"),
            '&' => pattern.push_str("(?:&[^#]*)"),
            _ => pattern.push_str("[^/?#]+"),
        }
        rest = &rest[close + 1..];
    }
    pattern.push_str(&regex::escape(rest));
    pattern.push('$');
    regex::Regex::new(&pattern).is_ok_and(|regex| regex.is_match(uri))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CircuitState {
    Closed,
    Open,
    HalfOpen,
}

pub struct CircuitBreaker {
    failures: usize,
    threshold: usize,
    cooldown: std::time::Duration,
    opened_at: Option<std::time::Instant>,
    probe_in_flight: bool,
}

impl CircuitBreaker {
    pub fn new(threshold: usize, cooldown: std::time::Duration) -> Self {
        Self {
            failures: 0,
            threshold: threshold.max(1),
            cooldown,
            opened_at: None,
            probe_in_flight: false,
        }
    }

    pub fn state(&self) -> CircuitState {
        match self.opened_at {
            None => CircuitState::Closed,
            Some(opened) if opened.elapsed() >= self.cooldown => CircuitState::HalfOpen,
            Some(_) => CircuitState::Open,
        }
    }

    pub fn permit(&mut self) -> bool {
        match self.state() {
            CircuitState::Closed => true,
            CircuitState::Open => false,
            CircuitState::HalfOpen if !self.probe_in_flight => {
                self.probe_in_flight = true;
                true
            }
            CircuitState::HalfOpen => false,
        }
    }

    pub fn success(&mut self) {
        self.failures = 0;
        self.opened_at = None;
        self.probe_in_flight = false;
    }

    pub fn transport_failure(&mut self) {
        self.failures += 1;
        self.probe_in_flight = false;
        if self.failures >= self.threshold {
            self.opened_at = Some(std::time::Instant::now());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resource_templates_match_concrete_uris() {
        assert!(uri_template_matches(
            "demo://resource/dynamic/text/{id}",
            "demo://resource/dynamic/text/1"
        ));
        assert!(!uri_template_matches(
            "demo://resource/dynamic/text/{id}",
            "demo://resource/dynamic/text/1/extra"
        ));
        assert!(!uri_template_matches(
            "demo://resource/dynamic/text/{id}",
            "demo://resource/dynamic/other/1"
        ));
        assert!(uri_template_matches(
            "file:///{+path}",
            "file:///home/user/notes.txt"
        ));
        assert!(uri_template_matches(
            "demo://search{?q,limit}",
            "demo://search?q=x&limit=2"
        ));
    }
}
