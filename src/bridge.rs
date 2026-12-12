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
