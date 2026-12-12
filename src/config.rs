use globset::GlobBuilder;
use serde::Deserialize;
use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
};

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    pub version: u32,
    pub defaults: Defaults,
    pub lockfile: LockConfig,
    pub lazy_loading: LazyConfig,
    pub dlp: DlpConfig,
    pub taint: TaintConfig,
    /// Additional files the self-protect tripwire must cover. `wrap` records
    /// the wrapped client config and its backup here.
    pub protected_paths: Vec<PathBuf>,
    /// Metadata written by `wrap` so a later `wrap` can tell whether an
    /// existing generated policy belongs to the same client config.
    pub wrap: Option<WrapMetadata>,
    /// Optional override for the wrap-managed state registry (defaults to the
    /// per-user config root).
    pub state_registry: Option<PathBuf>,
    pub servers: BTreeMap<String, ServerConfig>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WrapMetadata {
    pub source: String,
    pub client: String,
    /// Absolute env/secrets file used by this generated policy, when known.
    #[serde(default)]
    pub env_file: Option<String>,
    /// Lockfile path recorded in the generated policy.
    #[serde(default)]
    pub lockfile: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Defaults {
    pub on_error: String,
    pub list_timeout_ms: u64,
    pub call_timeout_ms: u64,
    /// Human-in-the-loop elicitation is not a tool call and needs much longer
    /// than `call_timeout_ms`.
    pub elicitation_timeout_ms: u64,
    pub max_frame_bytes: usize,
    pub circuit_breaker: CircuitConfig,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct CircuitConfig {
    pub failures: usize,
    pub cooldown_s: u64,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct LockConfig {
    pub path: PathBuf,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct LazyConfig {
    pub mode: String,
    pub threshold_tools: usize,
    pub default_find_limit: usize,
    pub pin_tools: Vec<ToolRef>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct DlpConfig {
    pub inbound_mode: String,
    pub outbound_mode: String,
    pub max_scan_bytes: usize,
    pub detectors: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct TaintConfig {
    pub rules: Vec<TaintRule>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct TaintRule {
    pub when_tainted: Vec<String>,
    pub on_target: Vec<String>,
    pub action: String,
    pub exempt_tools: Vec<ToolRef>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ToolRef {
    pub server: String,
    pub tool: String,
}

/// Per-tool taint acquisition (SPEC §3.4): when the call's JSON Pointer value
/// matches one of `path_glob`, `add_labels` are added to the session.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct TaintOnRule {
    pub tool: String,
    pub pointer: String,
    pub path_glob: Vec<String>,
    pub add_labels: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ServerConfig {
    pub transport: String,
    pub cmd: Vec<String>,
    pub url: Option<String>,
    pub env: BTreeMap<String, String>,
    pub headers: BTreeMap<String, String>,
    pub cwd: Option<PathBuf>,
    pub env_file: Option<PathBuf>,
    pub protocol: String,
    pub labels: Vec<String>,
    pub read_only: bool,
    pub allow_tools: Vec<String>,
    pub deny_tools: Vec<String>,
    pub arg_constraints: Vec<ArgConstraint>,
    pub taint_on: Vec<TaintOnRule>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ArgConstraint {
    pub tool: String,
    pub pointer: String,
    pub deny_regex: String,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            version: 1,
            defaults: Defaults::default(),
            lockfile: LockConfig::default(),
            lazy_loading: LazyConfig::default(),
            dlp: DlpConfig::default(),
            taint: TaintConfig::default(),
            protected_paths: Vec::new(),
            wrap: None,
            state_registry: None,
            servers: BTreeMap::new(),
        }
    }
}
impl Default for Defaults {
    fn default() -> Self {
        Self {
            on_error: "deny".into(),
            list_timeout_ms: 5000,
            call_timeout_ms: 15000,
            elicitation_timeout_ms: 120_000,
            max_frame_bytes: 16 * 1024 * 1024,
            circuit_breaker: CircuitConfig::default(),
        }
    }
}
impl Default for CircuitConfig {
    fn default() -> Self {
        Self {
            failures: 3,
            cooldown_s: 30,
        }
    }
}
impl Default for LockConfig {
    fn default() -> Self {
        Self {
            path: "mcp-lock.json".into(),
        }
    }
}
impl Default for LazyConfig {
    fn default() -> Self {
        Self {
            mode: "auto".into(),
            threshold_tools: 15,
            default_find_limit: 5,
            pin_tools: Vec::new(),
        }
    }
}
impl Default for DlpConfig {
    fn default() -> Self {
        Self {
            inbound_mode: "taint_only".into(),
            outbound_mode: "redact".into(),
            max_scan_bytes: 2 * 1024 * 1024,
            detectors: [
                "aws",
                "github",
                "slack_xox",
                "anthropic",
                "openai_proj",
                "stripe",
                "private_key",
                "db_url",
            ]
            .into_iter()
            .map(str::to_owned)
            .collect(),
        }
    }
}
impl Default for TaintConfig {
    /// Fail-closed safe default: the Lethal Trifecta rule is always present
    /// unless the user replaces the rule list explicitly.
    fn default() -> Self {
        Self {
            rules: vec![safe_default_rule()],
        }
    }
}

pub fn safe_default_rule() -> TaintRule {
    TaintRule {
        when_tainted: vec!["private".into(), "secret_seen".into()],
        on_target: vec!["egress".into()],
        action: "deny".into(),
        exempt_tools: Vec::new(),
    }
}

impl Default for TaintRule {
    fn default() -> Self {
        Self {
            when_tainted: Vec::new(),
            on_target: Vec::new(),
            action: "deny".into(),
            exempt_tools: Vec::new(),
        }
    }
}
impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            transport: "stdio".into(),
            cmd: Vec::new(),
            url: None,
            env: BTreeMap::new(),
            headers: BTreeMap::new(),
            cwd: None,
            env_file: None,
            protocol: "auto".into(),
            labels: Vec::new(),
            read_only: false,
            allow_tools: Vec::new(),
            deny_tools: Vec::new(),
            arg_constraints: Vec::new(),
            taint_on: Vec::new(),
        }
    }
}

impl Config {
    pub fn from_path(path: impl AsRef<Path>) -> Result<Self, String> {
        let text = fs::read_to_string(path.as_ref()).map_err(|e| format!("read config: {e}"))?;
        let config: Self =
            serde_saphyr::from_str(&text).map_err(|e| format!("parse config: {e}"))?;
        config.validate()?;
        Ok(config)
    }

    pub fn validate(&self) -> Result<(), String> {
        if self.version != 1 {
            return Err("unsupported policy version".into());
        }
        if self.defaults.on_error != "deny" {
            return Err("defaults.on_error must be deny".into());
        }
        if !matches!(self.lazy_loading.mode.as_str(), "auto" | "always" | "off") {
            return Err("invalid lazy_loading.mode".into());
        }
        if !matches!(self.dlp.inbound_mode.as_str(), "taint_only" | "redact")
            || !matches!(self.dlp.outbound_mode.as_str(), "redact" | "block")
        {
            return Err("invalid DLP mode".into());
        }
        let supported_detectors = [
            "aws",
            "github",
            "slack_xox",
            "anthropic",
            "openai_proj",
            "stripe",
            "private_key",
            "db_url",
        ];
        if self
            .dlp
            .detectors
            .iter()
            .any(|detector| !supported_detectors.contains(&detector.as_str()))
        {
            return Err("unknown DLP detector".into());
        }
        if self.defaults.max_frame_bytes == 0 || self.dlp.max_scan_bytes == 0 {
            return Err("frame and scan limits must be positive".into());
        }
        if self.defaults.elicitation_timeout_ms == 0 {
            return Err("elicitation_timeout_ms must be positive".into());
        }
        for (server, config) in &self.servers {
            if !valid_server_id(server) {
                return Err(format!("invalid server id: {server}"));
            }
            if !matches!(config.transport.as_str(), "stdio" | "http") {
                return Err(format!("invalid transport for {server}"));
            }
            if !matches!(
                config.protocol.as_str(),
                "auto" | crate::bridge::PROTOCOL_2025 | crate::bridge::PROTOCOL_2026
            ) {
                return Err(format!("invalid protocol for {server}"));
            }
            if config.transport == "stdio" && config.cmd.is_empty() {
                return Err(format!("stdio server {server} has no cmd"));
            }
            if config.transport == "http" && config.url.as_deref().is_none_or(str::is_empty) {
                return Err(format!("http server {server} has no url"));
            }
            for constraint in &config.arg_constraints {
                regex::Regex::new(&constraint.deny_regex)
                    .map_err(|e| format!("invalid deny_regex: {e}"))?;
                if !constraint.pointer.starts_with('/') && !constraint.pointer.is_empty() {
                    return Err(format!("invalid JSON pointer: {}", constraint.pointer));
                }
            }
            for rule in &config.taint_on {
                if rule.pointer.is_empty() || !rule.pointer.starts_with('/') {
                    return Err(format!("invalid taint_on pointer for {server}"));
                }
                for pattern in &rule.path_glob {
                    GlobBuilder::new(pattern)
                        .case_insensitive(true)
                        .literal_separator(false)
                        .build()
                        .map_err(|e| e.to_string())?;
                }
            }
            for pattern in config.allow_tools.iter().chain(&config.deny_tools) {
                GlobBuilder::new(pattern)
                    .case_insensitive(true)
                    .build()
                    .map_err(|e| e.to_string())?;
            }
        }
        for rule in &self.taint.rules {
            if !matches!(rule.action.as_str(), "deny" | "confirm") {
                return Err("invalid taint action".into());
            }
            for pattern in rule.when_tainted.iter().chain(&rule.on_target) {
                GlobBuilder::new(pattern)
                    .case_insensitive(true)
                    .build()
                    .map_err(|e| e.to_string())?;
            }
        }
        Ok(())
    }

    pub fn labels_for(&self, server: &str) -> Vec<String> {
        let Some(s) = self.servers.get(server) else {
            return vec!["private".into(), "egress".into()];
        };
        let mut labels = if s.labels.is_empty() {
            vec!["private".into(), "egress".into()]
        } else {
            s.labels.clone()
        };
        if s.transport == "http" && !labels.iter().any(|label| label == "egress") {
            labels.push("egress".into());
        }
        labels
    }
}

pub fn valid_identifier(value: &str) -> bool {
    (1..=128).contains(&value.len())
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b))
}

/// Server ids must never contain `__`, which is the canonical
/// `server__tool` separator and would make exposed names ambiguous.
pub fn valid_server_id(value: &str) -> bool {
    valid_identifier(value) && !value.contains("__")
}

/// `policy.example.yaml` must remain parseable under `deny_unknown_fields`.
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn example_policy_parses_and_validates() {
        let config: Config = serde_saphyr::from_str(include_str!("../policy.example.yaml"))
            .expect("policy.example.yaml must parse");
        config
            .validate()
            .expect("policy.example.yaml must validate");
        assert_eq!(
            config.servers["filesystem"].taint_on[0].add_labels,
            vec!["private".to_string()]
        );
        assert_eq!(
            config.taint.rules[0].when_tainted,
            vec!["private", "secret_seen"]
        );
    }

    #[test]
    fn unknown_fields_and_double_underscore_server_ids_fail_closed() {
        let typo = r#"version: 1
servers:
  srv:
    transport: stdio
    cmd: ["true"]
    taintt_on: []
"#;
        assert!(serde_saphyr::from_str::<Config>(typo).is_err());
        let collision = r#"version: 1
servers:
  a__b:
    transport: stdio
    cmd: ["true"]
"#;
        let config: Config = serde_saphyr::from_str(collision).unwrap();
        assert!(config.validate().is_err());
        assert!(!valid_server_id("a__b"));
        assert!(valid_identifier("a__b"));
    }
}
