use globset::GlobBuilder;
use serde::Deserialize;
use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
};

#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct Config {
    pub version: u32,
    pub defaults: Defaults,
    pub lockfile: LockConfig,
    pub lazy_loading: LazyConfig,
    pub dlp: DlpConfig,
    pub taint: TaintConfig,
    pub servers: BTreeMap<String, ServerConfig>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct Defaults {
    pub on_error: String,
    pub list_timeout_ms: u64,
    pub call_timeout_ms: u64,
    pub max_frame_bytes: usize,
    pub circuit_breaker: CircuitConfig,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct CircuitConfig {
    pub failures: usize,
    pub cooldown_s: u64,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct LockConfig {
    pub path: PathBuf,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct LazyConfig {
    pub mode: String,
    pub threshold_tools: usize,
    pub default_find_limit: usize,
    pub pin_tools: Vec<ToolRef>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct DlpConfig {
    pub inbound_mode: String,
    pub outbound_mode: String,
    pub max_scan_bytes: usize,
    pub detectors: Vec<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct TaintConfig {
    pub rules: Vec<TaintRule>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct TaintRule {
    pub when_tainted: Vec<String>,
    pub on_target: Vec<String>,
    pub action: String,
    pub exempt_tools: Vec<ToolRef>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ToolRef {
    pub server: String,
    pub tool: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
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
}

#[derive(Debug, Clone, Deserialize)]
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
        for (server, config) in &self.servers {
            if !valid_identifier(server) {
                return Err(format!("invalid server id: {server}"));
            }
            if !matches!(config.transport.as_str(), "stdio" | "http") {
                return Err(format!("invalid transport for {server}"));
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
