use serde::{Deserialize, Serialize};
use std::{
    fs::{self, OpenOptions},
    io::Write,
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditEvent {
    pub timestamp: u64,
    pub action: String,
    pub server: Option<String>,
    pub tool: Option<String>,
    pub outcome: String,
    #[serde(default)]
    pub redactions: usize,
    #[serde(default)]
    pub context_saved_tokens: usize,
    /// Real token overhead measured for meta-tool responses (`bytes / 4`).
    #[serde(default)]
    pub overhead_tokens: usize,
    #[serde(default)]
    pub detail: Option<String>,
}

pub struct AuditLog {
    path: PathBuf,
}

impl AuditLog {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn append(&self, mut event: AuditEvent) -> Result<(), String> {
        if event.timestamp == 0 {
            event.timestamp = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs();
        }
        if let Some(parent) = self.path.parent() {
            fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        let mut options = OpenOptions::new();
        options.create(true).append(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            // Create the file with 0600 atomically, avoiding a chmod race
            // where the file briefly exists with default umask permissions.
            options.mode(0o600);
        }
        let mut file = options.open(&self.path).map_err(|e| e.to_string())?;
        serde_json::to_writer(&mut file, &event).map_err(|e| e.to_string())?;
        file.write_all(b"\n").map_err(|e| e.to_string())
    }

    pub fn stats(&self) -> Result<Stats, String> {
        let text = fs::read_to_string(&self.path).unwrap_or_default();
        let mut stats = Stats::default();
        for line in text.lines() {
            if let Ok(event) = serde_json::from_str::<AuditEvent>(line) {
                stats.total_calls += usize::from(event.action == "call");
                stats.blocked_calls += usize::from(event.outcome == "denied");
                stats.secrets_redacted += event.redactions;
                stats.find_tool_calls += usize::from(event.action == "find_tool");
                stats.upfront_context_saved += event.context_saved_tokens;
                stats.meta_tool_tokens += event.overhead_tokens;
            }
        }
        stats.net_tokens_saved = stats
            .upfront_context_saved
            .saturating_sub(stats.meta_tool_tokens);
        Ok(stats)
    }
}

#[derive(Debug, Default, Serialize)]
pub struct Stats {
    pub total_calls: usize,
    pub blocked_calls: usize,
    pub secrets_redacted: usize,
    pub find_tool_calls: usize,
    pub upfront_context_saved: usize,
    pub meta_tool_tokens: usize,
    pub net_tokens_saved: usize,
}

pub fn atomic_write(path: &Path, contents: &[u8]) -> Result<(), String> {
    let tmp = path.with_extension("tmp");
    fs::write(&tmp, contents).map_err(|e| e.to_string())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600)).map_err(|e| e.to_string())?;
    }
    fs::rename(tmp, path).map_err(|e| e.to_string())
}
