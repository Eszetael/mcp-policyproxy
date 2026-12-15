use hmac::{Hmac, Mac};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::Sha256;
use std::{
    collections::BTreeMap,
    fs::{self, OpenOptions},
    io::Write,
    path::{Path, PathBuf},
    sync::OnceLock,
    time::{SystemTime, UNIX_EPOCH},
};

type HmacSha256 = Hmac<Sha256>;

/// Current audit record schema. Records without `schema` are v0.1.0 (schema 1).
pub const AUDIT_SCHEMA_V2: u32 = 2;

fn default_schema() -> u32 {
    1
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditEvent {
    pub timestamp: u64,
    /// Milliseconds since the Unix epoch (v1 records have no `ts_ms`).
    #[serde(default)]
    pub ts_ms: u64,
    /// `2` for new records; missing in old records means `1`.
    #[serde(default = "default_schema")]
    pub schema: u32,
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
    /// Keyed HMAC of the client request id (raw client ids are never logged).
    #[serde(default)]
    pub request_id: Option<String>,
    /// Internal id placed on the wire towards the upstream after remapping.
    #[serde(default)]
    pub upstream_request_id: Option<String>,
    /// Wall time from accepting the request to sending the response.
    #[serde(default)]
    pub duration_ms: Option<u64>,
    /// Wall time of the upstream round-trip, when one happened.
    #[serde(default)]
    pub upstream_ms: Option<u64>,
    /// `approved | declined | cancelled | timeout | unsupported`.
    #[serde(default)]
    pub elicitation: Option<String>,
    /// Stable policy rule identifier for a denial, e.g. `taint[0]`,
    /// `arg_constraints[postgres/query#0]`, `self_protect`,
    /// `lockfile:quarantine`, `dlp:block:aws`.
    #[serde(default)]
    pub rule: Option<String>,
    /// Taint labels attached to the session at a taint decision (labels only).
    #[serde(default)]
    pub session_labels: Vec<String>,
}

impl AuditEvent {
    /// Construct a new v2 record; `append` fills timestamp/ts_ms when zero.
    pub fn new(action: &str, outcome: &str) -> Self {
        Self {
            timestamp: 0,
            ts_ms: 0,
            schema: AUDIT_SCHEMA_V2,
            action: action.into(),
            server: None,
            tool: None,
            outcome: outcome.into(),
            redactions: 0,
            context_saved_tokens: 0,
            overhead_tokens: 0,
            detail: None,
            request_id: None,
            upstream_request_id: None,
            duration_ms: None,
            upstream_ms: None,
            elicitation: None,
            rule: None,
            session_labels: Vec::new(),
        }
    }
}

fn request_id_key() -> &'static [u8; 32] {
    static KEY: OnceLock<[u8; 32]> = OnceLock::new();
    KEY.get_or_init(|| {
        let mut key = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut key);
        key
    })
}

/// Hash a client JSON-RPC id with a per-process HMAC key so audit records can
/// correlate requests without ever storing a client-chosen id (which may carry
/// content). `null` ids (notifications) map to `None`.
pub fn hash_request_id(id: &Value) -> Option<String> {
    if id.is_null() {
        return None;
    }
    let bytes = serde_json::to_vec(id).ok()?;
    let mut mac = HmacSha256::new_from_slice(request_id_key()).ok()?;
    mac.update(&bytes);
    Some(format!("{:x}", mac.finalize().into_bytes()))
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

    /// Append one complete JSON line with a single buffered write so
    /// concurrent/future async writers cannot interleave fragments.
    pub fn append(&self, mut event: AuditEvent) -> Result<(), String> {
        if event.schema == 0 {
            event.schema = AUDIT_SCHEMA_V2;
        }
        if event.timestamp == 0 || event.ts_ms == 0 {
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default();
            if event.timestamp == 0 {
                event.timestamp = now.as_secs();
            }
            if event.ts_ms == 0 {
                event.ts_ms = u64::try_from(now.as_millis()).unwrap_or(u64::MAX);
            }
        }
        if let Some(parent) = self.path.parent()
            && !parent.as_os_str().is_empty()
        {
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
        let mut line = serde_json::to_vec(&event).map_err(|e| e.to_string())?;
        line.push(b'\n');
        let mut file = options.open(&self.path).map_err(|e| e.to_string())?;
        file.write_all(&line).map_err(|e| e.to_string())
    }

    pub fn stats(&self) -> Result<Stats, String> {
        let text = fs::read_to_string(&self.path).unwrap_or_default();
        let mut stats = Stats::default();
        let mut durations: BTreeMap<String, Vec<u64>> = BTreeMap::new();
        for line in text.lines() {
            if let Ok(event) = serde_json::from_str::<AuditEvent>(line) {
                stats.total_calls += usize::from(event.action == "call");
                stats.blocked_calls += usize::from(event.outcome == "denied");
                stats.secrets_redacted += event.redactions;
                stats.find_tool_calls += usize::from(event.action == "find_tool");
                stats.upfront_context_saved += event.context_saved_tokens;
                stats.meta_tool_tokens += event.overhead_tokens;
                if let (Some(server), Some(duration)) = (&event.server, event.duration_ms) {
                    durations.entry(server.clone()).or_default().push(duration);
                }
                if let Some(status) = &event.elicitation {
                    *stats.elicitation_counts.entry(status.clone()).or_insert(0) += 1;
                }
            }
        }
        for (server, mut values) in durations {
            values.sort_unstable();
            let count = values.len();
            stats.duration_ms_by_server.insert(
                server,
                DurationStats {
                    count,
                    p50: percentile(&values, 50),
                    p95: percentile(&values, 95),
                },
            );
        }
        stats.net_tokens_saved = stats
            .upfront_context_saved
            .saturating_sub(stats.meta_tool_tokens);
        Ok(stats)
    }
}

/// Nearest-rank percentile over an ascending, non-empty slice.
fn percentile(sorted: &[u64], pct: usize) -> u64 {
    let count = sorted.len();
    if count == 0 {
        return 0;
    }
    let rank = ((pct * count).div_ceil(100)).clamp(1, count);
    sorted[rank - 1]
}

#[derive(Debug, Default, Clone, Serialize)]
pub struct DurationStats {
    pub count: usize,
    pub p50: u64,
    pub p95: u64,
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
    pub duration_ms_by_server: BTreeMap<String, DurationStats>,
    pub elicitation_counts: BTreeMap<String, usize>,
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

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn v1_records_deserialize_as_schema_1_and_v2_round_trips() {
        let v1_line = r#"{"timestamp":1,"action":"tools/list","server":null,"tool":null,"outcome":"allowed","redactions":0,"context_saved_tokens":1000,"overhead_tokens":40,"detail":null}"#;
        let v1: AuditEvent = serde_json::from_str(v1_line).unwrap();
        assert_eq!(v1.schema, 1);
        assert_eq!(v1.ts_ms, 0);
        assert!(v1.request_id.is_none());
        assert!(v1.upstream_request_id.is_none());
        assert!(v1.duration_ms.is_none());
        assert!(v1.upstream_ms.is_none());
        assert!(v1.elicitation.is_none());
        assert!(v1.rule.is_none());
        assert!(v1.session_labels.is_empty());

        let mut v2 = AuditEvent::new("call", "denied");
        v2.server = Some("postgres".into());
        v2.tool = Some("query".into());
        v2.request_id = Some("abc".into());
        v2.upstream_request_id = Some("17".into());
        v2.duration_ms = Some(42);
        v2.upstream_ms = Some(12);
        v2.elicitation = Some("declined".into());
        v2.rule = Some("taint[0]".into());
        v2.session_labels = vec!["private".into()];
        let encoded = serde_json::to_string(&v2).unwrap();
        let decoded: AuditEvent = serde_json::from_str(&encoded).unwrap();
        assert_eq!(decoded.schema, 2);
        assert_eq!(decoded.request_id.as_deref(), Some("abc"));
        assert_eq!(decoded.upstream_request_id.as_deref(), Some("17"));
        assert_eq!(decoded.duration_ms, Some(42));
        assert_eq!(decoded.upstream_ms, Some(12));
        assert_eq!(decoded.elicitation.as_deref(), Some("declined"));
        assert_eq!(decoded.rule.as_deref(), Some("taint[0]"));
        assert_eq!(decoded.session_labels, vec!["private".to_string()]);
    }

    #[test]
    fn append_sets_timestamp_ms_schema_and_newline() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.jsonl");
        let log = AuditLog::new(&path);
        let mut event = AuditEvent::new("call", "allowed");
        event.request_id = Some("hash".into());
        log.append(event).unwrap();
        let text = fs::read_to_string(&path).unwrap();
        assert!(text.ends_with('\n'));
        let event: AuditEvent = serde_json::from_str(text.trim_end()).unwrap();
        assert_eq!(event.schema, 2);
        assert!(event.timestamp > 0);
        assert!(event.ts_ms > 0);
    }

    #[test]
    fn append_works_for_a_bare_relative_path_without_parent() {
        let name = format!("audit-relative-test-{}.jsonl", std::process::id());
        let path = PathBuf::from(&name);
        struct Cleanup(PathBuf);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                let _ = fs::remove_file(&self.0);
            }
        }
        let _cleanup = Cleanup(path.clone());
        let log = AuditLog::new(&path);
        log.append(AuditEvent::new("call", "allowed")).unwrap();
        let text = fs::read_to_string(&path).unwrap();
        let event: AuditEvent = serde_json::from_str(text.trim_end()).unwrap();
        assert_eq!(event.schema, 2);
    }

    #[test]
    fn request_ids_are_hashed_deterministically_without_echoing_the_raw_id() {
        let first = hash_request_id(&json!("client-secret-id")).unwrap();
        let second = hash_request_id(&json!("client-secret-id")).unwrap();
        let other = hash_request_id(&json!(7)).unwrap();
        assert_eq!(first, second);
        assert_ne!(first, other);
        assert_eq!(first.len(), 64);
        assert!(!first.contains("client-secret-id"));
        assert!(hash_request_id(&Value::Null).is_none());
    }

    #[test]
    fn stats_reads_v1_fixture_and_mixed_v2_fields() {
        let v1 = include_str!("../tests/fixtures/v0.1.0/audit-v1.jsonl");
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.jsonl");
        let mut content = v1.to_owned();
        let mut event = AuditEvent::new("call", "allowed");
        event.server = Some("postgres".into());
        event.duration_ms = Some(10);
        event.elicitation = Some("approved".into());
        content.push_str(&serde_json::to_string(&event).unwrap());
        content.push('\n');
        let mut event = AuditEvent::new("call", "allowed");
        event.server = Some("postgres".into());
        event.duration_ms = Some(30);
        content.push_str(&serde_json::to_string(&event).unwrap());
        content.push('\n');
        let mut event = AuditEvent::new("call", "denied");
        event.server = Some("postgres".into());
        event.duration_ms = Some(20);
        event.elicitation = Some("declined".into());
        content.push_str(&serde_json::to_string(&event).unwrap());
        content.push('\n');
        let mut event = AuditEvent::new("call", "allowed");
        event.server = Some("other".into());
        event.duration_ms = Some(5);
        content.push_str(&serde_json::to_string(&event).unwrap());
        content.push('\n');
        fs::write(&path, content).unwrap();
        let stats = AuditLog::new(&path).stats().unwrap();
        // v1 fixture: 2 calls, 1 blocked, 2 redactions, 1 find_tool,
        // 1000 upfront saved, 240 overhead => 760 net.
        assert_eq!(stats.total_calls, 6);
        assert_eq!(stats.blocked_calls, 2);
        assert_eq!(stats.secrets_redacted, 2);
        assert_eq!(stats.find_tool_calls, 1);
        assert_eq!(stats.upfront_context_saved, 1000);
        assert_eq!(stats.meta_tool_tokens, 240);
        assert_eq!(stats.net_tokens_saved, 760);
        let postgres = &stats.duration_ms_by_server["postgres"];
        assert_eq!(postgres.count, 3);
        assert_eq!(postgres.p50, 20);
        assert_eq!(postgres.p95, 30);
        assert_eq!(stats.duration_ms_by_server["other"].p50, 5);
        assert_eq!(stats.elicitation_counts["approved"], 1);
        assert_eq!(stats.elicitation_counts["declined"], 1);
    }

    #[test]
    fn concurrent_appends_never_interleave_lines() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.jsonl");
        let mut handles = Vec::new();
        for thread in 0..8 {
            let path = path.clone();
            handles.push(std::thread::spawn(move || {
                let log = AuditLog::new(path);
                for index in 0..25 {
                    let mut event = AuditEvent::new("call", "allowed");
                    event.detail = Some(format!("thread {thread} event {index}"));
                    event.server = Some("s".into());
                    log.append(event).unwrap();
                }
            }));
        }
        for handle in handles {
            handle.join().unwrap();
        }
        let text = fs::read_to_string(&path).unwrap();
        let lines = text.lines().collect::<Vec<_>>();
        assert_eq!(lines.len(), 200);
        for line in lines {
            let event: AuditEvent = serde_json::from_str(line).unwrap();
            assert_eq!(event.schema, 2);
            assert!(event.ts_ms > 0);
        }
    }
}
