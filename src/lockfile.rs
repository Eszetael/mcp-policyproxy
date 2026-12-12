use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use std::{collections::BTreeMap, fs, path::Path};

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct Lockfile {
    pub version: u32,
    #[serde(default)]
    pub tools: BTreeMap<String, LockedItem>,
    #[serde(default)]
    pub surfaces: BTreeMap<String, String>,
    #[serde(default)]
    pub commands: BTreeMap<String, Vec<String>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LockedItem {
    pub hash: String,
    #[serde(default)]
    pub annotations: Value,
}

impl Lockfile {
    pub fn load(path: impl AsRef<Path>) -> Result<Self, String> {
        let bytes = fs::read(path.as_ref()).map_err(|e| format!("read lockfile: {e}"))?;
        let value: Value =
            serde_json::from_slice(&bytes).map_err(|e| format!("parse lockfile: {e}"))?;
        if has_duplicate_keys(&bytes) {
            return Err("duplicate JSON keys in lockfile".into());
        }
        serde_json::from_value(value).map_err(|e| format!("decode lockfile: {e}"))
    }

    pub fn write(&self, path: impl AsRef<Path>) -> Result<(), String> {
        let text = serde_json::to_string_pretty(self).map_err(|e| e.to_string())?;
        atomic_write(path.as_ref(), text.as_bytes())
    }

    pub fn pin_tool(&mut self, server: &str, tool: &Value) -> Result<(), String> {
        let name = tool
            .get("name")
            .and_then(Value::as_str)
            .ok_or("tool missing name")?;
        let key = format!("{server}::{name}");
        self.tools.insert(
            key,
            LockedItem {
                hash: hash_value(&covered_tool(tool))?,
                annotations: tool.get("annotations").cloned().unwrap_or(Value::Null),
            },
        );
        Ok(())
    }

    pub fn verify_tool(&self, server: &str, tool: &Value) -> Result<(), String> {
        let name = tool
            .get("name")
            .and_then(Value::as_str)
            .ok_or("tool missing name")?;
        let key = format!("{server}::{name}");
        let item = self
            .tools
            .get(&key)
            .ok_or_else(|| format!("unlocked tool {key}"))?;
        let actual = hash_value(&covered_tool(tool))?;
        if item.hash == actual {
            Ok(())
        } else {
            Err(format!("lock mismatch: {key}"))
        }
    }

    pub fn tool_is_read_only(&self, server: &str, name: &str) -> bool {
        self.tools
            .get(&format!("{server}::{name}"))
            .and_then(|item| item.annotations.get("readOnlyHint"))
            .and_then(Value::as_bool)
            .unwrap_or(false)
    }

    pub fn pin_surface(
        &mut self,
        server: &str,
        surface: &str,
        value: &Value,
    ) -> Result<(), String> {
        self.surfaces
            .insert(format!("{server}::{surface}"), hash_value(value)?);
        Ok(())
    }

    pub fn verify_surface(&self, server: &str, surface: &str, value: &Value) -> bool {
        self.surfaces
            .get(&format!("{server}::{surface}"))
            .is_some_and(|expected| hash_value(value).is_ok_and(|actual| *expected == actual))
    }
}

pub fn covered_tool(tool: &Value) -> Value {
    let mut result = Map::new();
    for key in [
        "name",
        "title",
        "description",
        "inputSchema",
        "outputSchema",
        "annotations",
        "_meta",
    ] {
        if let Some(value) = tool.get(key) {
            result.insert(key.to_owned(), value.clone());
        }
    }
    Value::Object(result)
}

pub fn hash_value(value: &Value) -> Result<String, String> {
    let bytes = serde_jcs::to_vec(value).map_err(|e| format!("canonicalize JSON: {e}"))?;
    Ok(format!("{:x}", Sha256::digest(bytes)))
}

fn has_duplicate_keys(bytes: &[u8]) -> bool {
    // serde_json keeps the last duplicate by default, so track key sets per object.
    let Ok(text) = std::str::from_utf8(bytes) else {
        return true;
    };
    let bytes = text.as_bytes();
    let mut stack: Vec<Option<std::collections::HashSet<String>>> = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'{' => {
                stack.push(Some(std::collections::HashSet::new()));
                i += 1;
            }
            b'[' => {
                stack.push(None);
                i += 1;
            }
            b'}' | b']' => {
                stack.pop();
                i += 1;
            }
            b'"' => {
                let start = i;
                i += 1;
                let mut escaped = false;
                while i < bytes.len() {
                    if escaped {
                        escaped = false;
                    } else if bytes[i] == b'\\' {
                        escaped = true;
                    } else if bytes[i] == b'"' {
                        break;
                    }
                    i += 1;
                }
                if i >= bytes.len() {
                    return true;
                }
                let end = i + 1;
                let mut next = end;
                while next < bytes.len() && bytes[next].is_ascii_whitespace() {
                    next += 1;
                }
                if next < bytes.len() && bytes[next] == b':' {
                    let Ok(key) = serde_json::from_slice::<String>(&bytes[start..end]) else {
                        return true;
                    };
                    if let Some(Some(keys)) = stack.last_mut()
                        && !keys.insert(key)
                    {
                        return true;
                    }
                }
                i = end;
            }
            _ => i += 1,
        }
    }
    false
}

fn atomic_write(path: &Path, bytes: &[u8]) -> Result<(), String> {
    let tmp = path.with_extension("tmp");
    fs::write(&tmp, bytes).map_err(|e| e.to_string())?;
    fs::rename(&tmp, path).map_err(|e| e.to_string())
}

/// Detect `npx -y <pkg>` / `uvx <pkg>` invocations that omit an explicit
/// `@version`. Unpinned package managers run mutable code and must be
/// flagged during `lock init` and `wrap` (SPEC §3.5).
pub fn command_is_unpinned(command: &[String]) -> bool {
    let Some(program) = command.first().map(String::as_str) else {
        return false;
    };
    if program != "npx" && program != "uvx" {
        return false;
    }
    let package = command.iter().skip(1).find(|arg| !arg.starts_with('-'));
    !package.is_some_and(|package| {
        package
            .rfind('@')
            .is_some_and(|position| position > 0 && position + 1 < package.len())
    })
}

pub fn suspicious_patterns(tool: &Value) -> Vec<String> {
    let mut findings = Vec::new();
    let text = tool.to_string();
    if text.contains("<IMPORTANT>") {
        findings.push("contains <IMPORTANT>".into());
    }
    if text.len() > 1024 {
        findings.push("description or metadata exceeds 1 KiB".into());
    }
    if text.contains("http://") || text.contains("https://") {
        findings.push("contains URL".into());
    }
    if text
        .chars()
        .any(|c| matches!(c as u32, 0xE0000..=0xE007F | 0x200B..=0x200F | 0x202A..=0x202E))
    {
        findings.push("contains invisible/tag/bidi Unicode".into());
    }
    findings
}
