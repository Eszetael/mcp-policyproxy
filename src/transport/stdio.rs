use serde_json::Value;
use sha2::Digest;
use tokio::{
    io::{AsyncBufRead, AsyncBufReadExt, AsyncRead, AsyncWriteExt, BufReader},
    process::{Child, ChildStdin, ChildStdout},
};

pub const MAX_FRAME_BYTES: usize = 16 * 1024 * 1024;

pub async fn read_bounded_line<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    limit: usize,
) -> Result<Option<Vec<u8>>, String> {
    let mut bytes = Vec::new();
    let mut overflow = false;
    let mut saw_data = false;
    loop {
        let available = reader.fill_buf().await.map_err(|e| e.to_string())?;
        if available.is_empty() {
            if !saw_data {
                return Ok(None);
            }
            return if overflow {
                Err("frame exceeds configured byte limit".into())
            } else {
                Ok(Some(bytes))
            };
        }
        let end = available
            .iter()
            .position(|byte| *byte == b'\n')
            .map_or(available.len(), |position| position + 1);
        let has_newline = available.get(end.saturating_sub(1)) == Some(&b'\n');
        saw_data = true;
        if !overflow {
            if bytes.len().saturating_add(end) > limit {
                overflow = true;
            } else {
                bytes.extend_from_slice(&available[..end]);
            }
        }
        reader.consume(end);
        if has_newline {
            return if overflow {
                Err("frame exceeds configured byte limit".into())
            } else {
                Ok(Some(bytes))
            };
        }
    }
}

pub async fn read_frame<R: AsyncRead + Unpin>(
    reader: &mut BufReader<R>,
    limit: usize,
) -> Result<Option<Value>, String> {
    let Some(bytes) = read_bounded_line(reader, limit).await? else {
        return Ok(None);
    };
    let value: Value =
        serde_json::from_slice(&bytes).map_err(|e| format!("invalid upstream JSON: {e}"))?;
    crate::protocol::validate_rpc(&value).map_err(str::to_owned)?;
    Ok(Some(value))
}

pub async fn write_frame(stdin: &mut ChildStdin, message: &Value) -> Result<(), String> {
    let mut bytes = serde_json::to_vec(message).map_err(|e| e.to_string())?;
    if bytes.len() > MAX_FRAME_BYTES {
        return Err("outbound frame exceeds 16 MiB".into());
    }
    bytes.push(b'\n');
    stdin.write_all(&bytes).await.map_err(|e| e.to_string())?;
    stdin.flush().await.map_err(|e| e.to_string())
}

pub fn sanitize_stdout_line(server: &str, line: &[u8]) -> Option<Value> {
    if crate::lockfile::validate_upstream_json(line).is_err() {
        let digest = format!("{:x}", sha2::Sha256::digest(line));
        tracing::warn!(
            server,
            bytes = line.len(),
            digest,
            "[child-stdout-junk:non-ijson]"
        );
        return None;
    }
    let parsed = serde_json::from_slice::<Value>(line).ok();
    match parsed {
        Some(value) if crate::protocol::validate_rpc(&value).is_ok() => Some(value),
        _ => {
            let digest = format!("{:x}", sha2::Sha256::digest(line));
            tracing::warn!(server, bytes = line.len(), digest, "[child-stdout-junk]");
            None
        }
    }
}

pub fn process_group(command: &mut tokio::process::Command) {
    #[cfg(unix)]
    command.process_group(0);
    command.kill_on_drop(true);
}

pub async fn drain_stderr<R: AsyncRead + Unpin + Send + 'static>(server: String, reader: R) {
    let mut lines = BufReader::new(reader);
    loop {
        match read_bounded_line(&mut lines, MAX_FRAME_BYTES).await {
            Ok(Some(line)) => {
                tracing::debug!(server = %server, bytes = line.len(), "child emitted stderr")
            }
            Ok(None) => break,
            Err(_) => tracing::warn!(server = %server, "discarded oversized child stderr line"),
        }
    }
}

pub async fn shutdown_child(child: &mut Child) {
    let _ = child.kill().await;
}

#[allow(dead_code)]
fn _stdout_type(_: ChildStdout) {}
