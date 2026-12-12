use futures_util::StreamExt;
use reqwest::{Client, Response, StatusCode};
use serde_json::Value;
use std::time::Duration;

pub struct HttpTransport {
    client: Client,
    url: String,
    headers: reqwest::header::HeaderMap,
    session_id: Option<String>,
    max_frame_bytes: usize,
}

/// Error prefix used by the upstream manager to detect a lost Streamable HTTP
/// session (the server restarted or expired it) and re-initialize once.
pub const SESSION_EXPIRED: &str = "upstream session expired";

pub fn is_session_expired(error: &str) -> bool {
    error.starts_with(SESSION_EXPIRED)
}

impl HttpTransport {
    pub fn new(url: String, headers: reqwest::header::HeaderMap) -> Result<Self, String> {
        Self::with_limit(url, headers, crate::transport::stdio::MAX_FRAME_BYTES)
    }

    pub fn with_limit(
        url: String,
        headers: reqwest::header::HeaderMap,
        max_frame_bytes: usize,
    ) -> Result<Self, String> {
        let client = Client::builder()
            .connect_timeout(Duration::from_secs(5))
            // Never follow redirects: a redirected POST would replay the
            // configured Authorization header to an attacker-controlled host.
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|e| e.to_string())?;
        Ok(Self {
            client,
            url,
            headers,
            session_id: None,
            max_frame_bytes: max_frame_bytes.max(1),
        })
    }

    pub async fn post(&mut self, message: &Value, timeout: Duration) -> Result<Vec<Value>, String> {
        self.post_with_headers(
            message,
            timeout,
            crate::bridge::PROTOCOL_2025,
            reqwest::header::HeaderMap::new(),
        )
        .await
    }

    /// Forget the stateful session id so the next initialize starts a new one.
    pub fn clear_session(&mut self) {
        self.session_id = None;
    }

    pub fn has_session(&self) -> bool {
        self.session_id.is_some()
    }

    pub async fn post_with_headers(
        &mut self,
        message: &Value,
        timeout: Duration,
        protocol_version: &str,
        extra_headers: reqwest::header::HeaderMap,
    ) -> Result<Vec<Value>, String> {
        let mut headers = self.headers.clone();
        headers.extend(extra_headers);
        let mut request = self
            .client
            .post(&self.url)
            .headers(headers)
            .json(message)
            .timeout(timeout)
            .header("MCP-Protocol-Version", protocol_version)
            // Streamable HTTP requires the client to accept both JSON and
            // SSE responses.
            .header(
                reqwest::header::ACCEPT,
                "application/json, text/event-stream",
            );
        if let Some(id) = &self.session_id {
            request = request.header("Mcp-Session-Id", id);
        }
        let response = request.send().await.map_err(|e| e.to_string())?;
        self.consume(response, message.get("id")).await
    }

    async fn consume(
        &mut self,
        response: Response,
        expected_id: Option<&Value>,
    ) -> Result<Vec<Value>, String> {
        if response.status() == StatusCode::NOT_FOUND {
            // Streamable HTTP uses 404 for an unknown/expired Mcp-Session-Id.
            self.session_id = None;
            return Err(format!("{SESSION_EXPIRED} (HTTP 404)"));
        }
        if response.status().is_server_error() {
            return Err(format!("upstream HTTP {}", response.status()));
        }
        if response.status() == StatusCode::ACCEPTED || response.status().as_u16() == 204 {
            return Ok(Vec::new());
        }
        if !response.status().is_success() {
            return Err(format!("upstream HTTP {}", response.status()));
        }
        if let Some(session) = response
            .headers()
            .get("Mcp-Session-Id")
            .and_then(|v| v.to_str().ok())
        {
            self.session_id = Some(session.to_owned());
        }
        let is_sse = response
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.starts_with("text/event-stream"));
        if is_sse {
            self.consume_sse(response, expected_id).await
        } else {
            self.consume_json(response).await
        }
    }

    async fn consume_json(&mut self, response: Response) -> Result<Vec<Value>, String> {
        let mut stream = response.bytes_stream();
        let mut body = Vec::new();
        while let Some(chunk) = stream.next().await {
            let chunk = chunk.map_err(|e| e.to_string())?;
            if body.len().saturating_add(chunk.len()) > self.max_frame_bytes {
                return Err(format!(
                    "HTTP response exceeds {} byte frame limit",
                    self.max_frame_bytes
                ));
            }
            body.extend_from_slice(&chunk);
        }
        crate::lockfile::validate_upstream_json(&body)?;
        let text = String::from_utf8(body).map_err(|e| e.to_string())?;
        serde_json::from_str::<Value>(&text)
            .map(|v| vec![v])
            .map_err(|e| e.to_string())
    }

    async fn consume_sse(
        &mut self,
        response: Response,
        expected_id: Option<&Value>,
    ) -> Result<Vec<Value>, String> {
        let mut stream = response.bytes_stream();
        // Buffer raw bytes and decode UTF-8 only per complete SSE event so a
        // multi-byte character split across TCP chunks is never corrupted.
        let mut buffer: Vec<u8> = Vec::new();
        let mut total_bytes = 0usize;
        let mut messages = Vec::new();
        while let Some(chunk) = stream.next().await {
            let chunk = chunk.map_err(|e| e.to_string())?;
            total_bytes = total_bytes.saturating_add(chunk.len());
            if total_bytes > self.max_frame_bytes {
                return Err(format!(
                    "SSE response exceeds {} byte frame limit",
                    self.max_frame_bytes
                ));
            }
            buffer.extend_from_slice(&chunk);
            while let Some((event_end, separator_len)) = find_event_boundary(&buffer) {
                let event = buffer
                    .drain(..event_end + separator_len)
                    .collect::<Vec<u8>>();
                let text = String::from_utf8(event).map_err(|e| e.to_string())?;
                messages.extend(crate::bridge::parse_sse(&text));
                if expected_id
                    .is_some_and(|id| messages.iter().any(|message| message.get("id") == Some(id)))
                {
                    return Ok(messages);
                }
            }
        }
        if !buffer.iter().all(u8::is_ascii_whitespace) {
            let text = String::from_utf8(buffer).map_err(|e| e.to_string())?;
            messages.extend(crate::bridge::parse_sse(&text));
        }
        Ok(messages)
    }
}

/// Locate the first SSE event boundary in the raw byte buffer. Returns the
/// byte index where the event body ends and the separator length.
fn find_event_boundary(buffer: &[u8]) -> Option<(usize, usize)> {
    let mut index = 0usize;
    while index < buffer.len() {
        if buffer[index] == b'\n' && buffer.get(index + 1) == Some(&b'\n') {
            return Some((index, 2));
        }
        if buffer[index] == b'\r'
            && buffer.get(index + 1) == Some(&b'\n')
            && buffer.get(index + 2) == Some(&b'\r')
            && buffer.get(index + 3) == Some(&b'\n')
        {
            return Some((index, 4));
        }
        index += 1;
    }
    None
}
