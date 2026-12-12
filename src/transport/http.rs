use reqwest::{Client, Response, StatusCode};
use serde_json::Value;
use std::time::Duration;

pub struct HttpTransport {
    client: Client,
    url: String,
    headers: reqwest::header::HeaderMap,
    session_id: Option<String>,
}

impl HttpTransport {
    pub fn new(url: String, headers: reqwest::header::HeaderMap) -> Result<Self, String> {
        let client = Client::builder()
            .connect_timeout(Duration::from_secs(5))
            .build()
            .map_err(|e| e.to_string())?;
        Ok(Self {
            client,
            url,
            headers,
            session_id: None,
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
            .header("MCP-Protocol-Version", protocol_version);
        if let Some(id) = &self.session_id {
            request = request.header("Mcp-Session-Id", id);
        }
        let response = request.send().await.map_err(|e| e.to_string())?;
        self.consume(response).await
    }

    async fn consume(&mut self, response: Response) -> Result<Vec<Value>, String> {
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
        let body = response.text().await.map_err(|e| e.to_string())?;
        if is_sse {
            Ok(crate::bridge::parse_sse(&body))
        } else {
            serde_json::from_str::<Value>(&body)
                .map(|v| vec![v])
                .map_err(|e| e.to_string())
        }
    }
}
