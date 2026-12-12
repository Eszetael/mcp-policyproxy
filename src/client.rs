use serde_json::{Value, json};
use std::{
    collections::HashMap,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};
use tokio::sync::{Mutex, mpsc, oneshot};

pub struct ClientRpc {
    outgoing: mpsc::UnboundedSender<Value>,
    pending: Mutex<HashMap<String, oneshot::Sender<Value>>>,
    next_id: AtomicU64,
}

impl ClientRpc {
    pub fn new(outgoing: mpsc::UnboundedSender<Value>) -> Arc<Self> {
        Arc::new(Self {
            outgoing,
            pending: Mutex::new(HashMap::new()),
            next_id: AtomicU64::new(1),
        })
    }

    pub async fn request(&self, method: &str, params: Value, timeout: Duration) -> Option<Value> {
        let id = Value::String(format!(
            "mcp-policyproxy-client-{}",
            self.next_id.fetch_add(1, Ordering::Relaxed)
        ));
        let key = id.to_string();
        let (sender, receiver) = oneshot::channel();
        self.pending.lock().await.insert(key.clone(), sender);
        if self
            .outgoing
            .send(json!({"jsonrpc":"2.0","id":id.clone(),"method":method,"params":params}))
            .is_err()
        {
            self.pending.lock().await.remove(&key);
            return None;
        }
        let response = match tokio::time::timeout(timeout, receiver).await {
            Ok(Ok(response)) => Some(response),
            _ => {
                // Tell the client to stop working on a request we have
                // already abandoned so it can drop it cleanly.
                let _ = self.outgoing.send(json!({
                    "jsonrpc":"2.0",
                    "method":"notifications/cancelled",
                    "params":{"requestId":id,"reason":"timeout"}
                }));
                None
            }
        };
        self.pending.lock().await.remove(&key);
        response
    }

    pub async fn dispatch_response(&self, message: &Value) -> bool {
        if let (Some(method), Some(request_id)) = (
            message.get("method").and_then(Value::as_str),
            message.pointer("/params/requestId"),
        ) && method == "notifications/cancelled"
        {
            let key = request_id.to_string();
            if let Some(sender) = self.pending.lock().await.remove(&key) {
                let _ = sender.send(json!({
                    "jsonrpc":"2.0","id":request_id,
                    "error":{"code":-32800,"message":"client cancelled request"}
                }));
                return true;
            }
        }
        let Some(id) = message.get("id") else {
            return false;
        };
        if message.get("result").is_none() && message.get("error").is_none() {
            return false;
        }
        let key = id.to_string();
        if let Some(sender) = self.pending.lock().await.remove(&key) {
            let _ = sender.send(message.clone());
            return true;
        }
        // A late reply to a request that already timed out must be
        // swallowed instead of being misread as a client request.
        id.as_str()
            .is_some_and(|id| id.starts_with("mcp-policyproxy-client-"))
    }
}
