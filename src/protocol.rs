use serde_json::{Map, Value};

pub fn valid_tool_name(name: &str) -> bool {
    !name.starts_with("policyproxy_") && crate::config::valid_identifier(name)
}

pub fn exposed_name(server: &str, tool: &str) -> String {
    format!("{server}__{tool}")
}

pub fn split_exposed_name(name: &str) -> Option<(&str, &str)> {
    let (server, tool) = name.split_once("__")?;
    if crate::config::valid_identifier(server) && valid_tool_name(tool) {
        Some((server, tool))
    } else {
        None
    }
}

pub fn validate_rpc(value: &Value) -> Result<(), &'static str> {
    let object = value
        .as_object()
        .ok_or("JSON-RPC message must be an object")?;
    if object.get("jsonrpc").and_then(Value::as_str) != Some("2.0") {
        return Err("invalid jsonrpc version");
    }
    if !object.get("method").is_some_and(Value::is_string)
        && !object.contains_key("result")
        && !object.contains_key("error")
    {
        return Err("invalid JSON-RPC envelope");
    }
    Ok(())
}

pub fn error_response(id: Value, code: i64, message: impl Into<String>) -> Value {
    serde_json::json!({"jsonrpc":"2.0","id":id,"error":{"code":code,"message":message.into()}})
}

pub fn result_response(id: Value, result: Value) -> Value {
    serde_json::json!({"jsonrpc":"2.0","id":id,"result":result})
}

pub fn method(value: &Value) -> Option<&str> {
    value.get("method").and_then(Value::as_str)
}
pub fn id(value: &Value) -> Value {
    value.get("id").cloned().unwrap_or(Value::Null)
}
pub fn params(value: &Value) -> &Map<String, Value> {
    value
        .get("params")
        .and_then(Value::as_object)
        .unwrap_or_else(|| {
            static EMPTY: std::sync::OnceLock<Map<String, Value>> = std::sync::OnceLock::new();
            EMPTY.get_or_init(Map::new)
        })
}
