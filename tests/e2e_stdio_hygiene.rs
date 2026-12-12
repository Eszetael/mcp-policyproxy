use mcp_policyproxy::transport::stdio::{read_bounded_line, read_frame, sanitize_stdout_line};
use serde_json::json;
use std::io::Cursor;
use tokio::io::BufReader;

#[tokio::test]
async fn validates_json_rpc_and_enforces_frame_cap() {
    let mut reader = BufReader::new(Cursor::new(b"{\"jsonrpc\":\"2.0\",\"method\":\"ping\"}\n"));
    let value = read_frame(&mut reader, 1024).await.unwrap().unwrap();
    assert_eq!(value["method"], "ping");
    assert!(sanitize_stdout_line("test", br#"{"message":"logger output"}"#).is_none());

    let mut oversized = BufReader::new(Cursor::new(b"123456789\n"));
    assert!(read_frame(&mut oversized, 4).await.is_err());
    let mut bounded = BufReader::new(Cursor::new(
        b"0123456789\n{\"jsonrpc\":\"2.0\",\"method\":\"ping\"}\n",
    ));
    assert!(read_bounded_line(&mut bounded, 4).await.is_err());
    assert!(read_frame(&mut bounded, 1024).await.unwrap().is_some());
    assert!(sanitize_stdout_line("test", br#"{"jsonrpc":"1.0","method":"ping"}"#).is_none());
    assert_eq!(json!({"jsonrpc":"2.0"}).as_object().unwrap().len(), 1);
}
