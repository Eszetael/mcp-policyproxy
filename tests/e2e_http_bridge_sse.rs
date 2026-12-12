use mcp_policyproxy::bridge::{CircuitBreaker, CircuitState, parse_sse, synthesized_initialize};
use serde_json::json;
use std::time::Duration;

#[test]
fn translates_discovery_sse_and_recovers_half_open_circuit() {
    let init = synthesized_initialize(
        &json!({"serverInfo":{"name":"new-server","version":"1"},"instructions":"safe"}),
    );
    assert_eq!(init["protocolVersion"], "2025-11-25");
    assert_eq!(init["instructions"], "safe");
    let events =
        parse_sse("event: message\ndata: {\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{}}\n\n");
    assert_eq!(events.len(), 1);
    assert_eq!(events[0]["id"], 1);

    let mut breaker = CircuitBreaker::new(2, Duration::ZERO);
    breaker.transport_failure();
    breaker.transport_failure();
    assert_eq!(breaker.state(), CircuitState::HalfOpen);
    assert!(breaker.permit());
    assert!(!breaker.permit());
    breaker.success();
    assert_eq!(breaker.state(), CircuitState::Closed);
}
