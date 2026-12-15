# ADR 0001: Concurrent request handling

- Status: Accepted (design for v0.2, Phase 3)
- Date: 2026-12-15
- Scope: tasks 3.0 (this document), 3.1, 3.2, 3.3

## Context

`src/main.rs::run_proxy` handles one message at a time and awaits
`proxy.handle(message)` inside the `select!` loop. Each stdio upstream is held
behind `Arc<Mutex<StdioProcess>>` for the whole request/response round-trip, so
a slow upstream blocks the entire proxy, including `ping`, `tools/list`, and
calls to other servers. Elicitation already runs outside the main loop
(`ClientRpc::dispatch_response` in the input task).

Concurrency must not weaken the Lethal Trifecta (taint) guarantee, must keep
audit lines atomic, and must stay backwards compatible: the default behavior
of v0.1 is preserved by `max_concurrent_requests: 1`.

## Decision

### Request model

- `Proxy` is shared behind `Arc`.
- The main loop spawns one `tokio::spawn` task per request, bounded by
  `Semaphore(defaults.max_concurrent_requests)` (`defaults.max_concurrent_requests`
  defaults to `16`; `1` reproduces v0.1 behavior).
- Responses are written through the existing `outgoing_tx`. Response order may
  differ from request order, as allowed by JSON-RPC.
- Client notifications and responses (`notifications/initialized`,
  `notifications/cancelled`, elicitation responses) are processed in arrival
  order without spawning. `initialize` blocks accepting further requests until
  it completes.
- `Surface` lockfile state lives behind `RwLock<Catalog>`; `surface_signatures`
  is no longer cloned at the start of `handle` (a race under concurrency).
  Re-verification happens in the notification handler under the catalog
  write-lock. Calls already in flight finish normally; new calls see the new
  catalog.

### Taint guarantee

**Pessimistic in-flight taint (full invariant, target for 3.3b).** Before a call
passes the taint check, it registers its target's *potential labels* (server
labels + possible `taint_on` + `secret_seen` if inbound DLP can set it) in
`Session.in_flight`. The taint check for call B evaluates
`labels ∪ secret_seen ∪ ⋃ in_flight(A)` for all A != B. A call to an `egress`
target is rejected or waits if an in-flight A could taint it. The chosen
behavior is to **wait** (`taint_wait`) up to `call_timeout_ms`, then re-evaluate
against actual state. B is never checked against the state "before A" and
allowed if A later taints the session and B executes after A.

**Fallback barrier (accepted minimum for v0.2).** Calls whose target is covered
by any taint rule (`on_target`) take a **write-lock** on `taint_barrier`
(`tokio::sync::RwLock`); all other calls take a read-lock. This serializes
egress relative to everything else while keeping non-egress calls fully
concurrent.

**Chosen implementation.** Task 3.3 is split into two PRs: **3.3a** ships the
concurrent dispatcher, `max_concurrent_requests`, and the `taint_barrier`
RwLock variant; **3.3b** adds precise pessimistic in-flight taint behind the
same invariant and test oracle. Rationale: 3.3a is small, reviewable, and
provably safe (serialization of taint-relevant calls, no wait/retry loops);
precise in-flight is layered on afterward with dedicated permutation tests.
Until 3.3b lands, `taint_barrier` is the enforced guarantee, and the
`in_flight`/`taint_wait` rules above remain the normative specification.

### Upstream stdio (3.1)

- `StdioProcess` is no longer held behind a `Mutex` for the whole round-trip.
- A reader task reads stdout, drops junk to stderr, enforces the frame cap,
  and dispatches responses by `id` to `HashMap<id, oneshot::Sender>`.
- The writer is guarded by a short lock held only while writing a line.
- Upstream notifications go to the existing notifications queue.
- The breaker counts failures per call.
- Duplicate or unknown response ids are logged and rejected without panicking.
- Process exit wakes all pending callers with an error (no dangling oneshots).

### Upstream HTTP (3.2)

- `HttpTransport` drops the global `Mutex` around the round-trip;
  `reqwest::Client` is concurrent.
- Session state (`Mcp-Session-Id`, re-init after 404) is guarded by a separate
  lock with single-flight re-initialize (one `initialize` for concurrent 404s).
- Breaker half-open admits exactly one probe under concurrency.

### Cancellation (`notifications/cancelled`)

- Maintain a client-id to upstream-id map for in-flight calls.
- Forward cancellation to the upstream and remove the call from `in_flight`.
- A cancelled call does **not** release its registered potential labels until
  the upstream responds or the timeout expires (pessimistic).

### Locking discipline

- Rule: no session or catalog `Mutex`/`RwLock` is held across `.await` on I/O.
- Enable `clippy::await_holding_lock` and `clippy::await_holding_refcell_ref`
  as `deny` in `src/lib.rs`; tokio locks (`tokio::sync::Mutex`/`RwLock`) are
  covered by mandatory manual review.

### Test plan (3.3)

`tests/e2e_concurrency.rs` using mock upstreams controlled by channels or files
(no `sleep`; test timeouts):

- Slow call to A (held by mock) does not delay `ping`, `tools/list`, or a call
  to B.
- Trifecta invariant for direct `tools/call`, `policyproxy_call_tool`,
  `resources/read`, and `prompts/get`: while `private` A is in flight, `egress`
  B with `deny` does not execute; after A finishes, B is rejected.
- `confirm` elicitation during another call does not block it or deadlock.
- `max_concurrent_requests: 1` behaves identically to v0.1 (full existing suite
  passes with both `1` and default `16`, parameterized via test-helper env).
- EOF on stdin and SIGTERM with in-flight calls exit cleanly: no zombies, and
  every accepted request gets a response or error (documented abandonment for
  SIGTERM if any).
- Audit: every record has `request_id` and `duration_ms`; lines never interleave.
- Property-style test: 50 calls from {private, egress, local} in a seeded random
  permutation; oracle from the mock log checks no egress executed after taint.

### Acceptance criteria

3.1: two concurrent `call`s to the same stdio server with out-of-order replies
reach the right callers; stdout junk still goes to stderr; frame cap still
applies; process close wakes all waiters with an error; breaker counts per-call
failures; mock tests cover out-of-order replies, child crash with 3 in-flight
calls, and no zombies.

3.2: N concurrent calls to one HTTP upstream (JSON and SSE) work; concurrent
404s trigger exactly one re-initialize; half-open breaker admits exactly one
probe under concurrency; mock tests assert the `initialize` counter and the
single half-open probe.

3.3: all criteria 1-6 from the plan (§4, task 3.3) plus the tests above.

## Risks and mitigations

- Taint regression: barrier first, precise in-flight second; permutation oracle;
  [R-sec] and [R-conc] review.
- Deadlock/hang (elicitation, shutdown, cancel): no lock over I/O await,
  timeouts on every `oneshot`, EOF/SIGTERM tests.
- Flaky concurrency tests on macOS/Windows: channel-controlled mocks,
  `tokio::time::pause`, three green CI runs.
- Interleaved audit lines: single-buffer `write_all` per line (already in 1.1).
- Process-group/shutdown races on Windows: [R-xplat] review.
