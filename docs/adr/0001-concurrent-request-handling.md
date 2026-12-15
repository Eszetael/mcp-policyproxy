# ADR 0001: Concurrent request handling

- Status: Proposed (design for v0.2, Phase 3; pending [R-sec]/[R-conc] review)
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
- Configuration contract for `defaults.max_concurrent_requests`: optional,
  absent means `16` (backwards compatible), must be `>= 1` (`0` is rejected as
  a configuration error, fail-closed against a deadlocked `Semaphore(0)`),
  subject to `deny_unknown_fields` (older binaries reject a policy containing
  the field), and not emitted by `wrap` by default.
- Responses are written through the existing `outgoing_tx`. Response order may
  differ from request order, as allowed by JSON-RPC.
- Client notifications and responses (`notifications/initialized`,
  `notifications/cancelled`, elicitation responses) are processed in arrival
  order without spawning. `initialize` blocks accepting further requests until
  it completes.
- Control traffic has priority over ordinary requests:
  `notifications/cancelled` and elicitation responses (and other server-client
  responses handled by `ClientRpc::dispatch_response`) are intercepted in
  `input_task` before the bounded request channel and are never routed through
  `Semaphore::acquire` or a full request buffer. They either run inline in
  `input_task` or are handed to a separate, dedicated control channel/task
  that drains without waiting for a request permit. Ordinary requests keep
  the bounded FIFO channel (capacity 32); when it is full and no permit is
  available, ordinary requests are rejected/backpressured explicitly, never
  blocking control traffic. This prevents a saturated `Semaphore`/buffer from
  starving cancellation or elicitation responses (120 s elicitation timeout).
- Lockfile surface state lives behind `RwLock<Catalog>`; `Catalog` is a new
  structure introduced in 3.3 (today `authorize_and_execute`/`read_surface`
  call `list_all` on every request, and `surface_signatures` is a separate
  lock). `surface_signatures` is no longer cloned at the start of `handle` (a
  race under concurrency).
- Catalog refresh is two-phase. A single dedicated upstream-notification
  consumer (replacing the racy `upstreams.take_notifications()` call inside
  `Proxy::handle`) receives every upstream notification and fetches/verifies
  new lists against the `Lockfile` *without* holding the catalog lock across
  `list_all().await`. It then takes a short `RwLock<Catalog>` write-lock only
  to swap the verified in-memory snapshot and atomically compare
  `surface_signatures`; the `list_changed` notification is forwarded to the
  client only if the signature changed. `authorize_and_execute` and
  `read_surface` take a catalog read-lock, copy the verified entry, and drop
  the read-lock before any `.await` on I/O. Calls already in flight finish
  normally; new calls see the new catalog. The same dedicated consumer
  consumes `notifications/progress` and `notifications/message` immediately
  (not on the next client request), updating `session` (`labels`,
  `secret_seen`, `secret_fingerprints`) per the existing inbound DLP rules.

### Taint guarantee

**Pessimistic in-flight taint (full invariant, target for 3.3b).** Before a call
passes the taint check, it registers its target's *potential labels* (server
labels + possible `taint_on` + `secret_seen` if inbound DLP can set it) in
`Session.in_flight`. The check for call B evaluates
`labels ∪ secret_seen ∪ ⋃ in_flight(A)` for all A != B, and the check plus the
registration of B's potential labels are **one atomic step under a single
short `session.lock()`**:

- If the check passes, B is registered in the same critical section and
  proceeds to I/O.
- If B must wait (`taint_wait`), it does **not** leave any labels in
  `Session.in_flight` while waiting. It drops the lock and waits on a
  condvar/`Notify` (woken on any taint or registration change) up to the
  remaining `call_timeout_ms`, then re-acquires the lock and re-evaluates the
  full expression from scratch. It is registered only when it passes the
  check with no conflict.
- This makes the wait graph acyclic: waiters are invisible in `in_flight`, and
  registered calls never wait on waiters. Two concurrent `egress` calls B1/B2
  cannot deadlock: at most one of them passes the check and registers, the
  other observes its potential labels and waits until B1 finishes (or its own
  timeout), then re-evaluates against actual state. B is never checked against
  the state "before A" and allowed if A later taints the session and B executes
  after A.
- **Fail-closed timeout rule (both variants):** if `call_timeout_ms` expires
  while the conflicting state still exists — whether waiting in `taint_wait`
  (3.3b) or waiting to acquire the `taint_barrier` write-lock (3.3a) — the
  decision is **always DENY** (never ALLOW). A late conflict becoming visible
  after timeout must not be treated as absence of conflict.

**Fallback barrier (accepted minimum for v0.2) — 3.3a.** Calls whose target is
covered by any taint rule (`on_target`) take a **write-lock** on
`taint_barrier` (`tokio::sync::RwLock`); all other calls take a read-lock.
This serializes egress relative to everything else while keeping non-egress
calls fully concurrent. Scope and lifecycle:

- `taint_barrier` covers exactly the four call paths: `tools/call`,
  `policyproxy_call_tool`, `resources/read`, `prompts/get`. It is **not**
  taken by `ping`, `tools/list`, `prompts/list`, `resources/list`, or
  `policyproxy_find_tool` (otherwise a waiting write-lock would block
  read-only/list calls).
- The lock is held until the upstream I/O finishes **and** inbound DLP has
  completed **and** the resulting labels/`taint_on`/`secret_seen`/
  `secret_fingerprints` have been written to `Session`, so no egress can start
  in the window between the response and the session update.
- Acquiring the write-lock (or read-lock) is bounded by `call_timeout_ms`;
  expiry with a still-pending conflict is DENY (fail-closed).
- `taint_barrier` is deliberately the **only** lock held across upstream I/O.
  Locking discipline below forbids holding `session` or `catalog` locks across
  `.await` on I/O; `taint_barrier` is the intentional exception for the
  duration of a taint-relevant call.

**Confirmation (`elicitation/create`) protocol (3.3a and 3.3b).** Verification
guards (DLP, fingerprint, self-protect, argument constraints) run before the
prompt; if a confirmation is required:

- Before sending `elicitation/create`, the call releases `taint_barrier`
  (3.3a) and does not occupy an `in_flight` slot or potential labels (3.3b),
  so a human wait up to `elicitation_timeout_ms` never blocks other calls.
- After approval, the call re-enters the full taint gate from scratch:
  `taint_barrier.write()` (3.3a) or the atomic check-and-register in
  `Session` (3.3b), fail-closed on timeout/conflict. If the session has
  acquired taint (e.g. `deny`) in the meantime, the call is denied and its
  upstream call is never issued. Decline/timeout stays denied as today.

**Chosen implementation.** Task 3.3 is split into two PRs: **3.3a** ships the
concurrent dispatcher, `max_concurrent_requests`, and the `taint_barrier`
RwLock variant; **3.3b** adds precise pessimistic in-flight taint behind the
same invariant and test oracle. Rationale: 3.3a is small, reviewable, and
provably safe (serialization of taint-relevant calls, no wait/retry loops);
precise in-flight is layered on afterward. **3.3a must already pass acceptance
criteria 1–6 and the 50-permutation oracle with the barrier** (plus its own
timeout/cancel/confirm/refresh tests below); **3.3b** adds the precise
in-flight implementation and its dedicated permutation and two-concurrent-
egress tests. Until 3.3b lands, `taint_barrier` is the enforced guarantee, and
the `in_flight`/`taint_wait` rules above remain the normative specification.

### Upstream stdio (3.1)

- `StdioProcess` is no longer held behind a `Mutex` for the whole round-trip.
- A reader task reads stdout, drops junk to stderr, enforces the frame cap,
  and dispatches responses by `id` to `HashMap<id, oneshot::Sender>`.
- The writer is guarded by a short lock held only while writing a line.
- Inline denial of server-to-client requests (`method` + `id`) moves into the
  reader task: it writes the `-32601` denial through the shared writer with a
  short timeout (or a separate write task) so a slow writer never blocks
  stdout reading and the upstream never hangs.
- Single-flight spawn per server: concurrent first calls to the same stdio
  server share one in-progress spawn and end up with one child process, never
  two orphaned processes.
- Per-call timeout removes the pending `id` from the oneshot map (and may send
  `notifications/cancelled`) without killing the child process.
  `evict_stdio` runs only on transport error, EOF/child crash, stdin write
  error, or breaker open — not on a single slow-tool timeout.
- Upstream notifications go to the notifications queue, which the dedicated
  consumer drains immediately (including `progress`/`message` session updates).
- The breaker counts failures per call; the half-open probe slot
  (`CircuitBreaker::probe_in_flight`) is acquired through an RAII guard released
  on every exit path (success, failure, 4xx, cancellation, panic) so it cannot
  leak and wedge the breaker in `HalfOpen`; this applies to `http_breakers` and
  `stdio_breakers` alike (one probe at a time).
- Duplicate or unknown response ids are logged and rejected without panicking.
- Process exit wakes all pending callers with an error (no dangling oneshots).

### Upstream HTTP (3.2)

- `HttpTransport` drops the global `Mutex` around the round-trip;
  `reqwest::Client` is concurrent.
- Session state (`Mcp-Session-Id`, re-init after 404) is guarded by a separate
  lock. Single-flight covers both the initial protocol detection
  (`http_protocol`) and re-initialize after 404: exactly one `initialize` runs
  for concurrent callers. A session generation counter is bumped on every
  successful reset/initialize; a 404 is retried only if it belongs to the
  current generation, and concurrent 404s of the same generation share one
  re-init instead of issuing two.
- Breaker half-open admits exactly one probe under concurrency, with the same
  RAII probe guard as stdio (released on 4xx and cancellation).

### Cancellation (`notifications/cancelled`)

- Two separate pieces of state: `in_flight_calls: client_id -> upstream_id`
  (plus a cancelled flag) tracks RPC routing so cancellation can be forwarded
  as `notifications/cancelled` and a late response can be suppressed; it is
  **not** the taint registry. Taint state is `Session.in_flight` potential
  labels (3.3b) or the holder of `taint_barrier` (3.3a).
- On `notifications/cancelled`, forward cancellation to the upstream and mark
  the call cancelled (its upstream response is not forwarded to the client).
- A cancelled call does **not** release its potential labels or its taint
  barrier lock until the upstream responds or `call_timeout_ms` expires
  (pessimistic):
  - **3.3a:** the task keeps holding `taint_barrier` (read-lock, or write-lock
    for egress) until the upstream response arrives; it then runs inbound DLP,
    writes any taint to `Session`, discards the client-facing response, and
    releases the lock. On timeout it releases after timeout and rejects the
    late response.
  - **3.3b:** its potential labels stay in `Session.in_flight` until the
    upstream response arrives (any taint is recorded in `Session`, response is
    not sent to the client) or `call_timeout_ms` expires (late response
    rejected), then the entries are removed and waiters are notified.
- Cancellation handling itself never waits for a request permit or buffer.

### Locking discipline

- Rule: no `session` or `catalog` `Mutex`/`RwLock` is held across `.await` on
  I/O. `taint_barrier` is the single deliberate exception (held across
  upstream I/O for taint-relevant calls as described above).
- Enable `clippy::await_holding_lock` and `clippy::await_holding_refcell_ref`
  as `deny` in **both** `src/lib.rs` and `src/main.rs` (or in workspace
  `[lints.clippy]`); tokio locks (`tokio::sync::Mutex`/`RwLock`) are covered
  by mandatory manual review.

### Test plan (3.3)

`tests/e2e_concurrency.rs` using mock upstreams controlled by channels or files
(no `sleep`; test timeouts). Tags show which PR owns the test; 3.3a must pass
all `[3.3a]` tests before 3.3b lands.

- `[3.3a+3.3b]` Slow call to A (held by mock) does not delay `ping`,
  `tools/list`, or a call to B.
- `[3.3a+3.3b]` Trifecta invariant for direct `tools/call`,
  `policyproxy_call_tool`, `resources/read`, and `prompts/get`: while `private`
  A is in flight, `egress` B with `deny` does not execute; after A finishes, B
  is rejected.
- `[3.3a+3.3b]` `confirm` elicitation during another call does not block it or
  deadlock.
- `[3.3a+3.3b]` `confirm` + concurrent taint: while an elicitation is pending,
  a parallel call taints the session with `deny`; after approval the taint
  re-check rejects the call and the upstream is never called.
- `[3.3a+3.3b]` Timeout waiting on taint (`taint_wait` in 3.3b, `taint_barrier`
  acquisition in 3.3a) while the conflicting call still runs yields fail-closed
  DENY (never ALLOW).
- `[3.3a+3.3b]` `notifications/cancelled` in flight: cancellation is forwarded
  to the upstream and the response is suppressed, but the cancelled call's
  potential labels / barrier lock are retained until the upstream response
  arrives or timeout expires (a parallel `egress` is not admitted early).
- `[3.3a+3.3b]` `notifications/tools/list_changed` (and prompts/resources)
  while calls are in flight: in-flight calls finish normally, new calls see
  the refreshed/quarantined catalog, no `surface_signatures` race, and the
  notification is forwarded only on signature change.
- `[3.3a+3.3b]` Saturation: with `max_concurrent_requests=16` permits taken
  and the request buffer full, a `notifications/cancelled` and an elicitation
  response are still processed promptly (no 120 s deadlock).
- `[3.3a+3.3b]` `max_concurrent_requests: 1` behaves identically to v0.1 (full
  existing suite passes with both `1` and default `16`, parameterized via
  test-helper env); `max_concurrent_requests: 0` is rejected as a
  configuration error (fail-closed).
- `[3.3a+3.3b]` EOF on stdin and SIGTERM with in-flight calls exit cleanly: no
  zombies, and every accepted request gets a response or error (documented
  abandonment for SIGTERM if any).
- `[3.3a+3.3b]` Audit: every record has `request_id` and `duration_ms`; lines
  never interleave.
- `[3.3a]` Property-style test: 50 calls from {private, egress, local} in a
  seeded random permutation; oracle from the mock log checks no egress executed
  after taint (with `taint_barrier`).
- `[3.3b]` Same 50-permutation oracle with precise in-flight taint, plus two
  concurrent `egress` calls with potential `secret_seen` must not mutually
  deadlock: one proceeds or waits on the active call; timeout yields DENY.

### Acceptance criteria

3.1: two concurrent `call`s to the same stdio server with out-of-order replies
reach the right callers; concurrent first calls spawn one process; a per-call
timeout does not kill the process; inline server-to-client denial does not
block the reader; stdout junk still goes to stderr; frame cap still applies;
process close wakes all waiters with an error; breaker counts per-call
failures; mock tests cover out-of-order replies, child crash with 3 in-flight
calls, and no zombies.

3.2: N concurrent calls to one HTTP upstream (JSON and SSE) work; concurrent
404s of one generation trigger exactly one re-initialize; half-open breaker
admits exactly one probe under concurrency and releases the probe slot on
4xx/cancel; mock tests assert the `initialize` counter and the single
half-open probe.

3.3: all criteria 1-6 from the plan (§4, task 3.3) plus the tests above; 3.3a
satisfies them with `taint_barrier`, 3.3b with precise in-flight taint.

## Risks and mitigations

- Taint regression: barrier first, precise in-flight second; permutation oracle;
  [R-sec] and [R-conc] review.
- Deadlock/hang (elicitation, shutdown, cancel, two egress): no lock over I/O
  await, single atomic check-and-register with unregistered waiters, control
  channel priority, timeouts on every `oneshot`, EOF/SIGTERM tests.
- Flaky concurrency tests on macOS/Windows: channel-controlled mocks,
  `tokio::time::pause`, three green CI runs.
- Interleaved audit lines: single-buffer `write_all` per line (already in 1.1).
- Process-group/shutdown races on Windows: [R-xplat] review.
