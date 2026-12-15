# mcp-policyproxy — Technical Specification (v0.1.1 — Post-Review)

**One-line summary:** Single-binary Rust local MCP firewall, rug-pull lockfile guard, deterministic high-confidence DLP & fail-closed taint proxy, hybrid BM25 lazy-loader, and one-way (`2025-11-25` → `2026-07-28`) HTTP bridge — zero Docker, zero Node/Python runtime, MIT/Apache-2.0 dual-licensed.

*Revised after parallel architecture & security reviews by Claude Opus 5.5 and AGY Neon.*

---

## 1. Threat Model & Non-Goals

### What `mcp-policyproxy` Protects Against
1. **Malicious or compromised upstream MCP servers** attempting tool poisoning / rug pulls (changing tool descriptions, schemas, titles, prompts, resources, or server `instructions` after install) or unsolicited server→client attacks (`sampling/createMessage`, `elicitation/create`, `roots/list`).
2. **Prompt-injected LLMs acting through MCP tools** attempting data exfiltration („Lethal Trifecta”: reading private sources/secrets then calling egress tools) or accidental secret leakage / destructive mutations.
3. **Context tax & fragile local MCP ecosystems** (30k–55k upfront schema tokens, Cursor's 40-tool ceiling, buggy `stdio` servers printing junk to `stdout`, hanging remote HTTP servers, and Cursor `2025-11-25` talking to `2026-07-28` servers).

### Explicit Non-Goals (Out of Threat Model & Deferred to v0.2)
- **Not a sandbox against unrestricted client built-ins or same-UID malware:** If the host client grants the LLM unrestricted `Bash` / `WebFetch` under the same UID, the LLM could bypass MCP entirely. Mitigation: built-in **self-protect rule** blocking upstream MCP tool arguments referencing proxy config/lockfile/audit paths, **no config hot-reload in v0.1**, and documented Claude Code `deny Bash(mcp-policyproxy:*)` setup.
- **Not a defense against behavioral TOCTOU** where an upstream returns poisoned content with unchanged metadata (mitigated only partially by taint/DLP; documented honestly).
- **Deferred cleanly to v0.2:**
  - Inbound Streamable HTTP server (`axum`/`tower`) and reverse bridge (`2026-07-28` client → `2025-11-25` upstream) + `subscriptions/listen` (avoids stateless HTTP session-taint ambiguity in v0.1).
  - Interactive TTY / out-of-band CLI `approve` flow (impossible safely over `stdio`).
  - Opt-in PII & loose entropy detectors (`email`, `credit_card`, `pesel`, standalone Shannon entropy).
  - `lockfile.mode: warn` (v0.1 is strictly `enforce`).
  - Multi-layer decoding and domain allowlists.

---

## 2. Core Architecture (Rust)

```text
[MCP Client: Cursor / Claude Code / Claude Desktop]
        │  Inbound stdio ONLY (newline-delimited JSON-RPC 2.0)
        ▼
┌─────────────────────────────────────────────────────────────────────────┐
│                            mcp-policyproxy                              │
│  1. Custom Thin JSON-RPC 2.0 Core (serde_json::Value — lossless)        │
│  2. Method × Direction Gate (unknown & server→client reqs → DENY)       │
│  3. Lockfile Verifier (mcp-lock.json — RFC 8785 JCS SHA-256 + re-ser)   │
│  4. Hybrid BM25 Lazy-Loader (pinned eager + find_tool + call_tool)      │
│  5. Single Chokepoint: authorize_and_execute(server, tool, args, sess)  │
│     • Policy ACLs, allowlist read_only, JSON-Pointer arg constraints    │
│     • Fail-closed Session Taint ("Lethal Trifecta", happens-before)     │
│     • Bidirectional High-Confidence DLP + per-value HMAC fingerprints   │
│  6. Outbound Transports: stdio (sanitizer + pg-kill) & HTTP (SSE +      │
│     one-way 2025-11-25 → 2026-07-28 bridge + half-open circuit breaker) │
└─────────────────────────────────────────────────────────────────────────┘
        │  Multiplexed upstreams (remapped JSON-RPC IDs)
        ▼
[Upstream MCP Servers: postgres, github, fetch, filesystem, ...]
```

### Crate Stack (Audited — Zero RUSTSEC Advisories)
- **Async & HTTP:** `tokio` (full), `reqwest` (`default-features = false, features = ["rustls-tls-native-roots", "http2", "stream", "json"]` for corporate CAs).
- **JSON-RPC Core:** Custom thin JSON-RPC 2.0 layer over `serde` + `serde_json::Value` (lossless pass-through of unknown fields, `_meta`, and legacy/new revisions; **do NOT enable `arbitrary_precision`** due to RFC 8785 `f64` conflict). Optional `rmcp` strictly in `[dev-dependencies]` for protocol compliance tests.
- **Config:** **`serde-saphyr`** (pure Rust, no `unsafe`, panic-free, built-in parsing budget limits; replaces archived/unsound `serde_yml` RUSTSEC-2025-0068), `clap` (derive), `globset` (case-insensitive matching).
- **Security & DLP:** `memchr`, `aho-corasick`, `regex` (linear-time, ReDoS-safe), `sha2`, `hmac`, `rand`, `unicode-normalization` (NFKC), `base64`, `serde_jcs` (RFC 8785 Canonical JSON).
- **Lazy-Loader:** Custom code-aware **BM25** (~150 LOC in `src/lazy.rs`; splits `snake_case`/`camelCase`/`kebab-case`/dots, boosts `server`/`name` over `description`).
- **Observability:** `tracing` + `tracing-subscriber` strictly bound to `std::io::stderr` (`with_ansi(false)` in non-TTY) + `std::panic::set_hook` routing panics to `stderr` ONLY.

---

## 3. Feature Specification (MVP v0.1)

### 3.1 Canonical Tool Identity & Single Chokepoint
- Internal key is strictly `(server_id, tool_name)`.
- External name exposed to clients: `{server_id}__{tool_name}` (validates MCP charset `[A-Za-z0-9_.-]{1,128}`; rejects Unicode homoglyphs/zero-width characters).
- Reserved prefix `policyproxy_*`: any upstream tool using this prefix is quarantined immediately.
- `policyproxy_call_tool` accepts structured `{ "server": "...", "tool": "...", "arguments": {...} }` and rejects recursive calls to `policyproxy_*`.
- **Single Enforcement Chokepoint:** Both direct `tools/call` and `policyproxy_call_tool` MUST route through one `authorize_and_execute(server, tool, args, session)` function:
  `self-protect → lockfile check → policy/read_only/arg_constraints → taint check → outbound DLP → upstream call → inbound DLP → taint update (happens-before return) → audit log`.

### 3.2 JSON-RPC Method × Direction Matrix (Fail-Closed)
| Method | Direction | v0.1 Handling |
| :--- | :--- | :--- |
| `initialize`, `notifications/initialized` | client → proxy | Handled by proxy; synthesized for `2026-07-28` upstreams; `notifications/initialized` swallowed for `2026-07-28` |
| `tools/list` | client → proxy | Aggregated after lock verification + quarantine + policy filter (or lazy-loader meta-tools) |
| `tools/call` | client → proxy | Single chokepoint `authorize_and_execute` |
| `prompts/list`, `resources/list`, `resources/templates/list` | client → proxy | Filtered through lockfile verification |
| `prompts/get`, `resources/read` | client → proxy | Policy + inbound DLP + **taint update** on every response |
| `notifications/cancelled`, `ping` | client → proxy | Forwarded with remapped request IDs |
| `notifications/tools|prompts|resources/list_changed` | upstream → proxy | **Intercepted** → re-fetch → re-verify lockfile → quarantine changes & rebuild BM25 → forward only if exposed surface changed |
| `notifications/progress`, `notifications/message` | upstream → proxy | Inbound DLP + taint update → forward |
| `sampling/createMessage`, `elicitation/create`, `roots/list` | upstream → proxy | **DENY** by default in v0.1 (returns JSON-RPC error `-32601`/`-32001`) |
| Any unknown method | either | **DENY** (fail-closed) |

### 3.3 Fail-Closed Policy, `read_only`, & `confirm`
- **Invariant:** Any config parse error, invalid glob/regex, lockfile mismatch, detector error, or missing rule evaluates to **DENY**.
- **Self-Protect:** Rejects any upstream tool call whose decoded string arguments reference the proxy's own config, lockfile, env_file, or audit log paths.
- **`read_only: true` (Allowlist Semantics):** Permits ONLY tools explicitly in `allow_tools` OR carrying `annotations.readOnlyHint == true` **pinned in `mcp-lock.json`** (never trust unpinned upstream annotations). Globs match case-insensitively; `deny_tools` always overrides `allow_tools`.
- **`arg_constraints` (Tripwire):** Applied per JSON Pointer field (e.g. `/sql`, `/path`) on decoded JSON values (not raw serialized blob), documented explicitly as a secondary tripwire (real boundary is DB read-only roles / taint).
- **`confirm` Action:** If the connected client declared MCP `elicitation` capability, proxy sends non-blocking `elicitation/create` with timeout (timeout/cancel → `deny`). Otherwise `confirm` degrades strictly to **`deny`** (zero TTY interaction over `stdio`).

### 3.4 Fail-Closed Session Taint Tracking („Lethal Trifecta”)
- **Session Definition:** In v0.1 (`stdio`), 1 proxy process = 1 session. Taint updates execute atomically *happens-before* returning any response to the client.
- **Fail-Closed Default Labels:** Any server with omitted/empty `labels` defaults to **`["private", "egress"]`**. Every `transport: http` upstream always inherits `"egress"`.
- **Taint Acquisition:** Accrues from **every** response from a matching server/tool (including error payloads, `resources/read`, `prompts/get`, and log/progress notifications), UNLESS a secret was fully redacted before reaching the LLM (redacted secret does NOT set `secret_seen`).
- **Practical Dev-Flow Granularity:** Supports `exempt_tools` (e.g., local `git__status`, `git__diff` not treated as egress) and per-tool `taint_on` rules (e.g., `read_file` matching `**/.env*` or `**/*.pem`), while keeping coarse server-level taint as the safe default.

### 3.5 Extended Lockfile (`mcp-lock.json` — Rug-Pull & Poisoning Guard)
- **Canonical Hashing:** RFC 8785 JCS (`serde_jcs`) SHA-256. Reject duplicate JSON keys and non-I-JSON numbers (fail-closed).
- **Forward What You Verified:** Proxy ALWAYS re-serializes the parsed & verified `serde_json::Value` rather than forwarding raw upstream bytes (prevents duplicate-key parser differentials).
- **Covered Surfaces:**
  1. Tools: `{name, title, description, inputSchema, outputSchema, annotations, _meta}`
  2. Server `instructions` (from `InitializeResult` / `server/discover`)
  3. `prompts/list`, `resources/list`, `resources/templates/list` metadata
  4. Upstream `cmd` array (warns/flags unpinned `npx -y <pkg>` / `uvx <pkg>` without `@version` during `lock init` and `wrap`).
- **`lock init` TOFU Hygiene:** Prints full tool descriptions/instructions and flags suspicious markers: Unicode tag characters (`U+E0000..U+E007F`), zero-width/bidi controls, `<IMPORTANT>`, oversized descriptions (>1 KB), URLs, and cross-tool references.
- **Runtime Enforcement:** Strictly `enforce` in v0.1. Any unpinned or modified item is quarantined (removed from `tools/list` and BM25 index; blocked on `tools/call`) with a clear diff logged to `stderr` and `audit.jsonl`.

### 3.6 Bidirectional High-Confidence DLP
- **Pipeline:** `memchr` / `aho-corasick` prefix pre-filter → targeted linear `regex` confirmation (ReDoS-immune).
- **v0.1 Default Detectors (High-Confidence Only — Zero Code False Positives):**
  - `aws` (`AKIA`/`ASIA` + 16 alnum), `github` (`ghp_`/`gho_`/`github_pat_`), `slack_xox` (`xox[bpr]-`), `anthropic` (`sk-ant-`), `openai_proj` (`sk-proj-`), `stripe` (`sk_live_`/`rk_live_`), `private_key` (PEM block body), `db_url` (non-localhost URI with embedded password).
  - **Opt-in PII/entropy detectors (v0.2, disabled by default; enable explicitly in `dlp.detectors`):** `email`, `credit_card` (13–19 digits with optional spaces/hyphens, Luhn check), `pesel` (11 digits, checksum + valid date), `iban` (mod-97 + per-country length table), `entropy` (Shannon ≥ `dlp.entropy.threshold_bits` default 4.5, whitespace-free tokens ≥ `min_len` default 32, pure hex and UUIDs excluded). Same `[REDACTED:<detector>:<hmac8>]` placeholder and HMAC fingerprints; `entropy` is noisy (prefer outbound-only) and `email` with inbound `redact` can corrupt file edits (prefer `taint_only`).
- **Keyed HMAC Redaction:** Replaces matches with `[REDACTED:<detector>:<hmac8>]` using a random per-session HMAC-SHA256 key (prevents offline brute-force oracle).
- **Inbound vs Outbound:**
  - Inbound (tool responses): configurable `taint_only` (safe for file edits — never corrupts source files) or `redact` (high-confidence secrets only).
  - Outbound (tool arguments): scans decoded JSON strings & keys with NFKC normalization + zero-width stripping + bounded multi-layer decode (`dlp.decode_depth`, default 3, range 1..=4; percent, base64 incl. 64/76-column line wrapping and URL-safe, hex lower/upper and `:`/space pairs, split-line/`" + "` windows) with hard budgets (64 candidates, `4 × input` decoded bytes, `max_scan_bytes`) + **per-value HMAC fingerprints** on every decoded/normalized candidate of secrets previously seen in responses.
- **Latency & Size Budget:** Explicit `max_scan_bytes` (default `2 MiB`). Payloads exceeding `max_scan_bytes` or the decoding budget automatically taint `secret_seen` without unbounded scanning (fail-closed DLP limit denial outbound).

### 3.7 Hybrid BM25 Lazy-Loader & Honest `stats`
- `lazy_loading.mode: auto | always | off` (`auto` activates when total verified tools > `threshold_tools` [default 15]; users on Claude Code with native Tool Search can set `off`).
- Exposed surface when active:
  1. `pin_tools` (explicitly pinned eager tools with full schema).
  2. `policyproxy_find_tool(query, limit?)` — `description` includes compact connected-server summary (`Connected servers: postgres (2 tools), ...`), searches ONLY verified & allowed tools via code-aware BM25, returns **full `inputSchema`** for top-K (default 5, max 10).
  3. `policyproxy_call_tool(server, tool, arguments)` — routes through single chokepoint `authorize_and_execute`.
- **Honest `stats`:** Reports from `audit.jsonl` (created `0600`, zero plaintext secrets; schema v2 additive fields `ts_ms`, `request_id` HMAC, `upstream_request_id`, `duration_ms`, `upstream_ms`, `elicitation`, `rule`, `session_labels`, with v1 records still readable as schema 1): total calls, blocked calls (policy / taint / rug-pull / method), secrets redacted, **Upfront Context Saved**, **Net Tokens Saved** (`upfront_saved - find_tool_overhead`, heuristic `~4 chars/token`), p50/p95 `duration_ms` per server and elicitation counters.

### 3.8 Outbound Transports, Hygiene & One-Way Bridge
- **Outbound `stdio`:** Line-delimited reader with **16 MiB max frame limit** (fail-closed on overflow). Sanitizer requires valid JSON object containing `"jsonrpc": "2.0"` + valid request/response/notification shape; stray lines & non-RPC JSON logs (`pino`/`bunyan`) route to `stderr` as `[child-stdout-junk:<server>]`. Dedicated background task drains child `stderr` (prevents pipe deadlock). Unix child processes spawn in own process group (`process_group(0)`) with `killpg` on shutdown + `kill_on_drop(true)`.
- **Outbound Streamable HTTP:** Supports both `2025-11-25` (stateful `Mcp-Session-Id`, `application/json` AND `text/event-stream` SSE responses) and **one-way bridge to `2026-07-28`** (`server/discover` → synthesized `2025-11-25` `InitializeResult`, swallow `notifications/initialized`, inject `_meta` protocol version, rewrite `Mcp-Method`/`Mcp-Name` headers **after** stripping `server__` namespace).
- **Circuit Breaker:** Separate timeouts (`list_timeout_ms: 5000`, `call_timeout_ms: 15000`). Trips ONLY on transport/HTTP 5xx/timeout/crash (never on JSON-RPC application errors or policy denials). Implements **`half-open`** single-probe recovery after `cooldown_s`.

### 3.9 Safe `wrap` / `unwrap`
- Supports `--cursor` (`~/.cursor/mcp.json`, `.cursor/mcp.json`), `--claude-code` (`~/.claude.json` preserving top-level + `projects["<path>"].mcpServers` and all unknown keys; `.mcp.json`), `--claude-desktop`, and `--file <path>`.
- **Zero Plaintext Secret Leakage:** Emits `${ENV_VAR}` references in `policy.yaml` + optional `env_file` written with `0600` permissions outside Git repos. Supports `env`, `headers`, `cwd` per server.
- **IDE-Managed OAuth Safety:** Detects remote HTTP MCP servers without static `Authorization` headers and **skips them with a warning** instead of breaking IDE-managed OAuth 2.1/PKCE.
- Atomic writes (`tmp` + `rename`), timestamped backups, idempotent (detects already-wrapped configs), and edit-check before `unwrap`.

---

## 4. Workspace Layout

```text
mcp-policyproxy/
├── Cargo.toml
├── SPEC.md
├── policy.example.yaml
├── src/
│   ├── main.rs            # CLI (clap): run, wrap, unwrap, lock, stats
│   ├── protocol.rs        # JSON-RPC 2.0 envelope, canonical (server, tool), ID remap
│   ├── config.rs          # serde-saphyr policy.yaml + fail-closed validation + self-protect
│   ├── session.rs         # Session state: taint labels, secret HMACs, active catalog
│   ├── lockfile.rs        # serde_jcs RFC 8785 + SHA-256 pinning + TOFU flags + diff
│   ├── policy.rs          # ACLs, allowlist read_only, JSON Pointer arg_constraints
│   ├── taint.rs           # Lethal Trifecta rules, per-tool taint_on & exempt_tools
│   ├── dlp.rs             # memchr/Aho-Corasick/regex high-confidence redactor + HMAC
│   ├── lazy.rs            # Code-aware BM25 (~150 LOC) + find_tool/call_tool
│   ├── bridge.rs          # One-way 2025-11-25 -> 2026-07-28 HTTP translator
│   ├── upstream.rs        # Upstream manager: stdio lifecycle (pg-kill) + HTTP + CB
│   ├── transport/
│   │   ├── stdio.rs       # 16 MiB framed reader + "jsonrpc":"2.0" sanitizer + stderr drain
│   │   └── http.rs        # reqwest rustls-native-roots + SSE parser + half-open CB
│   ├── proxy.rs           # Method matrix + single chokepoint authorize_and_execute
│   ├── wrap.rs            # Safe atomic wrap/unwrap for Cursor/Claude + OAuth skip
│   └── audit.rs           # 0600 JSONL audit log (no plaintext secrets) + Net stats
├── benches/
│   └── dlp_bench.rs       # Criterion p50/p99 latency (1KB/16KB/128KB + ReDoS input)
└── tests/
    ├── e2e_stdio_hygiene.rs
    ├── e2e_rug_pull_lockfile.rs
    ├── e2e_taint_dlp.rs
    ├── e2e_http_bridge_sse.rs
    └── e2e_wrap_unwrap.rs
```

---

## 5. Verification & Launch Benchmark Criteria (v0.1 Done Means)

1. `cargo test` passes 100% offline in <10s, covering all 5 E2E suites:
   - **Stdout Sanitizer & Process Hygiene** (banners, non-RPC JSON logs, 16 MiB cap, zero zombie processes).
   - **Live Rug-Pull Quarantine** (`lock init` → mutate `description`/`title`/`instructions` + `list_changed` → removed from `tools/list` & `find_tool`, denied on `tools/call` & `policyproxy_call_tool`).
   - **Lethal Trifecta + Bidirectional DLP** (fake `AKIA`/`ghp_`/`xoxb-` redaction + taint block via both direct & `call_tool` + zero false positives on UUIDs, SHA-256, `printf`, git logs).
   - **One-Way HTTP Bridge + SSE + Circuit Breaker** (client `2025-11-25` ↔ mock `2026-07-28` enforcing `server/discover`, `_meta`, exact `Mcp-Method`/`Mcp-Name`, SSE response, 3× timeout → open → half-open recovery).
   - **`wrap`/`unwrap` Round-Trip** (realistic `~/.claude.json` with `projects`, unknown keys, secret env vars → `0600` env_file, OAuth server skipped cleanly, lossless restore).
2. `cargo clippy --all-targets -- -D warnings` clean; zero `unsafe` code; zero advisories.
3. Reproducible `criterion` benchmark (`benches/dlp_bench.rs`) proving `<1 ms` DLP p99 on typical payloads and ReDoS immunity.
