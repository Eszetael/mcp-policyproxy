# mcp-policyproxy — Technical Specification (v0.1)

**One-line summary:** Single-binary Rust local MCP firewall, rug-pull lockfile guard, sub-millisecond DLP/taint proxy, hybrid BM25 lazy-loader, and dual-era (`2025-11-25` ↔ `2026-07-28`) protocol bridge — zero Docker, zero Node/Python runtime, MIT/Apache-2.0 dual-licensed.

---

## 1. Problem Statement & Differentiation (December 2026)

Local AI coding clients (Claude Code, Cursor, Windsurf, Claude Desktop, VS Code) face four unresolved pain points when connecting to multiple MCP servers:
1. **Context Tax & Tool Ceiling:** Loading 4–6 MCP servers injects 30k–55k tokens of JSON schemas upfront and hits Cursor's 40-tool ceiling.
2. **Lethal Trifecta & Silent Secret Leaks:** An agent that reads a private source (`.env`, Postgres, email, private repo) can exfiltrate secrets/PII via an egress tool (`fetch`, `slack`, `github`) in the same session. Existing local proxies either lack security (`lazy-mcp`, abandoned Jan 2026), are broken on MCP SDK 2.x and fail-open (`lasso-security/mcp-gateway`, abandoned Jan 2026), require Docker (`docker/mcp-gateway`), or are Node.js HITL-only tools (`getcordon`).
3. **Rug-Pull / Tool Poisoning:** Remote or `npx`-fetched MCP servers can silently alter tool `description` or `inputSchema` after installation to inject hidden prompt instructions.
4. **Protocol Era Fragmentation:** MCP `2026-07-28` removed stateful sessions (`initialize`/`Mcp-Session-Id`) in favor of stateless `server/discover` + routing headers (`Mcp-Method`, `Mcp-Name`), while Cursor still speaks up to `2025-11-25`.

**Non-goals for v0.1:**
- Not an enterprise Kubernetes service mesh (leave that to `agentgateway` / `Tyk`).
- Not a generic file/bash compressor (leave that to `headroom` / `lean-ctx`).
- Not a managed OAuth broker or SaaS control plane.

---

## 2. Core Architecture (Rust)

```text
[MCP Client: Cursor / Claude Code / Claude Desktop]
        │  stdio (newline-delimited JSON-RPC) OR Streamable HTTP (/mcp)
        ▼
┌──────────────────────────────────────────────────────────────────────┐
│                         mcp-policyproxy                              │
│  1. Transport & Stdout Sanitizer + Dual-Era Bridge (2025-11-25↔2026) │
│  2. Lockfile Verifier (mcp-lock.json — SHA-256 canonical schema pin) │
│  3. Hybrid Lazy-Loader (pinned eager tools + BM25 find_tool/call)    │
│  4. Policy & Session Taint Engine (policy.yaml — STRICT FAIL-CLOSED) │
│  5. Bidirectional DLP Engine (<1ms: memchr→Aho-Corasick→entropy→re)  │
│  6. Reliability Layer (timeouts, circuit-breaker, audit JSONL log)   │
└──────────────────────────────────────────────────────────────────────┘
        │  Multiplexed upstream transports (stdio child procs + HTTP)
        ▼
[Upstream MCP Servers: postgres, github, fetch, filesystem, ...]
```

### Target Crate Stack
- **Async & HTTP:** `tokio`, `axum`, `tower`, `reqwest` (rustls, zero OpenSSL system dep).
- **Protocol:** `rmcp` (v3.13+) for typed models where helpful + raw `serde_json::Value` transparent JSON-RPC envelope forwarding so arbitrary unknown tool schemas and dual-era translation never break.
- **Config & CLI:** `clap` (derive), `serde`, `serde_yml`, `globset` (tool pattern matching).
- **Security & DLP:** `memchr`, `aho-corasick`, `regex` (linear-time, ReDoS-safe), `sha2` (RFC 8785 / canonical JSON hashing for `mcp-lock.json`).
- **Observability:** `tracing` (STRICTLY `stderr` only — never touch `stdout` in `stdio` mode), local JSONL audit log (`~/.local/state/mcp-policyproxy/audit.jsonl`).

---

## 3. Feature Specification (MVP v0.1)

### 3.1 Zero-Friction Onboarding (`wrap` / `unwrap`)
- `mcp-policyproxy wrap --cursor | --claude-code | --claude-desktop | --file <path>`
  - Creates timestamped backup of the client's MCP config.
  - Imports upstream server definitions into `policy.yaml` with safe defaults (`on_error: deny`, `dlp: redact`).
  - Rewrites client config so the client launches a single `mcp-policyproxy run --config ...` entry.
- `mcp-policyproxy unwrap` restores the backup cleanly.

### 3.2 Fail-Closed Policy Engine (`policy.yaml`)
- **Invariant:** Any config parse error, detector panic, regex error, lockfile mismatch, or missing rule defaults to **DENY** (strict fail-closed).
- Per-server rules:
  - `labels`: arbitrary tags (e.g., `[private]`, `[egress]`, `[prod]`).
  - `read_only: bool`: blocks mutating tool patterns unless explicitly allowlisted.
  - `allow_tools` / `deny_tools`: glob patterns (`deny` always beats `allow`).
  - Argument constraints (v0.1): regex/glob deny rules on stringified tool arguments (e.g., blocking `DROP TABLE`, `--force`, path traversal `..`).
- Actions: `allow`, `deny`, `redact`, `confirm` (v0.1: `confirm` returns structured MCP error asking user to re-run with explicit one-time local CLI approval token or interactive TTY prompt when available; keep `stdio` deadlock-free!).

### 3.3 Session Taint Tracking („Lethal Trifecta” Guard)
- Every session maintains an in-memory `HashSet<Label>` of taint labels acquired from tools whose servers were read/invoked.
- When a tool on a server labeled `private` succeeds (or returns data matching DLP detectors), the session acquires taint `private` (and/or `secret_seen`).
- Before executing any tool on a server matching `taint.rules[].on_target` (e.g., `egress`), the engine checks active session taints and enforces `deny` or `confirm`.
- Explicit taint reset only via manual user command (never callable by the LLM!).

### 3.4 Bidirectional Deterministic DLP (<1 ms, ReDoS-Safe)
- Multi-tier pipeline: `memchr` / `aho-corasick` prefix scan → Shannon entropy check → linear `regex` confirmation.
- Built-in detectors: AWS (`AKIA`/`ASIA`), GitHub (`ghp_`/`gho_`/`github_pat_`), Slack (`xoxb-`/`xoxp-`/`xoxr-`), OpenAI (`sk-`), Anthropic (`sk-ant-`), Google API keys, Stripe (`sk_live_`), JWTs, generic DB connection URLs with credentials, private key PEM headers, email/PESEL/credit card (Luhn-verified).
- Modes: `redact` (replaces with `[REDACTED:<detector>:<short_hash>]` preserving correlation without leaking value) or `block` (rejects call/response entirely).
- Applied to BOTH **tool call arguments** (prevents exfiltration to remote MCPs) AND **tool responses** (prevents secrets entering LLM context).

### 3.5 Rug-Pull / Tool-Poisoning Protection (`mcp-lock.json`)
- Computes canonical JSON (RFC 8785 JCS) SHA-256 over `{name, description, inputSchema, annotations}` for every upstream tool.
- `mcp-policyproxy lock init` pins all discovered tools.
- On runtime `tools/list` (or `server/discover`), any added or modified tool whose hash does not match `mcp-lock.json` is **quarantined (stripped from exposed tools + blocked on `tools/call`)** with a clear diff printed to `stderr` / audit log until user runs `mcp-policyproxy lock update`.

### 3.6 Hybrid Lazy-Loader (Optional, On by Default for >15 Tools)
- Exposes:
  1. Explicitly pinned `pin_tools` (eager, full schema).
  2. `policyproxy_find_tool(query, limit)` — local in-memory BM25 search over indexed `{server, name, description, param_names}` returning compact tool signatures + schemas on demand.
  3. `policyproxy_call_tool(tool_id, arguments)` — executes the discovered tool through the full Policy + Taint + DLP + Lockfile pipeline.
- Tracks exact estimated tokens saved (raw upstream `tools/list` byte/token size vs exposed payload) for `mcp-policyproxy stats`.

### 3.7 Protocol Hardening & Dual-Era Bridge
- **Stdout Sanitizer:** Child `stdio` servers often leak stray non-JSON log lines to `stdout`. Proxy reads line-by-line, validates JSON-RPC framing, routes stray lines to `stderr` with `[child-stdout-junk]` prefix instead of crashing the client.
- **Circuit Breaker & Timeouts:** Per-server timeout (`timeout_ms`) + failure counter (`failures` -> open circuit for `cooldown_s`) so a hanging remote MCP never stalls an agent loop.
- **Dual-Era Bridge (`2025-11-25` ↔ `2026-07-28`):**
  - Translates stateful `initialize`/`initialized` client handshakes to `server/discover` for `2026-07-28` upstreams (synthesizing legacy `InitializeResult`).
  - Translates stateless `2026-07-28` client requests (`Mcp-Method`/`Mcp-Name` headers) to stateful sessions (`Mcp-Session-Id` managed per upstream) for `2025-11-25` upstreams.
- **Local Stats (`mcp-policyproxy stats`):** Reads JSONL audit log and prints: total calls, blocked calls (policy / taint / rug-pull), secrets redacted, and estimated prompt tokens saved via lazy-loading.

---

## 4. Proposed Workspace Layout

```text
mcp-policyproxy/
├── Cargo.toml
├── SPEC.md
├── policy.example.yaml
├── src/
│   ├── main.rs            # CLI (clap): run, wrap, unwrap, lock, stats
│   ├── config.rs          # policy.yaml parsing + fail-closed validation
│   ├── lockfile.rs        # RFC 8785 canonical JSON + SHA-256 pinning + diff
│   ├── policy.rs          # ACLs, read_only, glob matching, arg constraints
│   ├── taint.rs           # Session taint graph & Lethal Trifecta rules
│   ├── dlp.rs             # Aho-Corasick + Shannon entropy + regex redactor
│   ├── lazy.rs            # In-memory BM25 index + hybrid find_tool/call_tool
│   ├── bridge.rs          # Dual-era 2025-11-25 <-> 2026-07-28 translator
│   ├── transport/
│   │   ├── stdio.rs       # Framing + child stdout sanitizer
│   │   └── http.rs        # Streamable HTTP client/server + circuit breaker
│   ├── proxy.rs           # Core request/response orchestration pipeline
│   ├── wrap.rs            # Safe config importer/backup for Cursor/Claude
│   └── audit.rs           # Local JSONL audit logger + stats aggregator
└── tests/
    ├── dlp_tests.rs
    ├── taint_tests.rs
    ├── lockfile_tests.rs
    ├── bridge_tests.rs
    └── e2e_proxy_tests.rs # Mock stdio & HTTP MCP servers (incl. rug-pull & junk stdout)
```

---

## 5. Open Design Questions for Reviewers

1. **Scope vs Ship Speed:** Is including ALL of (Policy + Taint + DLP + Lockfile + Hybrid Lazy-Loader + Dual-Era Bridge) in v0.1 too ambitious, or should Dual-Era HTTP Bridge or `confirm` interactive flow be cleanly staged into v0.2?
2. **DLP False Positives & Encoding Bypasses:** How should we handle base64/URL-encoded secrets and avoid breaking legitimate code snippets/UUIDs/test fixtures (like `lean-ctx`'s `printf` redaction bug)?
3. **Taint Granularity & Practical UX:** Session-wide taint (`private` → blocks all `egress`) can cause friction in real coding workflows (reading `.env` once blocks `git`/`fetch` for the whole session). What is the cleanest, bypass-resistant UX (e.g., per-value taint tokens, explicit scoped unblock, or read-path allowlists)?
4. **`rmcp` vs Custom JSON-RPC Core:** Should the proxy core avoid `rmcp` server macros entirely and operate on a thin typed JSON-RPC 2.0 layer so dual-era (`2025-11-25` ↔ `2026-07-28`) and arbitrary unknown fields survive untouched?
5. **Security Boundary of `policyproxy_call_tool`:** Any subtle ways an LLM could bypass `deny_tools`, `read_only`, or `mcp-lock.json` via the lazy-loader meta-tools or JSON Schema tricks?
