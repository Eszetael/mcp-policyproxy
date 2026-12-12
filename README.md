# mcp-policyproxy

`mcp-policyproxy` is a local Rust MCP stdio proxy that applies fail-closed
policy, pins tool metadata in an RFC 8785 lockfile, redacts high-confidence
credentials, tracks session taint, optionally lazy-loads verified tools, and
bridges `2025-11-25` clients to `2026-07-28` HTTP upstreams. It has no Node or
Python runtime dependency.

The proxy sits between your MCP client (Cursor, Claude Code, Claude Desktop or
any stdio client) and the real MCP servers. The client launches one
`mcp-policyproxy run` process; every `tools/call`, `prompts/get`,
`resources/read` and `tools/list` goes through a single enforcement chokepoint.

- **Fail-closed policy engine** with strict YAML (`deny_unknown_fields`),
  read-only allowlists, per-tool argument constraints and canonical
  `server__tool` names.
- **Lockfile pinning** of tools, instructions, prompts, resources, resource
  templates and upstream command arrays, with quarantine on drift.
- **DLP** for outbound arguments and responses using high-confidence patterns
  plus per-process HMAC fingerprints of secrets already seen.
- **Taint / Lethal Trifecta** rules, including an `elicitation/create`-based
  `confirm` action.
- **IDE wrap/unwrap** that keeps secrets out of generated policy files.
- **Structured `audit.jsonl`** without arguments or response bodies.

## Requirements

- Rust **1.100** or newer (edition 2024). The release CI checks this MSRV on
  Ubuntu.
- Linux, macOS or Windows. POSIX-shell-based integration suites run on Unix;
  the CLI, wrap/unwrap and HTTP bridge suites also run on Windows.

## Install

The crate is not published yet, so install from a checkout:

```sh
cargo install --path .
```

Or build a release binary:

```sh
cargo build --release
# target/release/mcp-policyproxy
```

## Quickstart

`lock init` connects to every configured upstream, prints its tool catalog for
review, and writes the lockfile. Review that output before trusting it: the
first `lock init` is a trust-on-first-use decision.

### Cursor

Create or open a Cursor MCP config with at least one server, then wrap it:

```sh
# Project .cursor/mcp.json if it exists, otherwise ~/.cursor/mcp.json
mcp-policyproxy wrap --cursor

# Pin the current tool catalog (the wrap output prints the exact path)
mcp-policyproxy lock init --config policy.yaml

# Restore the original Cursor config later
mcp-policyproxy unwrap --cursor
```

### Claude Code

```sh
# Project .mcp.json if it exists, otherwise ~/.claude.json
mcp-policyproxy wrap --claude-code

mcp-policyproxy lock init --config policy.yaml

mcp-policyproxy unwrap --claude-code
```

`wrap` also supports `--claude-desktop`, an explicit `--file`, `--policy`,
`--env-file`, and `wrap --unwrap` as an alias for `unwrap`. It:

- preserves every unrelated and unknown key, including
  `projects["<path>"].mcpServers`;
- replaces **all** wrapped servers in one `mcpServers` section with a single
  `mcp-policyproxy run ...` entry (one process keeps session-wide taint
  coherent and avoids N² processes), while skipped OAuth servers stay in place;
- writes secrets to a separate `0600` JSON env file and references them as
  `${ENV_VAR}` from the generated policy; if the requested env file is inside a
  Git repository it is moved to the platform config directory when possible;
- gives every generated policy `policy-<hash>.yaml` its own
  `mcp-lock-<hash>.json` so projects never share a lockfile;
- writes atomically (`tmp` + `rename`), refuses to wrap an already wrapped
  file, and removes the `0600` backup only after a successful `unwrap`.

`unwrap` restores the backup only while the rewritten `mcpServers` sections are
unedited. If the IDE changed other keys, those changes are kept.

### Any other MCP client

Configure the client to launch the proxy as a stdio server:

```sh
mcp-policyproxy run --config /absolute/path/policy.yaml
```

The proxy uses stdin/stdout only for newline-delimited JSON-RPC and writes
diagnostics to stderr. The lockfile referenced by the policy must exist before
`run` starts.

## Example policy

Start from [`policy.example.yaml`](policy.example.yaml). A minimal policy:

```yaml
version: 1

defaults:
  on_error: deny
  list_timeout_ms: 5000
  call_timeout_ms: 15000
  max_frame_bytes: 16777216 # 16 MiB stdio frame cap
  circuit_breaker:
    failures: 3
    cooldown_s: 30

lockfile:
  path: "./mcp-lock.json"

lazy_loading:
  mode: auto # auto | always | off
  threshold_tools: 15
  default_find_limit: 5

dlp:
  inbound_mode: taint_only # taint_only | redact
  outbound_mode: redact    # redact | block
  max_scan_bytes: 2097152
  detectors: [aws, github, slack_xox, anthropic, openai_proj, stripe, private_key, db_url]

taint:
  rules:
    - when_tainted: ["private", "secret_seen"]
      on_target: ["egress"]
      action: deny # deny | confirm
      exempt_tools:
        - server: "git"
          tool: "status"

servers:
  postgres:
    transport: stdio
    cmd: ["npx", "-y", "@modelcontextprotocol/server-postgres@0.6.2"]
    env_file: "~/.config/mcp-policyproxy/postgres.env"
    labels: ["private"]
    read_only: true
    allow_tools: ["query"]
    arg_constraints:
      - tool: "query"
        pointer: "/sql"
        deny_regex: "(?i)\\b(drop|delete|truncate|alter|grant)\\b"

  filesystem:
    transport: stdio
    cmd: ["npx", "-y", "@modelcontextprotocol/server-filesystem@0.6.2", "/path/to/repo"]
    labels: ["local"]
    taint_on:
      - tool: "read_file"
        pointer: "/path"
        path_glob: ["**/.env*", "**/*.pem", "**/.ssh/**"]
        add_labels: ["private"]

  fetch:
    transport: http
    url: "https://example.com/mcp"
    headers:
      Authorization: "Bearer ${FETCH_MCP_TOKEN}"
    labels: ["egress"]
```

What the policy enforces:

- Unknown fields are rejected, so a typo fails closed instead of silently
  disabling a rule. Invalid policy, unknown methods, unlocked tools, invalid
  tool names, argument constraint matches and taint violations all deny.
- Servers without explicit `labels` default to `["private", "egress"]`; HTTP
  upstreams always inherit `egress`.
- When `taint.rules` is omitted, the default Lethal Trifecta rule is present
  (`when_tainted: [private, secret_seen]`, `on_target: [egress]`,
  `action: deny`). An explicitly empty `rules: []` disables it.
- `read_only: true` makes `allow_tools` an allowlist; a tool must match it or
  have a pinned `annotations.readOnlyHint: true`.
- `taint_on` adds labels when a JSON Pointer argument matches `path_glob`.
- `confirm` rules ask the connected client through `elicitation/create`. A
  timeout, decline, cancellation or a client without the elicitation capability
  denies the call; the proxy never reads a TTY.

## What the proxy checks

### Lockfile and quarantine

`lock init` pins tool `name`, `title`, `description`, `inputSchema`,
`outputSchema`, `annotations`, `_meta`, server `instructions`, the
`prompts/list`, `resources/list` and `resources/templates/list` metadata, and
the upstream `cmd` array. Unpinned, added or changed surfaces are quarantined.
Upstream `notifications/tools|prompts|resources/list_changed` triggers a
re-fetch and re-verification; the rebuilt search index and every call path
(`tools/list`, `policyproxy_find_tool`, `tools/call`,
`policyproxy_call_tool`) reflect the quarantine immediately. Unpinned
`npx`/`uvx` invocations are flagged.

### DLP

DLP uses per-process HMAC fingerprints and high-confidence credential patterns
only: AWS, GitHub, Slack, Anthropic, OpenAI project, Stripe, private keys and
credential-bearing database URLs. Every match in a value (and in JSON object
keys) is detected and redacted, prefix pre-filtering is case-insensitive, and
previously observed secrets are also caught after URL/base64 decoding of JSON
string fields. Oversized payloads are rejected and taint the session. Outbound
mode `block` denies the call; `redact` replaces matches. Inbound mode
`taint_only` marks the session without altering file-edit payloads.

### Self-protect

Calls whose decoded arguments reference the proxy's own policy, lockfile, env
file or `audit.jsonl` are rejected. Matching covers NFKC/zero-width variants,
URL-encoded and base64-decoded candidates, and de-globbed paths. A whole
directory is protected only when it is a dedicated application config
directory such as `.config/mcp-policyproxy`; a source checkout that merely has
the project name is not treated as a protected directory.

### Lazy loading

When lazy loading is active (`always`, or `auto` above `threshold_tools`),
`tools/list` returns only pinned tools plus two meta-tools:

```jsonc
{"method":"tools/call","params":{"name":"policyproxy_find_tool","arguments":{"query":"read a file","limit":5}}}
{"method":"tools/call","params":{"name":"policyproxy_call_tool","arguments":{"server":"filesystem","tool":"read_file","arguments":{"path":"src/main.rs"}}}}
```

Both are standard MCP `tools/call` requests and both go through the same
policy, DLP, taint and self-protect checks. Non-standard top-level JSON-RPC
methods are rejected.

### Transports

Outbound `stdio` enforces a configurable frame cap, sanitizes child stdout
(rejecting duplicate-key and non-integer JSON numbers), drains stderr, spawns
children in their own process group with a cleared environment (only `PATH`,
`HOME`, `USER`, `LANG`, `LC_*`, `TMPDIR`, `TERM` plus configured env pass
through), applies list/call timeouts with a half-open breaker, and kills the
child process group on shutdown or `SIGTERM`/`SIGINT` on Unix. On Windows the
direct child is killed.

Outbound Streamable HTTP supports `2025-11-25` stateful sessions over both
`application/json` and `text/event-stream`, sends
`Accept: application/json, text/event-stream`, never follows redirects, caps
response bodies, and buffers SSE as bytes so multi-byte UTF-8 split across
chunks is not corrupted. It also bridges to `2026-07-28`: `server/discover` is
translated into a synthesized `InitializeResult`,
`notifications/initialized` is swallowed, `_meta.protocolVersion` is injected,
and `Mcp-Method`/`Mcp-Name` headers are rewritten after stripping the
`server__` namespace. The half-open circuit breaker (separate
`list_timeout_ms`/`call_timeout_ms`) opens only on transport errors, HTTP 5xx
or timeouts, never on JSON-RPC application errors.

### Audit log

Every enforcement decision is appended as one JSON object per line to
`audit.jsonl` next to the policy file. Records include timestamp, action,
server, tool, outcome, redaction count and lazy-loading token accounting, but
no arguments or response bodies. Summarize it with:

```sh
mcp-policyproxy stats --audit audit.jsonl
```

## Threat model and limitations

The proxy is intended to reduce risk from compromised MCP server metadata,
secret exfiltration through MCP tool calls, and accidental exposure of
high-confidence credentials. It is **not a sandbox**:

- Same-UID malware and unrestricted client built-ins (shell, web fetch, browser
  tools) can bypass it entirely.
- It cannot prevent a server from returning malicious content when its pinned
  metadata is unchanged; pinning detects metadata drift, not malicious output.
- DLP is pattern- and fingerprint-based. It detects the supported
  high-confidence credential formats, not arbitrary secrets, and may produce
  false positives.
- `lock init` is trust-on-first-use. Review the printed catalog and
  instructions; a compromised server at pin time is pinned as trusted.
- Taint labels are advisory metadata attached to servers and arguments. They
  do not constrain network egress; they only feed policy rules.
- Upstream servers run with your user privileges. The proxy scrubs the child
  environment and isolates Unix process groups, but it does not use containers,
  seccomp or a separate UID.
- On Windows there is no process-group kill, so grandchildren of an upstream
  may survive shutdown.
- Audit records deliberately omit arguments and response bodies and are
  therefore not a full forensic log.

Use OS-level isolation and least-privilege upstream credentials for stronger
boundaries.

## Security reporting

Please do not open a public issue for a security problem.

The project repository is not public yet. Until GitHub private vulnerability
reporting is available, report vulnerabilities privately to the maintainers
through the channel you obtained the source from. Once the repository is
published, use its **Security → Report a vulnerability** flow.

Include the affected version, a minimal policy/config and reproduction steps.
Never include real credentials, tokens or customer data. Confirmed issues will
be fixed and credited unless you ask otherwise.

## Development and verification

```sh
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test --offline
cargo check --target x86_64-pc-windows-gnu --all-targets
cargo package --list
cargo bench --no-run
```

The deterministic offline suites cover stdio framing, sanitization, real
child-process stdout junk and cleanup; lockfile rug pulls over tools,
instructions, prompts, resources and resource templates with `list_changed`;
taint (`taint_on`, `secret_seen`), outbound block/redact, lazy meta-tools
through `tools/call`, self-protect (including a project directory literally
named `mcp-policyproxy`), read-only allowlists and bidirectional DLP through
the real `Proxy`; the HTTP bridge with JSON and SSE responses, protocol headers
and breaker recovery; IDE wrap/unwrap round-trips; the real CLI binary
(`run`, frame caps, `stats`, `wrap`/`unwrap`, SIGTERM shutdown on Unix); and
client elicitation for `confirm`. The Criterion benchmark covers 1 KB, 16 KB,
128 KB and a 100 KB pathological ReDoS input.

CI runs `fmt`, `clippy --all-targets -D warnings`, tests on Ubuntu, macOS and
Windows (stable, plus the MSRV on Ubuntu), `cargo-deny` and a RustSec audit.

## License

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or
[MIT license](LICENSE-MIT) at your option.

Unless you explicitly state otherwise, any contribution intentionally
submitted for inclusion in this project by you, as defined in the Apache-2.0
license, shall be dual licensed as above, without any additional terms or
conditions.
