# mcp-policyproxy

`mcp-policyproxy` is a local Rust MCP stdio proxy that applies fail-closed policy,
pins tool metadata in an RFC 8785 lockfile, redacts high-confidence credentials,
optionally lazy-loads verified tools, and bridges `2025-11-25` clients to
`2026-07-28` HTTP upstreams. It has no Node or Python runtime dependency.

## Install

```sh
cargo install --path .
```

Or build from a checkout:

```sh
cargo build --release
```

## Configure and run

Start from [`policy.example.yaml`](policy.example.yaml), then create a lockfile
after confirming the upstream tool catalog:

```sh
mcp-policyproxy lock init --config policy.yaml
mcp-policyproxy run --config policy.yaml
```

`lock init` pins every tool (`name`, `title`, `description`, `inputSchema`,
`outputSchema`, `annotations`, `_meta`), the server `instructions`, the
`prompts/list`, `resources/list`, and `resources/templates/list` metadata, and
the upstream `cmd` array. Unpinned `npx`/`uvx` invocations are flagged.

Configure the MCP client to launch `mcp-policyproxy run --config /absolute/path/policy.yaml`
as a stdio server. The proxy uses stdin/stdout only for newline-delimited
JSON-RPC; diagnostics go to stderr. `tools/call` accepts canonical
`server__tool` names. When lazy loading is active, the two reserved
meta-tools are invoked through the standard MCP `tools/call` method:
`tools/call {name: "policyproxy_find_tool", arguments: {query}}` returns a
`CallToolResult` with `content` and `structuredContent`, and
`tools/call {name: "policyproxy_call_tool", arguments: {server, tool, arguments}}`
routes through the same single chokepoint. Non-standard top-level JSON-RPC
methods are rejected.

## Wrapping IDE configurations

```sh
mcp-policyproxy wrap --cursor
mcp-policyproxy wrap --claude-code
mcp-policyproxy wrap --claude-desktop
mcp-policyproxy wrap --file ~/.cursor/mcp.json --policy policy.yaml --env-file ~/.config/mcp-policyproxy/secrets.json
mcp-policyproxy wrap --cursor --unwrap
mcp-policyproxy unwrap --cursor
mcp-policyproxy stats --audit audit.jsonl
```

`wrap` supports a top-level `mcpServers` object and Claude Code
`projects["<path>"].mcpServers`, preserving every unrelated and unknown key.
It writes a `0600` backup beside the input and replaces **all** wrapped servers
in a given `mcpServers` section with a single `mcp-policyproxy run ...` entry
(one process serving the whole multi-server policy keeps session-wide taint
coherent and avoids N² processes); skipped OAuth servers stay alongside it.
Every generated `policy-<hash>.yaml` gets its own `mcp-lock-<hash>.json` so
multiple projects never share a lockfile. Environment values and HTTP headers
are moved into a separate `0600` JSON `env_file` outside Git repositories and
referenced as `${ENV_VAR}` from the generated policy, so no plaintext secret is
written to `policy.yaml`. `cwd` and `headers` are preserved. Remote HTTP
servers without a static `Authorization` header are assumed to use IDE-managed
OAuth 2.1/PKCE and are skipped with a warning instead of being broken. Writes
are atomic (`tmp` + `rename`), re-wrapping an already wrapped file is refused,
`unwrap` (or `wrap --unwrap`) restores the backup only while the rewritten
`mcpServers` sections are unedited, and the backup is removed after a successful
restore so `wrap → unwrap → wrap` works repeatedly.

## Policy and enforcement

Policy YAML is parsed with `serde-saphyr` and rejects unknown fields, so typos
fail closed instead of silently disabling a rule. Invalid policy, unknown
methods, unlocked tools, invalid tool names, argument constraint matches, and
taint violations fail closed. Read-only servers are allowlists: a tool must
match `allow_tools` or have a pinned `annotations.readOnlyHint: true`. HTTP
upstreams inherit the `egress` label; omitted labels default to `private` and
`egress`. `Config::default()` and `wrap`-generated policies include the safe
Lethal Trifecta rule (`when_tainted: [private, secret_seen]`, `on_target:
[egress]`, `action: deny`), and `secret_seen` taints the session even when the
source server has no `private` label. Per-tool `taint_on` rules acquire extra
labels when a JSON Pointer argument matches `path_glob` (e.g. `**/.env*`).

The lockfile is generated with `lock init` and verified with canonical JSON
hashes. Unpinned, added, or changed tools, `instructions`, prompts, resources,
resource templates, and command arrays are quarantined. Upstream
`notifications/tools|prompts|resources/list_changed` triggers a re-fetch and
re-verification; the rebuilt BM25 index and every call path (`tools/list`,
`policyproxy_find_tool`, `tools/call`, `policyproxy_call_tool`) reflect the
quarantine immediately.

DLP uses per-process HMAC fingerprints and high-confidence credential patterns
only (AWS, GitHub, Slack, Anthropic, OpenAI project, Stripe, private keys, and
credential-bearing database URLs). Every match in a value (and in JSON object
keys) is detected and redacted, prefix pre-filtering is case-insensitive, and
previously observed secrets are also caught after URL/base64 decoding of JSON
string fields. Oversized payloads are rejected and taint the session. Audit
records omit arguments and response bodies; blocked calls and lockfile
quarantines are recorded with the real meta-tool token overhead.

A taint rule with `action: confirm` asks the connected client through
`elicitation/create` when the client declared the `elicitation` capability.
Timeout, client cancellation, or decline denies the call; without the
capability the rule degrades strictly to deny and the proxy never reads a TTY.

## Transports

Outbound `stdio` enforces a 16 MiB (configurable) frame cap, sanitizes child
stdout (rejecting duplicate-key and non-I-JSON payloads), drains stderr, spawns
children in their own process group with a cleared environment (only `PATH`,
`HOME`, `USER`, `LANG`, `LC_*`, `TMPDIR`, `TERM` plus configured env pass
through), applies list/call timeouts with a half-open breaker, and kills the
child process group on shutdown or SIGTERM/SIGINT. Outbound Streamable HTTP
supports `2025-11-25` stateful sessions over both `application/json` and
`text/event-stream`, sends `Accept: application/json, text/event-stream`, never
follows redirects, caps response bodies, and buffers SSE as bytes so multi-byte
UTF-8 split across chunks is not corrupted. It also bridges to `2026-07-28`:
`server/discover` is translated into a synthesized `InitializeResult`,
`notifications/initialized` is swallowed, `_meta.protocolVersion` is injected,
and `Mcp-Method`/`Mcp-Name` headers are rewritten after stripping the
`server__` namespace. A half-open circuit breaker (separate
`list_timeout_ms`/`call_timeout_ms`) opens only on transport errors, HTTP 5xx,
or timeouts, never on JSON-RPC application errors.

## Threat model

The proxy is intended to reduce risk from compromised MCP server metadata,
secret exfiltration through MCP tool calls, and accidental exposure of
high-confidence credentials. Its protections are not a sandbox: same-UID
malware or unrestricted client built-ins such as shell and web-fetch tools can
bypass it. It also cannot prevent a server from returning malicious content
when its pinned metadata is unchanged. Use OS-level isolation and
least-privilege upstream credentials for stronger boundaries.

## Development and verification

```sh
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test --offline
cargo bench --no-run
cargo bench --bench dlp_bench
```

The deterministic offline suites cover stdio framing, sanitization, real
child-process stdout junk, and child process cleanup; live lockfile rug pulls
over `tools`, `instructions`, `prompts`, `resources`, and resource templates
with `list_changed`; taint (`taint_on`, `secret_seen`), outbound block/redact,
lazy meta-tools through `tools/call`, self-protect, read-only allowlists, and
bidirectional DLP through the real `Proxy`; the full HTTP bridge with JSON and
SSE responses, exact protocol headers, and half-open breaker recovery;
IDE-specific wrap/unwrap round-trips; the real CLI binary (`run` `-32700`
handling, frame caps, `stats`, `wrap`/`unwrap`, SIGTERM shutdown); and client
elicitation for `confirm` including `approved: false` denial. The Criterion
benchmark covers 1 KB, 16 KB, 128 KB, and a 100 KB pathological ReDoS input.
