# mcp-policyproxy

`mcp-policyproxy` is a local Rust MCP stdio proxy that applies fail-closed policy,
pins tool metadata in an RFC 8785 lockfile, redacts high-confidence credentials,
and optionally lazy-loads verified tools. It has no Node or Python runtime
dependency. The implementation is an early v0.1 and does not yet provide every
transport and configuration-management feature described in [SPEC.md](SPEC.md).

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

Configure the MCP client to launch `mcp-policyproxy run --config /absolute/path/policy.yaml`
as a stdio server. The proxy uses stdin/stdout only for newline-delimited
JSON-RPC; diagnostics go to stderr. `tools/call` accepts canonical
`server__tool` names. When lazy loading is active, clients can use
`policyproxy_find_tool` followed by `policyproxy_call_tool` with structured
`server`, `tool`, and `arguments` fields.

The CLI also provides:

```sh
mcp-policyproxy wrap --file ~/.cursor/mcp.json --policy policy.yaml --env-file ~/.config/mcp-policyproxy/secrets.json
mcp-policyproxy wrap --file ~/.cursor/mcp.json --unwrap
mcp-policyproxy stats --audit audit.jsonl
```

`wrap` supports JSON files with a top-level `mcpServers` object. It writes a
backup beside the input and preserves unrelated JSON keys. `unwrap` restores
the original server map from that backup. Review generated files before
pointing an IDE at them. Secret environment values are placed in a separate
0600 JSON file and are not written to the generated policy.

## Policy and enforcement

Policy YAML is parsed with `serde-saphyr`. Invalid policy, unknown methods,
unlocked tools, invalid tool names, argument constraint matches, and taint
violations fail closed. Read-only servers are allowlists: a tool must match
`allow_tools` or have a pinned `annotations.readOnlyHint: true`. HTTP upstreams
inherit the `egress` label; omitted labels default to `private` and `egress`.

The lockfile is generated with `lock init`. It hashes the selected tool
metadata using canonical JSON and quarantines unpinned or changed tools. DLP
uses per-process HMAC fingerprints and high-confidence credential patterns
only (AWS, GitHub, Slack, Anthropic, OpenAI project, Stripe, private keys, and
credential-bearing database URLs). Oversized payloads are rejected and taint
the session. Audit records omit arguments and response bodies.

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

The five deterministic offline integration test files cover stdio framing and
sanitization, lockfile changes, taint/DLP, bridge SSE and breaker logic, and
wrap/unwrap behavior. HTTP request translation, full Streamable HTTP lifecycle,
IDE-specific wrap formats, and several lockfile surfaces remain incomplete;
see [SPEC.md](SPEC.md) for the intended v0.1 scope.
