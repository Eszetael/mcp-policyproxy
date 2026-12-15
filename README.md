# mcp-policyproxy

[![CI](https://github.com/Eszetael/mcp-policyproxy/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/Eszetael/mcp-policyproxy/actions/workflows/ci.yml)
[![crates.io](https://img.shields.io/crates/v/mcp-policyproxy.svg)](https://crates.io/crates/mcp-policyproxy)
[![License](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](#license)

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

### From crates.io

```sh
cargo install mcp-policyproxy --locked
```

This builds and installs the `mcp-policyproxy` binary into `~/.cargo/bin`
(Rust **1.100** or newer).

### Prebuilt binaries

Release archives are published on the
[GitHub Releases page](https://github.com/Eszetael/mcp-policyproxy/releases).
Download the archive for your platform plus `SHA256SUMS`, verify the checksum,
then unpack:

```sh
# Linux/macOS: replace the archive name with your target
sha256sum -c SHA256SUMS --ignore-missing
tar -xzf mcp-policyproxy-v0.1.1-x86_64-unknown-linux-gnu.tar.gz
install -m 0755 mcp-policyproxy ~/.local/bin/
```

On Windows, compare the hash in PowerShell before extracting:

```powershell
Get-FileHash .\mcp-policyproxy-v0.1.1-x86_64-pc-windows-msvc.zip -Algorithm SHA256
# compare with the matching line in SHA256SUMS, then
Expand-Archive .\mcp-policyproxy-v0.1.1-x86_64-pc-windows-msvc.zip .
```

Available targets: `x86_64-unknown-linux-gnu`, `aarch64-unknown-linux-gnu`,
`x86_64-apple-darwin`, `aarch64-apple-darwin`,
`x86_64-pc-windows-msvc`. Archives contain the binary, `README.md`,
`CHANGELOG.md` and both license files.

### From source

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
mcp-policyproxy lock init --config policy-cursor.yaml

# Restore the original Cursor config later
mcp-policyproxy unwrap --cursor
```

### Claude Code

```sh
# Project .mcp.json if it exists, otherwise ~/.claude.json
mcp-policyproxy wrap --claude-code

mcp-policyproxy lock init --config policy-claude-code.yaml

mcp-policyproxy unwrap --claude-code
```

`wrap` also supports `--claude-desktop`, an explicit `--file`, `--policy`,
`--env-file`, `--command`, `--force`, and `wrap --unwrap` as an alias for
`unwrap`.

The generated `mcp-policyproxy` entry uses the **canonical absolute path** of
the running binary as `command`, so IDEs launched from a menu without
`~/.cargo/bin` in `PATH` (Cursor, Claude Desktop, ...) still start the proxy.
Use `--command <path>` to override it; `--command mcp-policyproxy` keeps the
legacy bare-name behaviour. When `wrap` runs from a temporary directory or a
`target/debug` build (`cargo run`), it prints a warning because that path is
not a stable installation. Upgrading with `cargo install` normally installs to
the same path (`~/.cargo/bin/mcp-policyproxy`), so re-wrapping is usually not
needed. If you move the binary after wrapping, run `unwrap` and then `wrap`
again; do not edit the `command` field by hand, because wrapped configs are
integrity-checked and `unwrap` refuses manual edits. `unwrap` restores both
the new absolute-path form and configs generated by v0.1.0 with the bare
`mcp-policyproxy` command.

It:

- defaults to **per-client** files (`policy-cursor.yaml`,
  `policy-claude-code.yaml`, `policy-claude-desktop.yaml`,
  `policy-file-<hash>.yaml`, plus matching
  `policy-<client>-<hash>.env.json` files) so wrapping a second client in the
  same directory never overwrites the first; an explicit `--file` gets a short
  hash so two configs in one directory do not collide;
- refuses to overwrite an existing policy/env file generated for a different
  client config (or a hand-written policy); `--force` is the explicit escape
  hatch;
- preserves every unrelated and unknown key, including
  `projects["<path>"].mcpServers`;
- replaces **all** wrapped servers in one `mcpServers` section with a single
  `mcp-policyproxy run ...` entry using the canonical absolute binary path by
  default (one process keeps session-wide taint coherent and avoids N²
  processes), while skipped OAuth servers stay in place;
- writes secrets to a separate `0600` JSON env file and references them as
  `${ENV_VAR}` from the generated policy; if the requested env file is inside a
  Git repository it is moved to the platform config directory when possible.
  `${VAR}`, `${env:VAR}` and `${VAR:-default}` references in env, HTTP headers
  and `cmd` arguments (including embedded forms such as `--token=${VAR}`) are
  expanded recursively at spawn time; unknown/malformed references and
  `${...}` inside a shell script stay literal, `$${...}` escapes expansion, and
  empty client values are passed through instead of failing startup;
- gives every generated policy its own `mcp-lock-<hash>.json` (per client and
  per project) so lockfiles never collide;
- protects the wrapped client config and its backup through the generated
  policy's `protected_paths`; the project config has priority in
  `wrap --cursor` (project `.cursor/mcp.json` when it exists, otherwise
  `~/.cursor/mcp.json`) and the selected file is printed;
- stores the backup next to the client config (`<config>.bak`), or, when the
  config is inside a Git repository, under
  `<user config>/mcp-policyproxy/backups/<sha256>.bak` (registered in the
  managed-state registry) so `git status` stays clean; `unwrap` restores
  backups from both locations, including legacy v0.1.0 `.bak` files;
- writes the generated policy and backup as `0600` (they may contain literal
  secrets in `args`), writes atomically (`tmp` + `rename`), refuses to wrap an
  already wrapped file, and removes the `0600` backup only after a successful
  `unwrap`.

Generated policies use `labels: ["local"]` for stdio servers and
`["egress"]` for HTTP servers, with `taint.rules: []`. That keeps a normal
session usable for more than one call. To opt into the Lethal Trifecta policy,
edit the generated policy (or your own policy) to put `private` on data
sources, keep `egress` on remote servers, and add:

```yaml
taint:
  rules:
    - when_tainted: ["private", "secret_seen"]
      on_target: ["egress"]
      action: deny # or confirm for elicitation-based approval
```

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
  elicitation_timeout_ms: 120000 # human approval is not a tool call
  max_frame_bytes: 16777216 # 16 MiB stdio frame cap
  circuit_breaker:
    failures: 3
    cooldown_s: 30

lockfile:
  path: "./mcp-lock.json"

# Optional extra files the self-protect tripwire must reject. Client configs
# (~/.claude.json, ~/.cursor/mcp.json, Claude Desktop) and their .bak files
# are protected automatically; wrap adds the exact wrapped path here.
protected_paths:
  - "~/.config/my-client/secrets.json"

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
- `arg_constraints` match an exact tool name (case-insensitive), not a glob.
  Add one rule per tool that can reach the same data (for example both
  `read_file` and `read_text_file`).
- `confirm` rules ask the connected client through `elicitation/create`. A
  timeout (`elicitation_timeout_ms`, default 120 s), decline, cancellation or
  a client without the elicitation capability denies the call; the proxy never
  reads a TTY.

## What the proxy checks

### Lockfile and quarantine

`lock init` pins tool `name`, `title`, `description`, `inputSchema`,
`outputSchema`, `annotations`, `_meta`, server `instructions`, the
`prompts/list`, `resources/list` and `resources/templates/list` metadata, and
the upstream `cmd` array. All four list methods follow `nextCursor` and the
merged catalog is pinned/verified, so page 2+ tools cannot appear unverified.
A `resources/read` URI that matches a pinned `uriTemplate` is served through
the normal policy/DLP/taint path. File-backed (`file:`) URIs go through the
same strict path validator as tool arguments: controls (TAB/CR/NUL), leading
or trailing whitespace, backslashes on Unix, encoded separators/dots, non-local
hosts, query/fragment and non-round-tripping paths are rejected (Windows
accepts its native `\` separator). The normalized path
is then checked against self-protect plus the path side of the server policy:
`deny_tools` patterns that deny the equivalent read tools and every
`arg_constraints` deny regex apply to file resources too. Unpinned, added or changed surfaces are
quarantined. Upstream
`notifications/tools|prompts|resources/list_changed` triggers a re-fetch and
re-verification; the rebuilt search index and every call path (`tools/list`,
`policyproxy_find_tool`, `tools/call`, `policyproxy_call_tool`) reflect the
quarantine immediately. Unpinned `npx`/`uvx` invocations are flagged.

### DLP

DLP uses per-process HMAC fingerprints and, by default, high-confidence
credential patterns: AWS, GitHub, Slack, Anthropic, OpenAI project, Stripe,
private keys and credential-bearing database URLs. Every match in a value (and in JSON object
keys) is detected and redacted, prefix pre-filtering is case-insensitive, and
previously observed secrets are also caught after multi-layer decoding.
Candidates include percent, base64 (standard/URL-safe, whole values, tokens
and 64/76-column line-wrapped blocks), hex (lower/upper and `:`/space-separated
pairs) and split-line/`" + "` concatenation windows. Decoding is a bounded BFS
(`dlp.decode_depth`, default `3`, range `1..=4`; `1` restores the v0.1
single-layer behaviour: percent + whole/contiguous base64 only, without hex,
line-wrapped/base64-line or split-line/concatenation windows) with a
hard budget (`max_candidates` 64, `4 × input` decoded bytes and
`max_scan_bytes`); exceeding the budget fails closed (taint `secret_seen` /
DLP limit denial). Oversized payloads are rejected and taint the session.
Outbound mode `block` denies the call; `redact` replaces matches. Inbound mode
`taint_only` marks the session without altering file-edit payloads.

Opt-in detectors (not in the default list; enable them explicitly in
`dlp.detectors`): `email`, `credit_card` (13–19 digits with optional spaces or
hyphens, Luhn-validated), `pesel` (11 digits, checksum and valid date),
`iban` (mod-97 with per-country lengths) and `entropy` (Shannon entropy
threshold, whitespace-free tokens of at least `min_len` characters, excluding
pure hex and UUIDs). They use the same placeholder format
`[REDACTED:<detector>:<hmac8>]` and HMAC fingerprints. Configure entropy with:

```yaml
dlp:
  detectors: [aws, github, email, credit_card, pesel, iban, entropy]
  entropy:
    min_len: 32          # must be >= 32
    threshold_bits: 4.5  # (0, 8]
```

Warnings: `entropy` is noisy on code and minified payloads. `dlp.detectors`
is a single list applied in both directions, so `entropy` also scans inbound
(tool response) payloads and can falsely taint `secret_seen` even with
`inbound_mode: taint_only`; enable it only if that risk is acceptable.
`email` with `inbound_mode: redact` rewrites file contents and can break file
edits — prefer `inbound_mode: taint_only` when enabling `email` (or any PII
detector) for responses.

### Self-protect

Calls are checked only for arguments that are paths: a path-like key (`path`,
`file`, `uri`, `dir`, ...), a tool-schema hint (`format: uri/path` or a
path/file/uri description), or a value that is itself path-shaped. Ordinary
text such as `"settings.json"` or `"policy.yaml"` in a message is left alone.
Every candidate goes through one strict path/URI validator: controls
(TAB/CR/NUL), leading/trailing whitespace, backslashes on Unix, encoded
separators or dots (including double encoding), non-local `file:` hosts,
query/fragment and paths that do not round-trip are rejected. On Windows the
native `\` separator is accepted (and unified with `/` for matching), while
duplicate separators, `.` segments, encoded separators, verbatim/UNC spellings
and rooted or drive-relative paths without a drive letter fail closed. The
check never rewrites the value
it is about to forward: the raw bytes are validated and matched, and
NFC/NFD/NFKC/NFKD spellings are matched as additional candidates. A path
argument whose normalization would change its component structure (fullwidth
solidus, compatibility dots, other separator look-alikes) is denied instead of
being normalized for the check only. Only `file:` is parsed as a URI; a
non-`file:` `scheme://` value is still evaluated as a relative filesystem path,
so `a.b://../.claude.json.bak` cannot skip the tripwire. Only then is the
canonical full path matched, so unrelated siblings such as `other/policy.yaml`
stay readable. Relative paths are resolved against the proxy cwd, the upstream
server's `cwd` and absolute command roots, `$HOME` and the config directory; a
multi-component relative tail can still deny a protected path when the base is
unknowable, but a bare filename is not treated as a protected path. The containing directory
and its parent chain are protected against destructive tools (`move_file`,
`rename`, `delete`, ...), so moving or renaming a directory cannot carry the
policy away; listing or reading a directory is still allowed. Known client
configs (`~/.claude.json`, `~/.claude/settings.json`, `~/.cursor/mcp.json`,
Claude Desktop) are protected even for hand-written policies, and extra paths
can be listed in `protected_paths`.

`wrap` keeps a registry (`<user config>/mcp-policyproxy/registry.json`) of all
managed policies, env files, lockfiles, backups and client configs. Every proxy
loads that registry and protects both its entries and the whole application
state root, so clients wrapped from different projects or from inside a Git
repository cannot read or rewrite each other's state. Matching also covers
NFKC/zero-width variants and URL-encoded/base64-decoded candidates.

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
`server__` namespace. An upstream restart (HTTP 404 for the stateful session)
triggers one re-initialize and retry of the original call. The half-open
circuit breaker (separate `list_timeout_ms`/`call_timeout_ms`) opens only on
transport errors, HTTP 5xx or timeouts, never on JSON-RPC application errors,
and only a successful `tools/call` resets a failure streak (a successful list
refresh cannot mask a crashing tool).

### Audit log

Every enforcement decision is appended as one JSON object per line to
`audit.jsonl` next to the policy file. Records are written atomically as a
complete line and include `schema: 2`, `timestamp`, `ts_ms`, action, server,
tool, outcome, redaction count and lazy-loading token accounting. Audit v2
adds a keyed-HMAC `request_id` (raw client ids are never stored),
`upstream_request_id`, `duration_ms`/`upstream_ms`, the `elicitation` outcome
(`approved`/`declined`/`cancelled`/`timeout`/`unsupported`), a stable `rule`
identifier for refusals (for example `taint[0]`,
`arg_constraints[postgres/query#0]`, `self_protect`, `lockfile:quarantine`,
`dlp:block:aws`) and `session_labels` at taint decisions. Records never contain
arguments or response bodies. Older `schema: 1` files remain readable.
Summarize mixed files with:

```sh
mcp-policyproxy stats --audit audit.jsonl
```

`stats` also reports p50/p95 `duration_ms` per server and elicitation counters.
`audit.jsonl` is append-only and has no built-in rotation; long-lived sessions
should rotate it externally.

## Preview status and limitations

**Version 0.1.1 is a preview.** It is suitable for evaluation and for
defense-in-depth around MCP servers, but it has not been hardened as a security
boundary. `self_protect` (the protected policy/secrets/client-config tripwire)
and path-shaped `arg_constraints` are **best-effort, string-level checks**: they
inspect the arguments the proxy sees and compare normalized path spellings, but
they cannot know how an upstream server or the operating system will ultimately
resolve a name. They are **not a sandbox** and must not be treated as one.

For strong guarantees, keep policies, env files, lockfiles and client configs
**outside every upstream server's allowed roots**, and add OS-level isolation
(Landlock or another LSM, macOS `sandbox-exec`/App Sandbox, a container, a
separate UID, or a read-only bind mount) around the servers themselves.

The proxy is intended to reduce risk from compromised MCP server metadata,
secret exfiltration through MCP tool calls, and accidental exposure of
high-confidence credentials. Known limitations:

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
- Directory move/rename/delete protection relies on destructive tool names
  (`move`, `rename`, `delete`, `remove`, `unlink`, `trash`); a malicious server
  can hide such an operation behind an innocuous tool name.
- Relative protected-path matching is fail-closed for multi-component paths,
  but a bare ambiguous filename (`secrets.json`) in an unknown working
  directory is not matched; file-resource `deny_tools` mapping recognizes
  common read-tool names.
- Windows path handling uses the native `\` separator (both `/` and `\` are
  accepted and unified for matching), but rooted or drive-relative spellings
  without a drive letter (`\foo`, `C:foo`), verbatim `\\?\` paths and UNC
  `\\server\share` arguments are rejected as ambiguous. Path constraints match
  both separator conventions on Windows.
- macOS canonicalization resolves symlinked ancestors (`/var` →
  `/private/var`), so protected paths and state roots are compared on their
  real location; a path reached through an unresolved symlink chain that does
  not exist at all cannot be attributed and is not matched.
- Upstream servers run with your user privileges. The proxy scrubs the child
  environment and isolates Unix process groups, but it does not use containers,
  seccomp or a separate UID.
- On Windows there is no process-group kill, so grandchildren of an upstream
  may survive shutdown.
- Audit records deliberately omit arguments and response bodies and are
  therefore not a full forensic log.

Deferred hardening (P2, tracked for a later release):

- Requests are handled serially per proxy process; a slow upstream call delays
  unrelated requests.
- `arg_constraints` apply per exact tool name; every other tool that can reach
  the same data needs its own rule.

Use OS-level isolation and least-privilege upstream credentials for stronger
boundaries.

## Security reporting

Please do not open a public issue for a security problem.

Use GitHub's private vulnerability reporting on this repository
(**Security → Report a vulnerability**, or
[open a draft advisory](https://github.com/Eszetael/mcp-policyproxy/security/advisories/new)).
If that flow is unavailable, contact the maintainers privately through the
channel you obtained the source from.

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
the real `Proxy`; the HTTP bridge with JSON and SSE responses, protocol headers,
breaker recovery and 404 session re-initialization; pagination across all list
methods; templated resource reads; IDE wrap/unwrap round-trips and per-client
defaults; the real CLI binary (`run`, frame caps, `stats`, `lock init`,
`wrap`/`unwrap`, SIGTERM shutdown on Unix); and client elicitation for `confirm`
with a separate elicitation timeout. The Criterion benchmark covers 1 KB, 16 KB,
128 KB and a 100 KB pathological ReDoS input.

CI runs `fmt`, `clippy --all-targets -D warnings`, tests on Ubuntu, macOS and
Windows (stable, plus the MSRV on Ubuntu), `cargo-deny` and a RustSec audit.

Design decisions for concurrency are recorded in
[`docs/adr/0001-concurrent-request-handling.md`](docs/adr/0001-concurrent-request-handling.md).

## License

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or
[MIT license](LICENSE-MIT) at your option.

Unless you explicitly state otherwise, any contribution intentionally
submitted for inclusion in this project by you, as defined in the Apache-2.0
license, shall be dual licensed as above, without any additional terms or
conditions.
