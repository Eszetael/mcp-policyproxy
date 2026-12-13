# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

No unreleased changes.

## [0.1.0] - 2026-12-13

### Preview status

**v0.1.0 is a preview release.** `self_protect` and path-shaped
`arg_constraints` are best-effort, string-level defense-in-depth checks, not a
sandbox. Keep policies, secrets, lockfiles and client configs outside every
upstream server's allowed roots and use OS-level isolation (Landlock,
`sandbox-exec`, containers, a separate UID) when strong guarantees are needed.
See the README section "Preview status and limitations" for the deferred P2
items.

### Fixed

- Cross-platform path protection: Windows now accepts native `\` separators in
  path arguments (validated and matched exactly, with `/` unified for
  comparison) instead of rejecting every real Windows path, while duplicate
  separators, `.` segments, encoded separators, verbatim/UNC and rooted
  drive-relative spellings still fail closed; path constraints match both
  separator conventions. Protected paths resolve through the deepest existing
  ancestor, so macOS `/var` → `/private/var` state roots and not-yet-created
  leaves map onto the canonical protected tree. Regression tests build paths
  with `PathBuf`/`Url::from_file_path` instead of hard-coded POSIX strings.
- `~//path`, `~///path`, `~/./path` and `~/.//path` now resolve under `$HOME`
  instead of the absolute `/path` that `Path::join` produced for a
  leading-slash remainder. The old spelling let a model read, overwrite or
  move the policy, client config/backups and state root through a real
  `server-filesystem` and also skipped anchored `arg_constraints`. `env_file`
  tilde expansion in `upstream` had the same bug and is fixed too.
- The self-protect tripwire now validates exactly the bytes it forwards and
  never rewrites a path for the check. Unicode spellings (NFC/NFD/NFKC/NFKD)
  are matched as additional candidates, and a path argument whose
  normalization would change its component structure (fullwidth solidus
  U+FF0F, U+2100 `a/c`, one-dot leaders, fullwidth full stops, other
  compatibility separators/dots) is denied. This closes the check/forward
  mismatch where `$HOME/q／z/../.claude.json.bak` passed validation but reached
  `$HOME/.claude.json.bak` on the server.
- Only `file:` is treated as a URI the proxy fully parses. Any other
  `scheme://` value is also evaluated as a relative filesystem path, so
  `a.b://../.claude.json.bak` can no longer skip self-protect (the upstream
  resolves it as `a.b:/../.claude.json.bak`).
- Ordinary prose, code, edit diffs and Windows paths containing `//`,
  backslashes or percent signs are no longer denied as protected-path
  references unless they are a path-keyed/schema-path argument or actually
  resolve to protected state.
- Path-shaped `arg_constraints` are evaluated on the lexically normalized and
  canonicalized path, resolve relative arguments against the server roots, and
  fail closed when `..` escapes every root. `$HOME/s2/pub/../secret/k.txt`
  can no longer skip a `/s2/secret/` deny rule, including anchored rules.
- Protected paths are compared in every Unicode normalization form (NFC, NFD,
  NFKC, NFKD, plus case-folded variants) and by device+inode: a protected
  policy, secrets file, lockfile, audit log, client config/backup or `wrap`
  state file can no longer be read, overwritten, moved or served via
  `resources/read` through an equivalent directory/file name (NFC vs NFD,
  fullwidth compatibility letters, mixed case on case-insensitive filesystems,
  hard links or bind mounts). The candidate's canonical parent is also
  resolved, so a not-yet-existing file is checked through its real directory.
- Path arguments containing Unicode format/control characters (`Cc`/`Cf`:
  zero-width spaces/joiners, bidi embeddings/overrides/isolates, soft hyphen,
  BOM, tag characters) now fail closed instead of being stripped into a
  look-alike path by DLP normalization.
- Added one strict path/URI validator shared by tool arguments,
  `resources/read` and path-shaped `arg_constraints`: ASCII/C1 controls
  (TAB/CR/NUL), leading/trailing whitespace, backslashes, encoded separators or
  dots (including double encoding), non-local `file:` hosts, query/fragment and
  non-round-tripping paths fail closed before canonical matching.
- Embedded `${VAR}` / `${env:VAR}` / `${VAR:-default}` references in command
  arguments expand again; unknown/malformed values and `$${...}` escapes stay
  literal so empty and shell-script arguments keep working.
- `wrap` maintains a per-user registry of every managed policy, env file,
  lockfile and backup. Every proxy loads it and protects the application state
  root, so clients wrapped from different directories or from a Git repository
  cannot read or rewrite each other's state.
- Self-protect only checks path arguments/path-shaped values (path-like keys,
  schema hints, absolute/`~`/`file:`/separator values), matches canonical full
  paths and multi-component relative tails, and no longer blocks ordinary text
  such as `"settings.json"` or `"policy.yaml"`.
- Self-protect resolves relative arguments against the upstream server's
  `cwd`, its absolute command roots, `$HOME`, the protected tree and a
  fail-closed path-tail match, not only the proxy cwd.
- `resources/read` normalizes `file:` URIs (empty/`localhost` host,
  percent-decoding, query/fragment removal) before self-protect, and applies
  the server's read-tool `deny_tools` and `arg_constraints` to file-backed
  resources.
- Env/header expansion no longer fails startup on empty, unknown or malformed
  client values; `${VAR}`, `${env:VAR}` and `${VAR:-default}` still expand,
  `$${...}` escapes, and embedded `${...}` in command args is passed through
  untouched.
- Every proxy protects all `wrap`-managed policies, env files and lockfiles in
  the shared config directory (and paths recorded in wrap metadata), so one
  client cannot read or rewrite another client's state.
- Per-client default env files include a config hash, and project-only
  `wrap -> unwrap -> wrap` no longer needs `--force`.
- `wrap`-generated policies no longer label every server `private` + `egress`
  with a self-triggering Lethal Trifecta rule: stdio servers are `local`, HTTP
  servers are `egress`, and generated `taint.rules` are empty. README documents
  how to opt in.
- `wrap` now uses per-client default policy/env files
  (`policy-cursor.yaml`, `policy-claude-code.yaml`, `policy-file-<hash>.yaml`,
  ...), per-client/per-project lockfile names, a per-client config-dir fallback
  for secrets moved out of Git, and refuses to overwrite files generated for
  another client unless `--force` is passed.
- Self-protect protects wrapped client configs and their `.bak` backups,
  matches protected files exactly after path/symlink normalization (siblings
  such as `other/policy.yaml` work again), and protects the policy directory
  and its parent chain against move/rename/delete.
- HTTP upstreams re-initialize once and retry after a 404/session loss instead
  of quarantining every tool; the lockfile error message now distinguishes
  upstream unavailability and points at `lock init`.
- `${VAR}` / `${VAR:-default}` in env values, HTTP headers and `cmd` args are
  expanded recursively at spawn time, including values that came from a
  wrapped env file.
- DLP detects `ENCRYPTED PRIVATE KEY`, `PGP PRIVATE KEY BLOCK`, and DSA/EC/
  OPENSSH private key headers.
- `resources/read` accepts URIs matching a pinned resource template.
- All `tools|prompts|resources|resources/templates` lists follow `nextCursor`
  in both the proxy and `lock init`.
- Client notifications no longer receive `id: null` error replies; upstream
  JSON-RPC error codes/messages are preserved and audited as errors; the
  circuit breaker resets only on a successful `tools/call`; generated policies
  are written `0600`; missing-lockfile startup errors point at `lock init`;
  elicitation uses its own `elicitation_timeout_ms` (default 120 s).

## [0.1.0] - 2026-12-12

First public release.

### Added

- **Fail-closed policy engine** for local MCP servers: strict YAML parsing with
  `deny_unknown_fields`, invalid policy and unknown JSON-RPC methods are
  rejected, read-only servers act as allowlists, per-tool argument constraints
  are enforced on decoded JSON Pointer values, and canonical `server__tool`
  names are required on every call path.
- **Tool and surface pinning** via an RFC 8785 (JCS) lockfile: `lock init` pins
  tool name, title, description, input/output schemas, annotations, `_meta`,
  server instructions, prompts, resources, resource templates and upstream
  `cmd` arrays. Unpinned, added or changed surfaces are quarantined, including
  after `notifications/tools|prompts|resources/list_changed` re-fetches.
  Unpinned `npx`/`uvx` commands are flagged.
- **Outbound DLP** with per-process HMAC fingerprints and high-confidence
  detectors for AWS, GitHub, Slack, Anthropic, OpenAI project, Stripe, private
  keys and credential-bearing database URLs. Detection covers every value and
  JSON object key, previously observed secrets, URL/base64-decoded fields and
  oversized payload rejection. Modes are `redact` or `block`; inbound mode is
  `taint_only` or `redact`.
- **Session taint and the Lethal Trifecta**: per-server labels, `taint_on`
  argument rules, `secret_seen`, and the safe default `private`/`secret_seen`
  to `egress` deny rule. `confirm` rules ask the client through MCP
  `elicitation/create`; timeout, decline, cancellation or a client without the
  elicitation capability fail closed (never reads a TTY).
- **Self-protect tripwire** rejecting calls whose decoded arguments reference
  the proxy's own policy, lockfile, env file or `audit.jsonl`, including
  NFKC/zero-width, URL-encoded, base64 and de-globbed variants. Whole-directory
  protection is limited to a dedicated `.config/mcp-policyproxy`-style
  directory, so a source checkout named `mcp-policyproxy` does not block
  unrelated file reads.
- **IDE config wrap/unwrap** for Cursor, Claude Code and Claude Desktop:
  preserves unknown keys and non-wrapped servers, writes one proxy entry per
  `mcpServers` section, keeps secrets in a separate `0600` env file referenced
  as `${ENV_VAR}`, gives every generated policy its own lockfile, skips
  IDE-managed OAuth servers with a warning, and performs atomic writes with a
  `0600` backup. `unwrap` refuses to restore an edited wrapped surface.
- **Transports**: stdio with a configurable frame cap, child stdout
  sanitization, stderr draining, a cleared child environment, process-group
  isolation and kill-on-shutdown; Streamable HTTP with `2025-11-25` JSON and
  SSE responses, plus a bridge to `2026-07-28` (`server/discover`,
  synthesized initialize, rewritten `Mcp-Method`/`Mcp-Name` headers). A
  half-open circuit breaker opens only on transport errors, HTTP 5xx or
  timeouts.
- **Lazy meta-tools**: `policyproxy_find_tool` (BM25 search over verified
  tools) and `policyproxy_call_tool`, both routed through the same enforcement
  chokepoint and reflected immediately after lockfile quarantine.
- **Structured audit log** (`audit.jsonl`) recording outcomes without arguments
  or response bodies, redaction counts and honest lazy-loading token overhead;
  `stats` summarizes calls, denials, redactions and net tokens saved.
- MIT and Apache-2.0 licenses, a release-oriented README, CI (fmt, clippy,
  multi-OS tests, MSRV, cargo-deny, RustSec audit) and a cargo-deny policy.

### Security

- All enforcement is fail-closed: configuration errors, lockfile mismatches,
  policy denials, DLP blocks and taint violations deny the call instead of
  forwarding it.

[Unreleased]: https://github.com/Eszetael/mcp-policyproxy/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/Eszetael/mcp-policyproxy/releases/tag/v0.1.0
