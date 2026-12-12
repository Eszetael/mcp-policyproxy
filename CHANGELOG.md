# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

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

<!-- TODO: add compare/release links once the public repository URL is known. -->
