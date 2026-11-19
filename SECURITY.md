# Security Policy

NEXUS Engine sits between an LLM client and a model/tool ecosystem, so it is
treated as security-sensitive middleware. This document explains how to report
issues and what the project already guarantees.

## Supported versions

| Version | Supported |
|---|---|
| `0.1.x` (current pre-release) | ✅ |
| Anything older | ❌ |

## Reporting a vulnerability

**Do not open a public issue for security problems.**

Use GitHub's private vulnerability reporting:

1. Go to the repository's **Security** tab.
2. Choose **Report a vulnerability**.
3. Include affected version/commit, a reproduction, and impact assessment.

You can expect an acknowledgement within 72 hours and a remediation plan within
7 days for confirmed issues. Please allow a coordinated disclosure window before
publishing details.

## Scope

In scope:

- `crates/nexus-proxy` HTTP/SSE surface and middleware pipeline
- `crates/nexus-store` SQLite persistence layer
- `crates/nexus-airlock` tool-output interception and artifact querying
- `crates/nexus-packer` context budgeting and virtual tools
- `packages/mcp-gateway` MCP host pool, allow-list, rate-limiter, redactor
- `packages/nexus-cli` CLI entrypoints
- `research/weight-compiler` and `crates/nexus-ir` model-file parsers
  (untrusted input handling)

Out of scope:

- Denial of service through the local mock Ollama upstream
- Vulnerabilities in upstream Ollama itself
- Misconfiguration of a self-hosted deployment that exposes the proxy publicly
  (the proxy binds loopback by default on purpose)

## Built-in controls (summary)

| Area | Control |
|---|---|
| SQL | 100% parameterized queries, FTS5 token sanitization (CWE-89) |
| Secrets | SHA-256 hashing for cache keys, redaction of API keys/tokens in logs (CWE-532, CWE-798) |
| Paths | Scratch/artifact paths and opt-in filesystem reads confined to canonical roots; host FS access disabled unless `NEXUS_FS_ROOT` is configured (CWE-22) |
| Regex | Rust `regex` finite-automata engine, immune to catastrophic backtracking (CWE-1333) |
| Resource use | Rate limiting, token budgets, airlock size thresholds, subprocess timeouts (CWE-400) |
| Binary formats | Bounds-checked GGUF/safetensors parsing, truncation rejection (CWE-125, CWE-787) |
| Supply chain | Pinned `Cargo.lock` / `package-lock.json`, `cargo audit` + `npm audit` in release checklist |
| Runtime | Container runs as UID 10001, loopback-only defaults |

The full audit trail lives in [`docs/SECURITY-LOG.md`](./docs/SECURITY-LOG.md).

## Verifying dependencies

```bash
cargo install cargo-audit
cargo audit
npm audit --omit=dev
```

Record results in `docs/SECURITY-LOG.md` before each release.
