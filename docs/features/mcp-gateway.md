# Feature Specification: TypeScript MCP Gateway (`packages/mcp-gateway`)

- **Document Path**: `docs/features/mcp-gateway.md`
- **Feature ID**: `F-11` (TypeScript MCP Host Pool & Tool Card Compiler), `F-25` (separate HTTP service/Rust bridge implementation in progress; batch/RW remains planned)
- **Governing Standard**: [`CLAUDE.md`](../../CLAUDE.md) §5 (Feature Specification)

---

## 1. Overview

The **NEXUS MCP Gateway** (`packages/mcp-gateway`) is a TypeScript host and compilation middleware connecting NEXUS to Model Context Protocol (MCP) servers over `stdio` and `SSE` transports. It compiles tool descriptions into compact `ToolCard` records for routing; token savings and end-to-end quality depend on the workload and need measurement.

The Gateway includes tool-definition validation, bounded input-schema validation before live dispatch, allow-list checks, sliding-window rate limiting and pattern-based output redaction. The supported input profile is deliberately narrower than full JSON Schema; see [Gateway input-schema validation](../MCP-GATEWAY.md#gateway-input-schema-validation). These controls are not a production security certification or a guarantee that all secrets are redacted. The Rust proxy and local/virtual paths still implement only a subset of argument validation.

---

## 2. How It Works

### Architecture & Data Flow

```
[MCP Servers (stdio / SSE)]
          │ (JSON-RPC)
          ▼
 [McpHostPool] ─── (AllowListEnforcer & RateLimiter)
          │
          ▼
 [compileToolCard]
   ├─ Zod Schema Validation (CWE-20)
   ├─ SideEffectLevel Inference ('readonly' | 'write' | 'destructive')
   ├─ One-Line Purpose Summarization (<= 15 words)
   ├─ Compact Signature Generation (`tool(param: type): object`)
   └─ Deterministic L2 Vector Embedding (64-dim Float32)
          │
          ▼
   [SqliteStore] ───> SQLite `tool_cards` & `tool_cards_fts`
```

### Key Components

1. **`McpHostPool` (`src/host/mcp-host-pool.ts`)**:
   - Manages client instances from `@modelcontextprotocol/sdk`.
   - Supports subprocess lifecycle (`StdioClientTransport`) and remote streams (`SSEClientTransport`).
   - Dispatches calls only to connected servers and tools discovered/registered from those servers, with secret redaction on returned outputs. Caller arguments are forwarded unchanged to the authorized tool so legitimate credentials are not corrupted; this method does not log or persist arguments.
2. **`compileToolCard` (`src/compiler/tool-card-compiler.ts`)**:
   - Compiles MCP tool schemas into SQLite `ToolCard` records (`id = "<server>:<tool>"`).
   - Computes deterministic L2-normalized float32 embeddings matching Rust `crates/nexus-store`.
3. **`SecretRedactor` (`src/security/redactor.ts`)**:
   - Deterministically detects and scrubs Bearer tokens, OpenAI/Anthropic API keys (`sk-...`), AWS credentials (`AKIA...`), passwords, and private keys.
4. **`RateLimiter` (`src/security/rate-limiter.ts`)**:
   - Sliding-window request rate limiter preventing tool execution loops or resource exhaustion.
5. **`AllowListEnforcer` (`src/security/allow-list.ts`)**:
   - Principle of least privilege gating verifying server and tool authorizations.
6. **`SqliteStore` (`src/store/sqlite-store.ts`)**:
   - Node.js SQLite integration using `node:sqlite` `DatabaseSync` with WAL journaling and parameterized queries.
   - Atomic ToolCard/FTS updates, including each embedded host's discovered batch. This does not remove stale rows or provide a transaction across the proxy's separate store.

---

## 3. How It Is Secure

| Vulnerability / Standard | Control Applied | Implementation Location |
|---|---|---|
| **CWE-89** (SQL Injection) | 100% Parameterized queries (`?1, ?2, ...`) and alphanumeric FTS5 `MATCH` sanitization. | `src/store/sqlite-store.ts` |
| **CWE-532** (Information Exposure Through Logs) | `SecretRedactor` scrubs Bearer tokens, API keys, passwords, and PEM keys from tool results before they return to the model/client. Caller-supplied arguments are preserved for the authorized tool and must not be logged. | `src/security/redactor.ts` |
| **CWE-284 / CWE-863** (Access Control) | `AllowListEnforcer` denies unregistered servers and unapproved tool invocations by default. | `src/security/allow-list.ts` |
| **CWE-400** (Resource Consumption) | `RateLimiter` bounds request throughput via in-memory sliding window counters. | `src/security/rate-limiter.ts` |
| **CWE-20** (Improper Input Validation) | Zod validates tool definition shape; the host pool enforces a bounded JSON Schema profile on invocation, not every JSON Schema feature. | `src/security/tool-argument-validator.ts` |
| **NIST SP 800-53 SC-28** | Enforces `PRAGMA foreign_keys = ON;` and `PRAGMA journal_mode = WAL;`. | `src/store/sqlite-store.ts` |

---

## 4. How to Use It

### Registration and Compilation

```typescript
import { McpHostPool, SqliteStore } from '@nexus-engine/mcp-gateway';

const store = new SqliteStore('./nexus_state.db');
const pool = new McpHostPool(store, {
  allowedServers: ['filesystem', 'git'],
  rateLimitPerMinute: 120,
  redactSecrets: true,
});

// Register and compile stdio server tools
pool.registerServer('filesystem', {
  type: 'stdio',
  command: 'npx',
  args: ['-y', '@modelcontextprotocol/server-filesystem', '/workspace'],
});

const cards = await pool.connectServer('filesystem');
console.log(`Registered ${cards.length} tools into SQLite.`);
```

### Direct Tool Compilation

```typescript
import { compileToolCard } from '@nexus-engine/mcp-gateway';

const card = compileToolCard('github', {
  name: 'git_status',
  description: 'Shows repository working tree status',
  inputSchema: {
    type: 'object',
    properties: { repo: { type: 'string' } },
    required: ['repo'],
  },
});

console.log(card.compact_signature); // git_status(repo: string): object
console.log(card.side_effect_level); // readonly
```

---

## Service lifecycle and Rust bridge (implementation in progress)

A separate Node service now wraps the MCP host pool. It loads static server
commands/URLs, requires exact tool allow-lists and an operator-owned
`NEXUS_MCP_TOOL_POLICIES` map, and binds only to loopback. Rust authenticates to
`GET /v1/tools` and `POST /v1/tools/call` using a shared bearer secret; at startup
it synchronizes the allow-listed ToolCards and refuses mismatched policy. Use
[`docs/MCP-GATEWAY.md`](../MCP-GATEWAY.md) for deployment variables and startup
order.

Since 2026-11-24 (backend ideas 12, 14 and 60 of the desktop redesign plan) the
service listens on port 11437 by default, `--version` prints
`nexus-mcp-gateway <version>` without reading any configuration, and
`GET /health` adds `version` and `api_version` (`src/version.ts`; tested in
`tests/version.test.ts`, which also checks the constant against `package.json`).

This is **not yet release-verified**: Cargo is unavailable in the current
workspace. A later Windows bundle reports a passing six-case Rust↔Node smoke,
including a sequential workflow, on a heavily modified checkout; it does not
verify this exact branch. Clean-revision reproduction, broader Rust-proxy-to-SSE,
container orchestration, and upstream failure/timeout coverage remain open.
Node tests cover selected local stdio/SSE servers and HTTP-disconnect cancellation.
The operator's static policy, not the compiler's inferred risk, is authoritative
when configured.

## 5. Dependencies

| Package | Version | Purpose | Security Audit Status |
|---|---|---|---|
| `@modelcontextprotocol/sdk` | `^1.32.2` | Official MCP TypeScript client SDK and transports | Full npm audit clean (2026-11-19) |
| `zod` | `^4.6.7` | Declarative schema validation and type parsing | Full npm audit clean; patched release (2026-11-19) |
| `node:sqlite` | Built-in (Node.js 22.13+, in the 23 line 23.4+; older ones need a flag) | Zero-dependency synchronous SQLite 3 and FTS5 engine | Node.js core module |

---

## 6. Limitations & Known Risks

1. **Subprocess Sandboxing**: While `AllowListEnforcer` restricts server execution, `stdio` servers run with the OS permissions of the parent process. Use containerized isolation (Docker/Podman) when executing untrusted community servers.
2. **Schema Inconsistencies**: Non-standard MCP servers may omit property types; the compiler safely falls back to `any` in compact signatures without crashing.

---

## 7. Troubleshooting

- **Error: `Security violation: MCP server 'xyz' is not authorized by allow-list`**:
  - Add the server name to `allowedServers` in `GatewaySecurityOptions`.
- **Error: `Rate limit exceeded`**:
  - Increase `rateLimitPerMinute` or throttle tool invocation frequency.

## Owner approvals (since 2026-11-24)

Tools listed in `NEXUS_MCP_APPROVAL_TOOLS` wait for the owner's app (approver token `NEXUS_MCP_APPROVER_TOKEN`,
separate from the Gateway token, NIST AC-5) before they run; an approval covers one exact call and is used once
(CWE-345, CWE-294). A tool of any risk level may be listed; a read-only one has been accepted since 2026-12-22 (before,
it stopped the Gateway at start). See [`../MCP-GATEWAY.md`](../MCP-GATEWAY.md#owner-approvals-ask-the-owner-backend-idea-11-since-2026-11-24)
for the routes, and `packages/mcp-gateway/src/host/approvals.ts` and `tests/approvals.test.ts` for the code and tests.

Since 2026-12-12 (`NTI-86`) NEXUS Desktop sets this up and answers held calls: **Ask me first** per tool in
Tools › Gateway, and **Activity › Held tool calls**, where a call is approved only in the native dialog. See
[`held-tool-calls.md`](held-tool-calls.md).

## Media tools through the gateway (`UNX-API-11`, 2026-11-26)

The media capabilities are exposed as MCP tools through the gateway (`scripts/media-mcp-server.mjs`,
the stdio MCP server the desktop apps configure next to the bundled gateway): **an agent can request
an image under gateway policy**. Four tools bridge to the runtime's routes: `image-contract`
(readonly - the `UNX-RUN-09` contract: the G1-G4 task table, the bounded fields, the samplers, the
worker dialect), `image-generate` (write - starts a real image generation or edit **job** on the
`UNX-RUN-08` queue via `POST /v1/nexus/jobs/image`, `UNX-API-08`: progress per stage, cancellable,
the render refusing honestly until a backend serves it, `UNX-D6`), `job-status` (readonly - one job
record's state and progress) and `job-cancel` (destructive - the `UNX-RUN-20` cancel, cascading to
array children). The gateway's own policy layer applies unchanged: the token check, the allow-list,
the per-tool side-effect policies (`readonly` | `write` | `destructive`) and the ajv/RE2 argument
check against the tools' schemas (which mirror the runtime's bounded fields). Security of the server
itself: loopback-only runtime URL by default (`NEXUS_MEDIA_ALLOW_REMOTE=true` to lift, the same rule
the gateway applies to SSE servers, CWE-918); `job_id` validated before it touches a URL path
(CWE-78); every hop a `fetch` with a 10 s timeout and a 1 MiB response cap (CWE-400); runtime
refusals ride to the agent as `isError` content - the honest refusal text, never a fake success
(CWE-703). The gateway bundle test gains the media scenario: the mock runtime answers the three
media routes, and the test asserts the policy levels on the tool list, the 422 schema refusal, the
queued-job answer, progress and cancel through the tools, the ride-through of a runtime refusal as
`isError`, the contract tool, and the stdio loopback refusal. Python mirror 32/32.

## Test evidence

- The gateway suite under `packages/mcp-gateway/tests/` (10 suites: `mcp-gateway.test.ts` 18 cases, `gateway-http.test.ts` 9, `sse-event-limit.test.ts` 10, `paginated-discovery.test.ts` 7, `schema-preflight.test.ts` 7, `tool-argument-validator.test.ts` 5, `schema-pins.test.ts` 4, `approvals.test.ts` 6, `request-admission.test.ts` 3, `sse-post-limit.test.ts` 3) pins the TypeScript MCP host pool and tool-card compiler: stdio/SSE server connection, `zod` schema validation, permissions/rate-limits/secret redaction, ToolCard compilation, paginated discovery, SSE event/post limits and the approval flow (F-11, `M4`).
- `tests/version.test.ts` checks the route constant against `package.json`; the Rust bridge lifecycle is exercised by the live HTTP tests. The authenticated loopback MCP HTTP bridge passes `96/96` Gateway (`15` Tier 5 suites) tests and `run_gateway_proxy_integration.mjs`.
