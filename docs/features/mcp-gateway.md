# Feature Specification: TypeScript MCP Gateway (`packages/mcp-gateway`)

- **Document Path**: `docs/features/mcp-gateway.md`
- **Feature ID**: `F-11` (TypeScript MCP Host Pool & Tool Card Compiler), `F-25` (planned batch/RW and HTTP bridge extension)
- **Governing Standard**: [`CLAUDE.md`](../../CLAUDE.md) §5 (Feature Specification)

---

## 1. Overview

The **NEXUS MCP Gateway** (`packages/mcp-gateway`) is a high-assurance TypeScript host and compilation middleware connecting the NEXUS Engine to Model Context Protocol (MCP) servers over `stdio` and `SSE` transports. It solves the critical **Tool Bloat** problem by transforming verbose JSON Schema specifications (which typically consume 200–500 tokens per tool) into compact `ToolCard` engram rows (~25 tokens each) stored directly in the embedded SQLite runtime store (`nexus-store`).

Additionally, it provides defensive execution gating: strict input validation via `zod`, allow-list authorization, sliding-window rate limiting, and automated secret redaction for credentials and API keys.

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
   - High-speed Node.js SQLite integration using `node:sqlite` `DatabaseSync` with WAL journaling and parameterized queries.

---

## 3. How It Is Secure

| Vulnerability / Standard | Control Applied | Implementation Location |
|---|---|---|
| **CWE-89** (SQL Injection) | 100% Parameterized queries (`?1, ?2, ...`) and alphanumeric FTS5 `MATCH` sanitization. | `src/store/sqlite-store.ts` |
| **CWE-532** (Information Exposure Through Logs) | `SecretRedactor` scrubs Bearer tokens, API keys, passwords, and PEM keys from tool results before they return to the model/client. Caller-supplied arguments are preserved for the authorized tool and must not be logged. | `src/security/redactor.ts` |
| **CWE-284 / CWE-863** (Access Control) | `AllowListEnforcer` denies unregistered servers and unapproved tool invocations by default. | `src/security/allow-list.ts` |
| **CWE-400** (Resource Consumption) | `RateLimiter` bounds request throughput via in-memory sliding window counters. | `src/security/rate-limiter.ts` |
| **CWE-20** (Improper Input Validation) | `zod` declarative schema validation on tool schemas and argument objects. | `src/compiler/tool-card-compiler.ts` |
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

## 5. Dependencies

| Package | Version | Purpose | Security Audit Status |
|---|---|---|---|
| `@modelcontextprotocol/sdk` | `^1.32.2` | Official MCP TypeScript client SDK and transports | Verified clean (npm audit 2026-11-18) |
| `zod` | `^3.23.8` | Declarative schema validation and type parsing | Verified clean (npm audit 2026-11-18) |
| `node:sqlite` | Built-in (Node.js 22.5+) | Zero-dependency synchronous SQLite 3 and FTS5 engine | Node.js core module |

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
