# Configuration Reference: MCP Servers Allow-Lists & Rate Limits

- **Document Path**: `docs/configuration/mcp-servers.md`
- **Governing Standard**: [`CLAUDE.md`](../../CLAUDE.md) §5 (Configuration Documentation)

---

## 1. Overview

NEXUS Gateway connects to external Model Context Protocol (MCP) servers using either stdio process spawning or remote Server-Sent Events (SSE). To satisfy **DISA STIG APSC-DV-002540** and **OWASP ASVS L2 V5.3**, servers and tools must be explicitly authorized.

---

## 2. Server Configuration Format

MCP servers can be configured programmatically or via a configuration file:

```json
{
  "servers": {
    "filesystem": {
      "type": "stdio",
      "command": "npx",
      "args": ["-y", "@modelcontextprotocol/server-filesystem", "/workspace"],
      "allowTools": ["read_file", "list_directory"],
      "rateLimitPerMinute": 100
    },
    "github": {
      "type": "sse",
      "url": "https://mcp.internal.net/github/sse",
      "rateLimitPerMinute": 60
    }
  },
  "security": {
    "redactSecrets": true,
    "defaultSideEffect": "write"
  }
}
```

---

## 3. Side-Effect Classification Levels

Tools are tagged with side-effect levels:
- `readonly`: Purely observational (e.g. `read_file`, `git_status`, `db_query`). Eligible for exact and semantic caching.
- `write`: Mutates state (e.g. `write_file`, `http_post`, `db_execute`). Requires idempotency tokens.
- `destructive`: Irreversible state alterations (e.g. `delete_file`, `db_drop_table`). Requires explicit human approval or verifier pause boundaries.
