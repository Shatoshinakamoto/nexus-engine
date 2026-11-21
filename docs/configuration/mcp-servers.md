# Configuration Reference: MCP Servers Allow-Lists & Rate Limits

- **Document Path**: `docs/configuration/mcp-servers.md`
- **Governing Standard**: [`CLAUDE.md`](../../CLAUDE.md) §5 (Configuration Documentation)

---

## 1. Overview

NEXUS Gateway connects to external Model Context Protocol (MCP) servers using either stdio process spawning or remote Server-Sent Events (SSE). To satisfy **DISA STIG APSC-DV-002540** and **OWASP ASVS L2 V5.3**, servers and tools must be explicitly authorized.

---

## 2. Server Configuration Format

The current Gateway API is configured programmatically; it does not automatically load a JSON configuration file. The following is a human-readable deployment template. Translate approved entries into `McpHostPool` constructor options and keep the server allow-list explicit:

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

## 3. Fail-Closed Authorization

- An omitted or empty `allowedServers` list denies every server.
- Add only server names that administrators have reviewed and approved.
- If `allowedTools` is omitted or empty, all tools exposed by those approved servers are eligible. Set `allowedTools` to a non-empty list to restrict tools further; entries may be tool names or `server:tool` names.
- A server's stdio process inherits the parent process privileges. Its environment inherits only platform essentials (`PATH`, home/temp and locale variables); application secrets and other variables are not forwarded automatically. Add required values explicitly under that server's `env` object. Use OS/container isolation for untrusted servers.

## 4. Side-Effect Classification Levels

Tools are tagged with side-effect levels:
- `readonly`: Observational (e.g. `read_file`, `git_status`, `db_query`). Local eligible calls may use a bounded exact cache; live Gateway calls bypass it.
- `write`: Mutates state (e.g. `write_file`, `http_post`, `db_execute`). Requires an operator grant; side-effecting calls with idempotency keys are rejected until idempotency is implemented.
- `destructive`: Irreversible state alterations (e.g. `delete_file`, `db_drop_table`). Requires an operator grant; caller approval fields do not grant authority.
