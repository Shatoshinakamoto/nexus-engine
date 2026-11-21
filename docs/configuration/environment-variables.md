# Configuration Reference: Environment Variables

This page documents environment variables read by the Rust proxy and its launchers.
Gateway security settings are constructor options, not process environment variables; see
[the MCP server configuration guide](./mcp-servers.md).

## Proxy environment variables

| Variable | Default | Description |
|---|---|---|
| `NEXUS_PROXY_HOST` | `127.0.0.1` | Address the proxy binds to. Keep loopback for local use. |
| `NEXUS_PROXY_PORT` | `11435` | TCP port for the proxy. |
| `NEXUS_OLLAMA_URL` | `http://127.0.0.1:11434` | Upstream Ollama base URL. In Compose's Ollama profile, the service URL is `http://ollama:11434`. |
| `NEXUS_DB_PATH` | `./nexus_state.db` | SQLite state database path. |
| `NEXUS_FS_ROOT` | unset (host filesystem reads disabled) | Root for the mock-only local read/list adapter; also requires `NEXUS_MOCK_TOOLS=1`. Canonical checks are not a race-safe OS isolation boundary. |
| `NEXUS_MOCK_OLLAMA` | `0` (native) / `1` (Compose default) | Enables deterministic mock responses. Accepts `1/0`, `true/false`, `yes/no`, or `on/off`. Invalid values cause startup to fail. |
| `NEXUS_MOCK_TOOLS` | unset | Opts in to deterministic local mock tool adapters with `1` or `true`; independent of mock Ollama mode. Do not use their responses as proof of live tool behavior. |
| `NEXUS_TOKEN_BUDGET` | `2048` | Active prompt/working-memory token budget. |
| `NEXUS_AIRLOCK_THRESHOLD` | `250` | Tool output threshold above which the Airlock archives the payload. |
| `NEXUS_TOP_K_TOOLS` | `5` | Maximum number of ToolCards routed per turn. |

Command-line flags take precedence over the corresponding host, port, upstream URL,
and database-path environment defaults. The launcher `scripts/run-proxy.sh` translates
these environment variables into explicit command-line flags.

## MCP Gateway security options

The MCP Gateway currently receives its security settings through the
`GatewaySecurityOptions` constructor argument, not through environment variables:

- `allowedServers` and `allowedTools` configure server/tool allow-lists.
- `rateLimitPerMinute` configures per-server/tool throttling.
- `redactSecrets` enables or disables secret scrubbing (enabled by default).

Do not assume variables such as `NEXUS_RATE_LIMIT_PER_MINUTE` or
`NEXUS_REDACT_SECRETS` are active. They are not wired as process environment
variables in this version.
