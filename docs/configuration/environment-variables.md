# Configuration Reference: Environment Variables

- **Document Path**: `docs/configuration/environment-variables.md`
- **Governing Standard**: [`CLAUDE.md`](../../CLAUDE.md) §5 (Configuration Documentation)

---

## Environment Variables (read by code today)

| Variable | Default | Component | Behaviour |
|---|---|---|---|
| `NEXUS_DB_PATH` | `./nexus_state.db` | `nexus-store`, `nexus-proxy`, `mcp-gateway`, `nexus-cli` | SQLite state file path. Also accepted as `--db-path`. |
| `NEXUS_PROXY_HOST` | `127.0.0.1` | `nexus-proxy` | Bind address. Loopback by default (`--host` overrides). |
| `NEXUS_PROXY_PORT` | `11435` | `nexus-proxy` | Listener port (`--port` overrides). |
| `NEXUS_OLLAMA_URL` | `http://127.0.0.1:11434` | `nexus-proxy` | Upstream Ollama base URL (`--ollama-url` overrides). |
| `NEXUS_MOCK_OLLAMA` | `false` | `nexus-proxy` | Enables the deterministic mock upstream. Accepts `1/0/true/false`; `--mock-ollama[=true|false]` overrides. |
| `NEXUS_TOKEN_BUDGET` | `2048` | `nexus-proxy` | Prompt packing token budget (`--token-budget`). |
| `NEXUS_AIRLOCK_THRESHOLD` | `250` | `nexus-proxy`, `nexus-airlock` | Token count above which tool output is intercepted (`--airlock-threshold`). Interception is strictly `> threshold`. |
| `NEXUS_TOP_K_TOOLS` | `5` | `nexus-proxy` | Maximum ToolCards routed per turn (`--top-k-tools`). |
| `NEXUS_PROXY_URL` | `http://127.0.0.1:11435` | `nexus-cli` | Proxy base URL used by `nexus-cli status` and remote commands. |
| `NEXUS_ALLOWED_SERVERS` | *(unset)* | `mcp-gateway`, `nexus-cli` | Comma-separated allow-list of MCP server names. `MCP_ALLOWED_SERVERS` is accepted as a fallback. |
| `NEXUS_E2E_SCRATCH` | `<repo>/scratch/e2e_runs` | `tests/e2e` | Root directory for E2E scratch databases, fixtures, and logs. |
| `RUST_LOG` | *(unset)* | `nexus-proxy` | Standard tracing filter (`info`, `debug`, …). |

## Reserved / planned variables

These names are documented in design material but are **not read by the
current code**. Setting them has no effect; do not rely on them for behaviour.

| Variable | Intended purpose |
|---|---|
| `NEXUS_WORKING_MEMORY_BUDGET` | Per-session working-memory word budget (today configured in `PackerConfig`). |
| `NEXUS_RATE_LIMIT_PER_MINUTE` | Gateway-wide rate limit (today configured per-request in the MCP gateway API). |
| `NEXUS_REDACT_SECRETS` | Toggle for the gateway redactor (today always on). |

## Precedence

```text
command-line flag  >  environment variable  >  built-in default
```

The wrapper scripts (`scripts/run-proxy.sh`, `scripts/setup-dev.sh`) translate
`NEXUS_*` variables into explicit flags, so both invocation styles behave
identically.