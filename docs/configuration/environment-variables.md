# Configuration Reference: Environment Variables

- **Document Path**: `docs/configuration/environment-variables.md`
- **Governing Standard**: [`CLAUDE.md`](../../CLAUDE.md) §5 (Configuration Documentation)

---

## Environment Variables

| Variable | Default Value | Description | Affected Components |
|---|---|---|---|
| `NEXUS_DB_PATH` | `./nexus_state.db` | Filesystem path to SQLite state database file. | `nexus-store`, `mcp-gateway`, `nexus-cli`, `nexus-proxy` |
| `NEXUS_PROXY_HOST` | `127.0.0.1` | Local IP address for HTTP proxy binding. | `nexus-proxy` |
| `NEXUS_PROXY_PORT` | `11435` | Local TCP port for proxy service. | `nexus-proxy`, `nexus-cli` |
| `NEXUS_OLLAMA_URL` | `http://127.0.0.1:11434` | Target upstream Ollama service address. | `nexus-proxy` |
| `NEXUS_MOCK_OLLAMA`| `0` | If set to `1`, proxy enables deterministic mock Ollama engine. | `nexus-proxy`, `baseline-runner` |
| `NEXUS_AIRLOCK_THRESHOLD` | `250` | Token count above which tool outputs are intercepted into SQLite. | `nexus-airlock`, `nexus-proxy` |
| `NEXUS_WORKING_MEMORY_BUDGET` | `2048` | Word/token budget ceiling for active Working Memory packing. | `nexus-packer`, `nexus-proxy` |
| `NEXUS_RATE_LIMIT_PER_MINUTE` | `60` | Maximum requests per minute per server/tool bucket. | `mcp-gateway` |
| `NEXUS_REDACT_SECRETS` | `true` | Enables automatic credential and secret scrubbing in tool calls. | `mcp-gateway` |
