# Command Reference: `nexus-proxy`

- **Command Path**: `target/debug/nexus-proxy` or `target/release/nexus-proxy`
- **Governing Standard**: [`CLAUDE.md`](../../CLAUDE.md) §5 (Command Documentation)

---

## Synopsis

```bash
nexus-proxy [options]
```

## Description

High-performance Rust Axum reverse proxy connecting frontends and client tools to upstream Ollama with Data Airlock, hybrid tool routing, caching, and verifier enforcement.

## Options

- `--host <ip>`: Local interface address to bind to (default: `127.0.0.1`).
- `--port <u16>`: TCP port to listen on (default: `11435`).
- `--ollama-url <url>`: Target upstream Ollama service URL (default: `http://127.0.0.1:11434`).
- `--db-path <path>`: SQLite database file (default: `./nexus_state.db`).
- `--token-budget <usize>`: Active Working Memory token budget (default: `2048`).
- `--airlock-threshold <usize>`: Token threshold for tool output interception (default: `250`).
- `--top-k-tools <usize>`: Number of ToolCards injected per turn (default: `5`).
- `--mock-ollama[=true|false]`: Enables the deterministic mock Ollama engine for headless testing without a GPU. A bare `--mock-ollama` means `true`.

Each option maps to an environment variable (flags win):

| Flag | Environment variable |
|---|---|
| `--host` | `NEXUS_PROXY_HOST` |
| `--port` | `NEXUS_PROXY_PORT` |
| `--ollama-url` | `NEXUS_OLLAMA_URL` |
| `--db-path` | `NEXUS_DB_PATH` |
| `--token-budget` | `NEXUS_TOKEN_BUDGET` |
| `--airlock-threshold` | `NEXUS_AIRLOCK_THRESHOLD` |
| `--top-k-tools` | `NEXUS_TOP_K_TOOLS` |
| `--mock-ollama` | `NEXUS_MOCK_OLLAMA` (`1/0/true/false`) |

## Examples

```bash
# Mock mode, ephemeral database
nexus-proxy --mock-ollama --db-path /tmp/nexus.db

# Real Ollama on another host, exposed to a container network
NEXUS_PROXY_HOST=0.0.0.0 NEXUS_OLLAMA_URL=http://ollama:11434 \
  nexus-proxy --db-path /data/nexus_state.db

# Confirm configuration
curl -s localhost:11435/health
```

## HTTP surface

| Method | Path | Purpose |
|---|---|---|
| GET | `/health` | Liveness (`{"status":"ok","service":"nexus-proxy"}`) |
| GET | `/nexus/state/summary` | Row counts for the five core tables |
| POST | `/nexus/airlock/ingest` | Archive a payload; returns Concept Map when intercepted |
| POST | `/nexus/tools/execute` | Run a tool through verifier → cache → airlock |
| POST | `/nexus/workflows/execute` | Declarative multi-step workflow with pause semantics |
| POST | `/api/chat` | Ollama chat (`stream=true` yields NDJSON) |
| POST | `/v1/chat/completions` | OpenAI chat (`stream=true` yields SSE + `[DONE]`) |
| POST | `/api/embed` | Deterministic 64-dim embeddings; forwards upstream when available |
| GET | `/api/tags` | Model catalogue (upstream passthrough or local defaults) |

Errors are structured JSON (`{"error": "...", "status": <code>}`) and never
include stack backtraces.
