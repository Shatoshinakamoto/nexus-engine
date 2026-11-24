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
| GET | `/health` | Liveness (`{"status":"ok","service":"nexus-proxy","version":"<crate version>","api_version":1,"build":"<NEXUS_BUILD_COMMIT or unknown>"}`; SIGTERM or Ctrl-C stops it gracefully (in-flight requests finish, exit 0)) |
| GET | `/nexus/state/summary` | Row counts for the five core tables |
| POST | `/nexus/airlock/ingest` | Archive a payload; returns Concept Map when intercepted |
| POST | `/nexus/tools/execute` | Run a tool through verifier → cache → airlock |
| POST | `/nexus/workflows/execute` | Declarative multi-step workflow with pause semantics |
| POST | `/api/chat` | Ollama chat (`stream=true` yields NDJSON) |
| POST | `/v1/chat/completions` | OpenAI-shaped chat: a labeled synthetic fixture in mock mode (`stream=true` yields SSE + `[DONE]`); in live mode forwarded to `<ollama-url>/v1/chat/completions`, HTTP 502 on upstream failure |
| POST | `/api/embed` | Forwards live embeddings or returns 502; mock mode returns labeled 64-dim feature hashes |
| GET | `/api/tags` | Live upstream catalogue or 502; labeled fixture in mock mode |

Mock catalogs carry `nexus_execution_mode: "mock"`. Live `/api/tags` requires an upstream JSON object with an array-valued `models` field; this is not proof of accurate model metadata.

Mock embeddings carry `nexus_execution_mode: "mock"` and `nexus_embedding_kind: "deterministic-feature-hash-64"`; they must not be mixed with live indexes. Live `/api/embed` validates vector count and shape, but does not establish model identity or vector quality.

Mock `/api/chat` responses carry `x-nexus-execution-mode: mock` and `nexus_execution_mode: "mock"` in JSON and NDJSON events. Mock OpenAI responses carry the same header and JSON/SSE field. Use `/api/chat` for live upstream Ollama chat. The separate native runtime has its own endpoints.

Errors are structured JSON (`{"error": "...", "status": <code>}`) and never
include stack backtraces.

### Tool output archival failures

If Airlock cannot archive an intercepted tool result, the local pipeline returns
`success: false` (HTTP 200), the live Gateway tool route returns HTTP 500, and a
workflow stops at the failed step. The tool has already executed and may have
caused a side effect; reconcile it before retrying. The proxy does not provide a
durable unknown-outcome record or automatic reconciliation. Direct Airlock
ingestion returns a sanitized HTTP 500 if archival fails.
