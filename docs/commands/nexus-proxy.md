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
- `--runtime-url <url>` (**added 2026-11-30**): optional second upstream, the native NEXUS runtime (for example `http://127.0.0.1:11436`). Chat, generate and `/api/show` requests for a model the runtime lists in its `/api/tags` go to the runtime; every other model still goes to `--ollama-url`, and so do all requests to `/api/embed`. `/api/ps` asks both. `/api/tags` then lists both (runtime models first, each marked `"nexus_upstream": "runtime"` or `"ollama"`), and still lists the runtime's models when Ollama is down. Same checks as `--ollama-url`: HTTP(S), no credentials, query or fragment, loopback unless `NEXUS_ALLOW_REMOTE_OLLAMA=1` (then other computers over https; since 2026-12-26 plain http needs the value `plain-http`). The runtime's catalog is cached 5 s, read with a 3 s timeout, at most 4 MiB and 2,048 names. Unset (the default) keeps the single-upstream behaviour exactly. NEXUS Desktop sets it whenever the runtime service is enabled.
- `--db-path <path>`: SQLite database file (default: `./nexus_state.db`).
- `--token-budget <usize>`: Active Working Memory token budget (default: `2048`).
- `--airlock-threshold <usize>`: Token threshold for tool output interception (default: `250`).
- `--top-k-tools <usize>`: Number of ToolCards injected per turn (default: `5`).
- `--mock-ollama[=true|false]`: Enables the deterministic mock Ollama engine for headless testing without a GPU. A bare `--mock-ollama` means `true`.
- `--profile p2p-ai`: P2P-AI node backend profile (token required, node routes only, fresh session per request, limits); see [`features/p2p-ai-profile.md`](../features/p2p-ai-profile.md). Off by default.
- `--p2p-token-file <path>`: file with the profile's bearer token (at least 32 bytes; a regular file, not a link). Required with `--profile p2p-ai`. **Never pass the token itself on the command line.**
- `--p2p-max-body-bytes <u64>` (default 4194304, 1024 to 67108864), `--p2p-max-tokens <u64>` (default 4096, 1 to 131072), `--p2p-max-concurrent <u64>` (default 8, 1 to 256): the profile's limits.
- `--router9`: serve the experimental 9router endpoint under `/r9` ([page](../features/router9.md)). Off by default. It reads `~/.nexus/router9.json`, or the file in `NEXUS_ROUTER9_CONFIG`; a bad file keeps the endpoint off. NEXUS Desktop adds it when **Settings › Services › NEXUS Proxy › 9router endpoint** is on. **Security:** every program on this computer can use the endpoint, and through it the providers set up there, unless `NEXUS_ROUTER9_KEY` is set.

**Changed 2026-11-24:** `--host` must be a loopback address (`127.0.0.1`, `::1`, `localhost`) unless `--profile p2p-ai` is on with a token file; anything else stops the proxy at start (NIST SC-7). Before, any address was accepted without authentication.

Each option maps to an environment variable (flags win):

| Flag | Environment variable |
|---|---|
| `--host` | `NEXUS_PROXY_HOST` |
| `--port` | `NEXUS_PROXY_PORT` |
| `--ollama-url` | `NEXUS_OLLAMA_URL` |
| `--runtime-url` | `NEXUS_RUNTIME_URL` (empty means unset) |
| `--db-path` | `NEXUS_DB_PATH` |
| `--token-budget` | `NEXUS_TOKEN_BUDGET` |
| `--airlock-threshold` | `NEXUS_AIRLOCK_THRESHOLD` |
| `--top-k-tools` | `NEXUS_TOP_K_TOOLS` |
| `--mock-ollama` | `NEXUS_MOCK_OLLAMA` (`1/0/true/false`) |
| `--profile` | `NEXUS_PROFILE` |
| `--p2p-token-file` | `NEXUS_P2P_TOKEN_FILE` |
| `--p2p-max-body-bytes` | `NEXUS_P2P_MAX_BODY_BYTES` |
| `--p2p-max-tokens` | `NEXUS_P2P_MAX_TOKENS` |
| `--p2p-max-concurrent` | `NEXUS_P2P_MAX_CONCURRENT` |
| `--registered-engines` (JSON list of other engines, [description](../features/nexus-proxy.md#registered-multi-engine-upstreams-alr-2)) | `NEXUS_REGISTERED_ENGINES`. **Security:** an entry with a `token` is accepted only in the variable; on the command line it stops the start, because every user of the computer can read command lines (CWE-214) |
| `--router9` | `NEXUS_ROUTER9` (`1` = on; the option or the variable is enough) |

Also read: `NEXUS_UPSTREAM_TIMEOUT_SECS` (whole-request timeout towards the upstream in seconds, or with a unit such as `5min`; 1 s to 3600 s, default 30; raise it for a slow CPU runtime, because the proxy packs several hundred tokens around each prompt; an invalid value stops the start. Since 2026-12-07 (LC-59) it applies to non-streamed requests only: a streamed chat has a 4 h cap, its first response bytes must arrive within 300 s, and then each chunk within 300 s), `NEXUS_FS_ROOT` (process-wide folder of the built-in file tools), `NEXUS_FS_ALLOWED_PARENTS` (folders under which `POST /nexus/sessions/fs-root` may set a per-session folder; unset means the route refuses).

## Examples

```bash
# Mock mode, ephemeral database
nexus-proxy --mock-ollama --db-path /tmp/nexus.db

# Ollama and the native NEXUS runtime on this computer (start the runtime with: nexus-runtime serve --models-dir ~/models)
nexus-proxy --ollama-url http://127.0.0.1:11434 --runtime-url http://127.0.0.1:11436

# In a container, with Ollama in the container beside it: only with the P2P-AI profile and its token. "plain-http" allows
# unencrypted chats; use it only for a network that nobody else can read, such as the one between two containers.
NEXUS_PROXY_HOST=0.0.0.0 NEXUS_OLLAMA_URL=http://ollama:11434 NEXUS_ALLOW_REMOTE_OLLAMA=plain-http \
  nexus-proxy --db-path /data/nexus_state.db --profile p2p-ai --p2p-token-file /run/secrets/nexus-p2p-token

# Ollama on another computer, over https
NEXUS_ALLOW_REMOTE_OLLAMA=1 nexus-proxy --ollama-url https://ollama.example.org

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
| POST | `/v1/chat/completions` | OpenAI-shaped chat: a labeled synthetic fixture in mock mode (`stream=true` yields SSE + `[DONE]`); in live mode forwarded to `/v1/chat/completions` of the upstream that has the model (runtime, registered engine, else Ollama), HTTP 502 on upstream failure |
| POST | `/api/embed` | Forwards live embeddings of Ollama (never of the runtime) or returns 502; mock mode returns labeled 64-dim feature hashes |
| GET | `/api/ps` | The models that the runtime and Ollama have in memory, each with `nexus_upstream`; a service that does not answer is named in `nexus_unavailable`, 502 when none answers; an empty labeled list in mock mode |
| GET | `/api/tags` | Live catalogue of all upstreams, or 502 when none has one; labeled fixture in mock mode |

Mock catalogs carry `nexus_execution_mode: "mock"`. Live `/api/tags` requires an upstream JSON object with an array-valued `models` field; this is not proof of accurate model metadata.

Mock embeddings carry `nexus_execution_mode: "mock"` and `nexus_embedding_kind: "deterministic-feature-hash-64"`; they must not be mixed with live indexes. Live `/api/embed` validates vector count and shape, but does not establish model identity or vector quality.

Mock `/api/chat` responses carry `x-nexus-execution-mode: mock` and `nexus_execution_mode: "mock"` in JSON and NDJSON events. Mock OpenAI responses carry the same header and JSON/SSE field. In live mode the header says `live`, and `x-nexus-upstream` names the upstream that got the request. The separate native runtime has its own endpoints.

Errors are structured JSON (`{"error": "...", "status": <code>}`) and never
include stack backtraces.

### Tool output archival failures

If Airlock cannot archive an intercepted tool result, the local pipeline returns
`success: false` (HTTP 200), the live Gateway tool route returns HTTP 500, and a
workflow stops at the failed step. The tool has already executed and may have
caused a side effect; reconcile it before retrying. The proxy does not provide a
durable unknown-outcome record or automatic reconciliation. Direct Airlock
ingestion returns a sanitized HTTP 500 if archival fails.
