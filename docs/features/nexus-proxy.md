# Feature Specification: Ollama HTTP/SSE Reverse Proxy & Verifier (`crates/nexus-proxy`)

- **Document Path**: `docs/features/nexus-proxy.md`
- **Feature ID**: `F-04`, `F-13`, `F-14`, `F-15`; planned extension `F-24` (live Ollama parity, vision and telemetry)
- **Governing Standard**: [`CLAUDE.md`](../../CLAUDE.md) §5 (Feature Specification)

---

## 1. Overview

`crates/nexus-proxy` is a Rust HTTP server listening by default on `127.0.0.1:11435`. In live mode both `/api/chat` and `/v1/chat/completions` forward packed prompts (including multimodal Vision Airlock deduplication) to the upstream that has the model: the native runtime when `--runtime-url` is set and it lists the model, then a registered engine, else Ollama (`--ollama-url`). They fail closed with HTTP 502 on upstream failure/malformed responses. Explicit mock mode returns labeled synthetic responses instead. `/api/embed` and `/api/ps` go to Ollama only, also when a runtime is configured. `/api/embed` returns HTTP 502 for upstream failures or malformed embeddings; deterministic feature-hash vectors are returned only in explicitly labeled mock mode. `/api/tags` answers HTTP 502 when no upstream has a catalog, instead of inventing one. See the [deep source audit](../reports/20261120-deep-source-followup.md) before deploying or interpreting results. The separate native runtime has its own distinct endpoints.

It serves as the active execution gateway for Track 1, embedding:
1. **Deterministic Mock Ollama Mode (`--mock-ollama`)** for headless CI/CD and VM testing.
2. **Lazy Schema Expansion**: Mounts full MCP JSON schemas only when `NEED_CAPABILITY: <tag>` is detected.
3. **Tool Call Cache**: Caches eligible readonly domain and live Gateway calls (excluding virtual tools, explicit mock outputs, simulated failures, and `ttl <= 0`) by session ID, tool, canonical arguments, and caller-provided version. Bounded to 1,024 entries and at most 60 seconds; session IDs and versions are caller-controlled, not authenticated isolation or authoritative freshness.
4. **Failure Memory**: Blocks repeated broken calls with identical arguments and records `Error` nodes in SQLite; inspectable and resettable via `/nexus/failures` and `/nexus/failures/clear`.
5. **Verifier**: The Rust verifier checks JSON Schema constraints (including local `#/...` `$ref`, `allOf`/`anyOf`/`oneOf`/`not`, `pattern`, `uniqueItems`), trusted operator side-effect policy, and session-scoped `task.update` provenance before dispatch. Live Gateway calls additionally undergo bounded RE2/input-schema validation in the Gateway; local/virtual tools do not. Neither is client authentication or tenant authorization; see the [Gateway validation profile](../MCP-GATEWAY.md#gateway-input-schema-validation).

---

## 2. How It Works

### Execution Pipeline

1. **Context Packing**: Intercepts chat completions, compiles Task Graph, recalls episodic memories, routes top-k ToolCards, and packs deterministic prompts.
2. **Side-Effect Safety**: Verifies calls against trusted server-side risk/grants and JSON Schema constraints; request approval fields are not trusted as operator grants.
3. **Caching & Airlock**: Reuses the answers of eligible readonly domain and Gateway calls that repeat exactly, for 60 seconds unless `readonly_cache_ttl_ms` says otherwise (at most 24 hours); a call that may change something removes all stored answers when it starts and when it ends, and the answer of a readonly call that overlaps with it is not stored. Artifact availability and lifetime are checked again on every use. Airlock archives oversized tool and `role="tool"` chat outputs above its threshold. If archival fails, tool execution returns a sanitized failure instead of raw output; the tool has already run, so an effect may have occurred and must be reconciled before retry.

### HTTP Endpoints

| Endpoint | Method | Purpose |
|---|---|---|
| `/health` | `GET` | Service liveness health check (`{"status":"ok","service":"nexus-proxy","version":"<crate version>","api_version":1,"build":"<Git commit or unknown>"}`; SIGTERM or Ctrl-C stops it gracefully (in-flight requests finish, exit 0)) |
| `/api/chat` | `POST` | Primary Ollama chat streaming/non-streaming endpoint (a request without `stream` is streamed, as with Ollama; since 2026-12-26) with Context Packer, Vision Airlock dedup (1-hour default TTL, deferred on live streams until stream completion), and `x-nexus-*` telemetry headers |
| `/api/generate` | `POST` | Ollama single-prompt compatibility endpoint wrapped with full NEXUS Context Packer sections and `x-nexus-*` telemetry headers. Without a `prompt` (`LC-43`, 2026-12-07) it only loads the model, as Ollama does: just the model name (at most 256 characters, no control characters) goes to the model's upstream, the wait is capped at 900 s, and the answer is `{"model", "done": true, "done_reason": "load", "load_ms"}`. The desktop sends this when Chat opens (`modelWarm` action) |
| `/v1/chat/completions` | `POST` | Live OpenAI-compatible forwarding (to `/v1/chat/completions` of the upstream that has the model, fail-closed HTTP 502 on upstream failure) and labeled mock mode, with multimodal Vision Airlock dedup & `x-nexus-*` headers |
| `/v1/models` | `GET` | OpenAI model catalog: the models of the runtime, of the registered engines and of Ollama (its `/v1/models`, or `/api/tags` for an older Ollama), or labeled mock fixtures |
| `/api/embed` | `POST` | Live embedding proxy to Ollama only (`{ollama_url}/api/embed`); labeled deterministic vectors in mock mode only. For an embedding model of the runtime, ask the runtime itself (port 11436, `/api/embed` or `/v1/embeddings`; the proxy has no `/v1/embeddings`) |
| `/api/tags` | `GET` | Live model catalogue: Ollama's, together with the models of the runtime and of the registered engines when there are any; labeled fixture in mock mode only |
| `/api/show` | `POST` | Ollama model metadata inspection proxy (live forwarding to the upstream that has the model, or labeled mock fixture) |
| `/api/ps` | `GET` | Loaded models of the runtime and of Ollama in one list (each with `nexus_upstream`; a service that does not answer is named in `nexus_unavailable`), or a labeled mock fixture |
| `/nexus/airlock/ingest` | `POST` | Ingests raw tool outputs into Data Airlock |
| `/nexus/airlock/query` | `POST` | Executes bounded structural extraction (`lines:`, `jsonpath:`, `section:`, `regex:`) against archived Airlock artifacts; since 2026-12-07 also `head:N`, `tail:N`, `bbox:L1,C1,L2,C2` (char columns) and byte spans `bytes:S-E` / `<COPY_SPAN S E>` (max 1 MiB) |
| `/nexus/artifacts` | `GET` | Lists lightweight Airlock artifact metadata rows without loading heavy BLOBs |
| `/v1/nexus/artifacts/{id}/slice` (also `/nexus/artifacts/{id}/slice`) | `GET` | Fourth mode `CAP-541`: `?q=<query>` runs one of the queries above against an archived artifact and returns the slice with a `#L..`/`#B..` pointer; id <= 128 and query <= 2 KiB (CWE-400); 400 on bad ranges, 404 on unknown ids |
| `/v1/nexus/airlock/ingest` | `POST` | Fourth mode `CAP-556` (2026-12-07): the raw body (any bytes, 16 MiB cap, no JSON wrapper) is archived losslessly even when small; returns `artifact_id`, `sha256` of the body, sniffed `headers` (`mime:`, `dimensions:`), `kind`, `concept_map` and its token count, `slice_url`. Query: `source` (label, 1..64 of `[A-Za-z0-9_.:-]`, default `ingest`), `ttl_ms` (1 ms..31 days). 400 on empty body or bad query, 413 above 16 MiB. |
| `/v1/nexus/context/pack` | `POST` | Fourth mode `CAP-555` (2026-12-07): runs the deterministic 6-section context packer without calling a model. Body: `session_id` (1..128 of `[A-Za-z0-9_.:-]`), `query`, `turns` (≤64 of `{role: user|assistant|tool|system, content ≤32 KiB}`), optional `system_instructions`, `word_budget` (16..4096), `token_budget` (64..8192), `top_k_tools` (1..32). Returns `sections[6]`, `full_prompt`, `prefix_hash` (SHA-256 of sections 1-3), `tool_card_ids`, `kept_turns`, `tokens` (per-section estimates and the enforced budget). 256 KiB body cap; 400 on invalid fields. |
| `/nexus/tools` | `GET` | Lists all registered `ToolCard` entries from SQLite |
| `/nexus/tools/route` | `GET` | Runs hybrid BM25 + semantic `ToolCard` routing (`?q=...&top_k=...`) |
| `/nexus/tools/execute` | `POST` | Verifier-gated tool execution pipeline; local archival failures return `success: false`, Gateway archival failures return HTTP 500 |
| `/nexus/workflows/execute`| `POST` | Declarative multi-step workflow execution |
| `/v1/nexus/engines` | `GET` | Redacted summary of operator-registered external engines (`ALR-2`: label, URL, models, `has_token`; tokens never returned) |
| `/v1/nexus/mcp/approvals` | `GET` | Lists the calls that the [approval gate](mcp-nx.md#10-approval-gate-for-tools-that-write-nexus_mcp_nx_exec1) holds (`NTI-103`). Only with `NEXUS_MCP_NX_EXEC=1` and only for the holder of `NEXUS_MCP_NX_APPROVER_TOKEN` (fail closed) |
| `/v1/nexus/mcp/approvals/decide` | `POST` | Declines one held call or lets it run once (`NTI-103`), under the same conditions; the answer never holds the signed card |
| `/v1/nexus/browser-agent/run` | `POST` | An agent asks for a browser run (`NTI-110`, off unless `NEXUS_BROWSER_AGENT=1`: 404 `browser_agent_off`). Body: exactly `task` (1 to 4,000 characters) and `start_url` (`http(s)`, a host name, no password); approval words are refused by name (400 `approval_argument_refused`). Answers 202 `approval_required` with the request's `id`; nothing starts. 503 `no_desktop` when no desktop shell shares an approver token, 429 `too_many` when 4 requests wait. See [browser-agent.md](browser-agent.md#agents-that-ask-for-a-run-nti-110) |
| `/v1/nexus/browser-agent/runs/:id` | `GET` | State of one request (`waiting`, `running`, `done`, `failed`, `stopped`, `declined`, `expired`) and, when it ended, the answer and three counts; `?wait=0..90` holds the call open until it ended. 404 for an unknown or old id |
| `/v1/nexus/browser-agent/requests` | `GET` | Shell only (`NEXUS_MCP_NX_APPROVER_TOKEN`): the requests that wait for the person |
| `/v1/nexus/browser-agent/requests/update` | `POST` | Shell only: `{id, state}` with `running`, `declined`, `done`, `failed` or `stopped`, and for an ended run its answer and counts; a request moves in one direction only (409 otherwise), so one yes is one run |
| `/nexus/memories` | `GET` / `POST` | Lists session/global episodic memories (`GET`) or inserts/updates an episodic memory record (`POST`) |
| `/nexus/memories/delete` | `POST` | Deletes an episodic memory record by `id` (and optional `session_id` scope) |
| `/nexus/failures` | `GET` | Lists active Failure Memory loop blocks (optionally filtered by `session_id`) |
| `/nexus/failures/clear` | `POST` | Clears Failure Memory loop blocks (all or scoped by `session_id`) |
| `/nexus/state/summary` | `GET` | SQLite table counts summary |
| `/nexus/state/details` | `GET` | SQLite table counts, page/WAL statistics, active sessions, and recent artifacts |
| `/nexus/shutdown` | `POST` | Graceful stop for a supervisor: in-flight requests finish, then the process exits (202). Management token and local Origin required; loopback bind |
| `/nexus/state/prune` | `POST` | Atomically prunes expired Airlock artifacts (bounded `now_ms <= now + 60s`, clearing dependent foreign keys safely) and runs a passive WAL checkpoint |
| `/nexus/graph` | `GET` | Returns the Task State Graph nodes and edges for a session (`?session_id=...`) |
| `/nexus/packer/preview` | `POST` | Read-only Context Packer X-Ray dry-run returning all 6 prompt sections, SHA-256 `prefix_hash`, and token savings |
| `/nexus/config` | `GET` / `POST` | Inspects startup settings and inspects/updates live-mutable Track 1 middleware tuning parameters (`token_budget`, `airlock_threshold`, `top_k_tools`, `working_memory_max_words`, `episodic_recall_budget_tokens`, `system_instructions_override`, caching, loop guard, verification, active mode & Low–Ultra tier). Since 2026-11-24 a `POST` is all or nothing (one invalid field and nothing changes, HTTP 400) and the result is stored in the state database's `settings` table under `proxy.tuning`, so it survives a restart; the reply has `"persisted": true`. At start the stored copy is checked against the same ranges; a copy that fails is ignored with a log line and the startup values are used |
| `/nexus/config/reset` | `POST` | Resets live-mutable Track 1 middleware tuning parameters back to startup/default values and removes the stored copy |
| `/nexus/offline` | `GET` / `POST` | The proxy's offline switch (`UNX-SEC-13`, same field names as the runtime's `OfflinePolicyState`): `GET` reports `{offline_mode, allow_lan_p2p, blocked_outbound_attempts}`; `POST` takes exactly `{offline_mode, allow_lan_p2p}`. With `offline_mode` on, every outbound connection the proxy can make - the upstream Ollama dialect routes, the OpenAI bridge, `/api/embed`, `/api/pull`, the MCP Gateway calls - is refused before the request is built unless the target is loopback (`localhost`, `127.0.0.0/8`, `::1`; lookalike domains are never loopback), each refusal answers HTTP 503 with a host-only message and increments the counter, and MCP gateway discovery is skipped at startup `POST` refuses any other field with 422, so a misspelt field cannot look like a saved change. |
| `/nexus/events` | `GET` | Live events as Server-Sent Events (`text/event-stream`, keep-alive every 15 s). Event names: `tool.executed` (`session_id`, `tool`, `cache_hit`, `artifact_id`), `airlock.captured` (`session_id`, `source` = `tool`/`chat`/`ingest`, `artifact_id`), `failure.recorded` (`session_id`, `tool`), `tokens.recorded` (`session_id`, `model`, `original_tokens`, `packed_tokens`, `tokens_saved`), `offline.policy_changed` (`offline_mode`, `allow_lan_p2p`), `offline.blocked` (`reason`, `blocked_outbound_attempts`), and `lagged` (`skipped`) when a slow viewer missed events. Each frame's data is `{seq, at_ms, kind, data}`. `?session_id=` sends only that session's events. At most 8 viewers at once (the 9th gets HTTP 503); streams end when the proxy shuts down |
| `/nexus/sessions/fs-root` | `GET` / `POST` | Per-session folder of the built-in file tools (backend idea 58): `POST {"session_id","root"}` sets it (no restart), `root: null` removes it, `GET ?session_id=` shows it and whether the feature is on. Off unless the operator sets `NEXUS_FS_ALLOWED_PARENTS` (OS path list); the folder must be an existing directory inside one of those parents after links are resolved. The session's folder wins over `NEXUS_FS_ROOT`. At most 256 sessions; in memory only. `filesystem:read_file` now also refuses files over 1 MiB |
| `/nexus/p2p/profile`, `/api/version`, `/api/pull` | `GET`, `GET`, `POST` | P2P-AI profile handshake, Ollama version and model pull; see [`p2p-ai-profile.md`](./p2p-ai-profile.md). With the profile off, `/nexus/p2p/profile` and `/api/pull` answer 404 |
| `/nexus/metrics/tokens` | `GET` | Token totals since the proxy started: `totals` and `by_model` (each `{turns, original_tokens, packed_tokens, tokens_saved, last_at_ms}`), `sessions_tracked`, and with `?session_id=` that session's totals (`null` when unknown). Packer previews are not counted. Session ids are never listed |

---

### Mid-prompt injection (MPI-11, 2026-12-01)

A streamed `/api/chat` with `"nexus_inject": true` stays open for added user turns:
`POST /api/nexus/sessions/{id}/inject` (alias `/v1/nexus/sessions/{id}/inject`, body `{"content", "as"}`). Models the
NEXUS runtime serves get `native` injection (relayed to the runtime, whose id the proxy keeps private); every other
upstream gets `restart` (the proxy drops the upstream stream, appends the partial answer and the user turn, and
re-prompts into the same client response), labelled in `x-nexus-inject-mode`, the first line, `nexus_injected`
lines and the final line. Mock mode refuses the flag. Details and security controls:
[`mid-prompt-injection.md`](mid-prompt-injection.md).

MPX-4 (2026-12-02): the body also takes `when` (`now` | `after_answer`), `as: "context"` and `extend_tokens`
(0..=8192). Native streams forward them to the runtime. On `restart` streams a follow-up waits until Ollama's answer
ends with `done_reason: "stop"`, then goes upstream as a second request into the same client response, marked by a
`nexus_follow_up` line and answered `{"mode": "follow_up"}` (nothing is aborted); a context update is re-prompted
as a framed user turn; `extend_tokens` raises `options.num_predict` of the next request. The final line adds
`nexus_follow_ups_applied` and `nexus_follow_ups_dropped`. See [`mid-prompt-extensions.md`](mid-prompt-extensions.md).

## 3. How It Is Secure

- **Who may call** (2026-12-26, CWE-350, CWE-352, CWE-306): every route refuses requests of web pages, and with `NEXUS_MANAGEMENT_TOKEN` set, every route but the model calls needs it. Both checks stand in front of the whole router ([page](local-request-gate.md)).
- **Loopback Binding & Local CORS**: Default binding is restricted strictly to `127.0.0.1:11435` (`CWE-668`), and `localhost_cors_middleware` allows only local UI origins while exposing `x-nexus-*` telemetry headers.
- **Side-Effect Gating**: Trusted operator policy controls write/destructive tool grants. Side-effecting calls carrying an idempotency key are rejected before execution in both local and Gateway paths: no durable idempotency is implemented. Calls without a key can still execute and retries can repeat side effects. Readonly keys do not provide idempotency. Unsafe active-subgoal deduplication has been removed.
- **Provenance Verification**: Some fact-update paths check provenance; this is not an ownership or authenticity guarantee.
- **Events and token totals carry no content** (`CWE-200`, `CWE-532`): ids, names and counts only, never prompt text, tool arguments, tool output or error text; names lose control characters and are cut to 128 characters (`CWE-117`). The hub keeps 256 events per viewer and 8 viewers at most (`CWE-400`, `CWE-770`); the ledger tracks 1,024 sessions and 256 models and drops the one updated longest ago. Like every other route, they are readable by any local process that can reach the port.
- **Stored tuning is re-checked** (`CWE-20`, NIST SI-10): the copy in the database is validated with the same ranges as a request, so a hand-edited database cannot bring in an out-of-range value; a bad copy is ignored (the log line leaves the content out, since it may hold system instructions) and the guards keep their safe startup values.
- **Owner approvals through the MCP gateway** (backend idea 11): when the gateway holds a call for approval (HTTP 202), `/nexus/tools/execute` answers `success: false`, `error: "approval_required"` and the approval id in `approval_id` (and in the summary text), without a failure-memory entry; the caller sends the same call again with `"approval_id"` (32 lowercase hex characters, checked before anything is sent; such a call is never served from or written to the cache). A held workflow step (`/nexus/workflows/execute`) pauses the run there: `status: "paused"`, `paused_at_step`, and the id in that step's result; the caller sends the remaining steps again with `approval_id` on the first of them. A gateway refusal (403) is HTTP 403. An `approval.requested` event goes to `/nexus/events`. The proxy's own approval gate (`NEXUS_MCP_NX_EXEC=1`, off by default) answers in the same form with HTTP 202, but takes its approval in the field `mcp_nx_approval`: see [mcp-nx](mcp-nx.md#10-approval-gate-for-tools-that-write-nexus_mcp_nx_exec1).
- **Bind rule (changed 2026-11-24)**: a non-loopback `--host` is refused unless the P2P-AI profile with its token is on (`CWE-668`, NIST SC-7).
- **Security status**: The presence of policy and schema checks does not establish NIST or OWASP compliance. See the [tool-path audit](../reports/20261120-tool-path-evidence-addendum.md) for cache, persistence and error-handling limitations.

---

## 4. How to Use It

```bash
# Start nexus-proxy in mock mode for development/CI testing
nexus-proxy --host 127.0.0.1 --port 11435 --mock-ollama --db-path ./nexus_state.db

# Start proxy forwarding to live upstream Ollama
nexus-proxy --host 127.0.0.1 --port 11435 --ollama-url http://127.0.0.1:11434 --db-path ./nexus_state.db

# The same, and chat with the models of the native runtime too (start it with: nexus-runtime serve --models-dir ~/models)
nexus-proxy --ollama-url http://127.0.0.1:11434 --runtime-url http://127.0.0.1:11436 --db-path ./nexus_state.db
```

---

## 5. Dependencies

- `axum`: Async Web and HTTP framework.
- `tokio`: Asynchronous runtime.
- `nexus-store`, `nexus-airlock`, `nexus-packer`: Core Track 1 crates.

---

## 6. Limitations & Known Risks

- Chat answers (`/api/chat`, `/api/generate`, `/v1/chat/completions`) also carry `x-nexus-upstream` (`ollama`, `runtime`, `registered` or `mock`: which upstream the proxy chose for the model) and `x-nexus-served-model` (the model name the proxy forwarded, at most 200 bytes, only when it is a valid header value; CWE-113). Both are exposed to the desktop window through CORS. The served model is the name the proxy routed, not a claim read back from the upstream's own reply (NSR-17).
- Explicit mock `/api/chat`, `/api/generate`, and `/v1/chat/completions` JSON and streaming events carry `nexus_execution_mode: "mock"` and an `x-nexus-execution-mode: mock` header (live mode emits `x-nexus-execution-mode: live`). Older proxy versions and unrelated mock services may not label their outputs.
- Live `/v1/chat/completions` forwarding requires the upstream that has the model to expose an OpenAI-compatible `/v1/chat/completions` route (supported by Ollama and `nexus-runtime`); unreachable upstreams, non-2xx upstream statuses, or malformed non-JSON / `choices`-less responses fail closed with HTTP `502 Bad Gateway`.
- Multimodal Vision Airlock deduplication computes SHA-256 over image payloads. An image that one request holds several times is sent once, at its last place, with a short marker at the others. Every request sends its images, because the model keeps nothing between requests (until 2026-12-26 an image of an earlier request was left out, also in a new chat). A list of hashes per session (`256` sessions x `64` hashes, bounded FIFO) only avoids storing an image twice; header metrics (`x-nexus-original-tokens`, `x-nexus-packed-tokens`, `x-nexus-tokens-saved`) use deterministic whitespace/char estimation rather than model-specific BPE counts.
- `/api/embed` does not use `--runtime-url` or the registered engines (`embed_handler` in `routes/embed.rs`). Without a running Ollama it answers HTTP 502, also when the runtime runs.
- A chat that is longer than the model's context gets a 400 with both numbers when the NEXUS runtime serves the model. NEXUS
  adds about 280 tokens of its own to a chat, so a model with a very short context (128 tokens) cannot be used here.
- Live `/api/show` returns HTTP 502 for upstream errors or invalid JSON/shapes. `/api/tags` and `/v1/models` do so only when no upstream has a catalog: while Ollama is down they still list the models of the runtime and of the registered engines. Mock catalogues carry `nexus_execution_mode: "mock"`. Catalog shape checks do not verify whether upstream model metadata is accurate.
- Mock embedding vectors are 64-dimensional feature hashes, not model embeddings. Mock responses include `nexus_execution_mode: "mock"` and `nexus_embedding_kind: "deterministic-feature-hash-64"`; never mix them with live indexes. Live upstream errors, invalid JSON and invalid embedding shapes return HTTP 502; shape validation does not prove model identity or vector quality. An empty input array returns 400.
- Events and token totals live in memory and start empty with each proxy start; events sent while no viewer is connected are not kept. The `airlock.captured` events of `/nexus/airlock/ingest` have an empty `session_id`, because that route has no session.
- Loopback is not authentication. Session IDs are not tenant isolation; use separate trusted stores until authenticated workspace scoping exists.
- Prompt packing and `memory.recall` no longer fall back to other sessions when the selected session has no matching memory. This changes prior implicit cross-session behavior; use the same session for continuity. Authorized shared-memory policy is not yet implemented.
- Virtual recall and artifact queries bypass the cache, but artifact IDs do not enforce ownership. Readonly outputs can be out of date for 60 seconds, or as long as `readonly_cache_ttl_ms` allows, when something outside the proxy changed the source (or a shorter TTL); omitted session IDs share `default-session`, and any caller can impersonate a session. Gateway side effects have no built-in idempotency. An archival failure after dispatch does not roll back an effect, create a durable unknown-outcome record, or prevent the client from retrying.
- The built-in mock calculator is not a reliable general calculator; malformed or unsupported expressions can produce successful incorrect results. The Rust proxy checks only a subset of JSON Schema; the live Gateway independently enforces its documented limited profile. Task-node upserts now reject session/type collisions, but session IDs are caller-controlled and are not authentication or tenant authorization; provenance and authenticated cache scoping remain incomplete. See the [remediation plan](../reports/20261120-comprehensive-remediation-plan.md).

---

## 7. Troubleshooting

- **Error: `Address already in use (os error 98)`**:
  - Another process is bound to port 11435. Use `--port <free_port>` to specify an alternative port.
- **403 `foreign_host_refused` or `cross_origin_refused`, 401 `management token missing or invalid`**:
  - See [who may call the local services](local-request-gate.md#7-troubleshooting).
- **Error: `Upstream Ollama unreachable`**:
  - Verify that upstream Ollama is running on the target URL or run with `--mock-ollama`.
  - For a model of the native runtime, check that the runtime runs and that the proxy has its address (`--runtime-url`). While the runtime does not answer, the proxy sends requests for its models to Ollama.

---

## 8. Test Evidence

| Check | Runs |
|---|---|
| Version on `/health`, graceful shutdown on SIGTERM (proxy and runtime) | [`2026-11-24_085734Z_proxy_1164bd8`](../../HistoryTest/runs/2026-11-24_085734Z_proxy_1164bd8/RUN.md) |
| Event stream, token totals, stored tuning across restarts, half-invalid update refused, tampered stored copy ignored, shutdown with an open viewer (60 tests in nexus-proxy and nexus-store) | [`2026-11-24_090835Z_proxy_6711dc3`](../../HistoryTest/runs/2026-11-24_090835Z_proxy_6711dc3/RUN.md) |
| Scans of that work (hidden characters, OSV, gitleaks, ignore list, archive); the first two gitleaks runs failed on a made-up gateway test token, kept with notes | [`2026-11-24_090853Z_security-scan_6711dc3`](../../HistoryTest/runs/2026-11-24_090853Z_security-scan_6711dc3/RUN.md), [`2026-11-24_091031Z_security-scan_b921479`](../../HistoryTest/runs/2026-11-24_091031Z_security-scan_b921479/RUN.md), [`2026-11-24_091155Z_security-scan_dfa975f`](../../HistoryTest/runs/2026-11-24_091155Z_security-scan_dfa975f/RUN.md), [`2026-11-24_091204Z_security-scan_dfa975f`](../../HistoryTest/runs/2026-11-24_091204Z_security-scan_dfa975f/RUN.md) |
| Approval pass-through, per-session folders, P2P-AI profile (PR 6 step 3) | [`2026-11-24_093008Z_proxy_822a5ce`](../../HistoryTest/runs/2026-11-24_093008Z_proxy_822a5ce/RUN.md) |

## 9. Complete Mounted Proxy HTTP Surface

| Method | Route | Notes |
|---|---|---|
| `GET` | `/nexus/artifacts/:id/slice` | Mounted in `crates/nexus-proxy/src/server.rs` |
| `GET` | `/v1/nexus/artifacts/:id/slice` | Mounted in `crates/nexus-proxy/src/server.rs` |
| `GET` | `/v1/nexus/artifacts/:id/exists` | Mounted in `crates/nexus-proxy/src/server.rs` |
| `GET` | `/v1/nexus/mcp/tools` | Mounted in `crates/nexus-proxy/src/server.rs` |
| `POST` | `/v1/nexus/mcp/tools/route` | Mounted in `crates/nexus-proxy/src/server.rs` |
| `POST` | `/v1/nexus/mcp/tools/pin` | Mounted in `crates/nexus-proxy/src/server.rs` |
| `POST` | `/v1/nexus/mcp/tools/pipe` | Mounted in `crates/nexus-proxy/src/server.rs` |
| `POST` | `/v1/nexus/mcp/wasi/synthesize` | Mounted in `crates/nexus-proxy/src/server.rs`; tests a proposed micro-tool and answers with the approval id and a summary, never with the signed approval card |
| `POST` | `/api/nexus/sessions/:id/inject` | Mounted in `crates/nexus-proxy/src/server.rs` |
| `POST` | `/v1/nexus/sessions/:id/inject` | Mounted in `crates/nexus-proxy/src/server.rs` |
| `POST` | `/api/nexus/sessions/:id/undo` | Mounted in `crates/nexus-proxy/src/server.rs` |
| `POST` | `/v1/nexus/sessions/:id/undo` | Mounted in `crates/nexus-proxy/src/server.rs` |
| `POST`, `GET` | `/api/nexus/sessions/:id/authors` | Adds an author or a context feed to a running stream, or lists the labels. No management token: only the program that opened the stream knows its session id (a random 128-bit secret) |
| `POST`, `GET` | `/v1/nexus/sessions/:id/authors` | The same route under `/v1` |
| `DELETE` | `/api/nexus/sessions/:id/authors/:author` | Takes back one author of that stream at once: 204, or 404 for an unknown stream or author ([mid-prompt extensions](mid-prompt-extensions.md)). No management token: only the program that opened the stream knows its session id (a random 128-bit secret) |
| `DELETE` | `/v1/nexus/sessions/:id/authors/:author` | The same route under `/v1` |
| `POST` | `/api/nexus/authors/:author/inject` | Mounted in `crates/nexus-proxy/src/server.rs` |
| `POST` | `/v1/nexus/authors/:author/inject` | Mounted in `crates/nexus-proxy/src/server.rs` |
| `POST` | `/api/nexus/sessions/:id/rewind` | Mounted in `crates/nexus-proxy/src/server.rs` |
| `POST` | `/v1/nexus/sessions/:id/rewind` | Mounted in `crates/nexus-proxy/src/server.rs` |
| `POST` | `/api/nexus/sessions/:id/branch` | Mounted in `crates/nexus-proxy/src/server.rs` |
| `POST` | `/v1/nexus/sessions/:id/branch` | Mounted in `crates/nexus-proxy/src/server.rs` |
| `POST` | `/api/nexus/sessions/:id/params` | Mounted in `crates/nexus-proxy/src/server.rs` |
| `POST` | `/v1/nexus/sessions/:id/params` | Mounted in `crates/nexus-proxy/src/server.rs` |
| `GET` | `/v1/nexus/layer/spans` | Mounted in `crates/nexus-proxy/src/server.rs` |
| `GET` | `/v1/nexus/layer/metrics` | Mounted in `crates/nexus-proxy/src/server.rs` |
| `GET` | `/v1/nexus/layer/stats` | Mounted in `crates/nexus-proxy/src/server.rs` |
| `GET` | `/v1/nexus/layer/events` | Mounted in `crates/nexus-proxy/src/server.rs` |
| `GET` | `/v1/nexus/layer/audit/verify` | Mounted in `crates/nexus-proxy/src/server.rs` |
| `GET` | `/v1/nexus/layer/savepoints` | Mounted in `crates/nexus-proxy/src/server.rs` |
| `POST` | `/v1/nexus/layer/cancel` | Stops running background calls: body `{"request_id": "..."}` with the id that the call sent as `x-nexus-request-id` together with `x-nexus-priority: background`. Answers how many were stopped (`cancelled`). Needs the management token as `Authorization: Bearer`; while `NEXUS_MANAGEMENT_TOKEN` is not set, the route always answers 401 |
| `GET` | `/v1/nexus/layer/openapi.json` | Mounted in `crates/nexus-proxy/src/server.rs` |
| `GET` | `/v1/nexus/layer/ws` | Mounted in `crates/nexus-proxy/src/server.rs` |
| `GET` | `/v1/nexus/layer/api-shape/stats` | Mounted in `crates/nexus-proxy/src/server.rs` |


### Workflow-v1 control-plane endpoints

The workflow-v1 routes keep the records of a job: tasks, leases, files, approvals, verdicts, events. No NEXUS program works on the tasks; workers are your own programs ([workflow-v1 page](workflow-v1-runtime.md)). `/nexus/workflows/execute` is separate: it runs a list of tool calls inside the proxy.

Who may call: the **operator** holds `NEXUS_MANAGEMENT_TOKEN` and may do everything. A **member** is a caller listed in `NEXUS_WORKFLOW_PRINCIPALS` whose entry allows the tenant, project and policy snapshot stored with the job. The **owner** is the member whose name is the job's `owner_id`.

| Endpoint | Method | Purpose | Access control |
|---|---|---|---|
| `/v1/nexus/workflows` | `POST` | Validate a strict workflow-v1 job contract, then atomically persist the immutable job, task DAG, and initial `job.queued` event. | Operator, or a member who names itself as `owner_id`. The tenant and owner written in the job are never taken as proof of who is calling. |
| `/v1/nexus/workflows/:job_id` | `GET` | Read the status of a job and of each task (kind, status, whether it needs an approval, digest, attempts). | Operator or member; `tenant_id` is required. |
| `/v1/nexus/workflows/:job_id/events` | `GET` | Read durable, sequence-ordered workflow events after an optional cursor. | Operator or member; `tenant_id` is required. |
| `/v1/nexus/workflows/:job_id/tasks/:task_id/claim` | `POST` | Take a ready task with a time-limited lease. | Operator or member. A task that is not declared `read_only` also needs a fitting approval. |
| `/v1/nexus/workflows/:job_id/tasks/:task_id/renew` | `POST` | Extend a lease that has not run out. | Only the caller who claimed the task, with the same worker and lease id. |
| `/v1/nexus/workflows/:job_id/tasks/:task_id/complete` | `POST` | End a claimed task as succeeded or failed (with an error code). | Only the caller who claimed the task, with the same worker and lease id, while the lease runs. |
| `/v1/nexus/workflows/leases/expire` | `POST` | Give back all tasks whose lease has run out, in every job. Not needed for normal work: the next claim in a job does the same for that job. | Operator only. |
| `/v1/nexus/workflows/:job_id/cancel` | `POST` | Cancel a job that has not ended, with its open tasks and attempts, in one step. | Operator or owner. |
| `/v1/nexus/workflows/:job_id/tasks/:task_id/revoke` | `POST` | Take an active lease away and return its task to `ready`. | Operator or owner. |
| `/v1/nexus/workflows/:job_id/artifacts` | `POST` | Upload a tenant-isolated workflow artifact with filename safety, SHA-256 verification, TTL, and tenant quota. | Operator or member. |
| `/v1/nexus/workflows/:job_id/artifacts/:artifact_id` | `GET` | Read an unexpired tenant-owned workflow artifact with cross-tenant isolation. | Operator or member. |
| `/v1/nexus/workflows/artifacts/purge` | `POST` | Sweep and delete expired workflow artifacts across tenants. | Operator only. |
| `/v1/nexus/workflows/:job_id/approvals` | `POST` | Record a single-use approval bound to operation, args SHA-256 digest, target, actor, and expiry. | Operator or owner; the approver may not be the worker who uses it (the operator is exempt). |
| `/v1/nexus/workflows/:job_id/verify` | `POST` | Record an independent verification verdict (`passed`, `failed`, `skipped`, `not_run`) with evidence digest. | Operator, or a member who did not work on it. |

The management token is a cluster-wide operator credential, not a tenant credential. Do not expose it to browsers, workers, models, or tool outputs. A production multi-tenant deployment should configure `NEXUS_WORKFLOW_PRINCIPALS` (`token_sha256`, expiry, revocation, tenant/owner/project/policy bindings) instead of sharing the cluster operator token. Events are read from the durable ledger; clients should persist their last sequence and resume with `after_sequence` rather than polling full job state.

### Registered multi-engine upstreams (`ALR-2`)

Operators can configure the environment variable `NEXUS_REGISTERED_ENGINES` as a JSON array of `{ "label", "url", "token"?, "models" }` entries. The option `--registered-engines` takes the same list, but **without tokens**: since 2026-12-26 the proxy does not start when an entry there holds one, because every user of the computer can read command lines (CWE-214). An engine that needs a token therefore goes into the variable. The option wins when both are set, and a broken list stops the start in both forms (code: `crates/nexus-proxy/src/engine_registry.rs`, `upstream.rs`). URLs default to loopback-only (`NEXUS_ALLOW_REMOTE_OLLAMA=1` allows other computers over https, `plain-http` also over unencrypted http; see [environment variables](../configuration/environment-variables.md)), bearer tokens are redacted from debug output and attached on upstream calls, declared models are listed in `/api/tags` and in `/v1/models` (there as `owned_by: "registered-engine"`, without the engine's address), and requests go to the runtime first, then to a registered engine, then to Ollama.

The proxy does not translate between API forms: a request to `/api/chat` goes to the engine's `/api/chat`, a request to `/v1/chat/completions` to the engine's `/v1/chat/completions`. NEXUS Desktop chats over `/api/chat`, so an engine that answers only in OpenAI form (for example `llama-server`) works for programs that call the proxy in OpenAI form, not for the desktop chat.

NEXUS Desktop saves the list as `--registered-engines` (Settings, Services, NEXUS Proxy). It removes every `NEXUS_*` variable from the proxy it starts, so `NEXUS_REGISTERED_ENGINES` works only for a proxy you start yourself. In the desktop the list may have at most 512 characters, and an engine there cannot have a token. If you had typed a token into the options of the proxy by hand, the proxy no longer starts with it: remove it, replace the token at the engine, because it was visible to other users, and start the proxy yourself with the variable.
