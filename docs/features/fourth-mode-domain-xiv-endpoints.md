# Fourth mode Domain XIV endpoints: state patches, debugger, tuner, atlas, NEXUS-Wire, polyglot gateway

Status: built 2026-12-08 in the cloud (`crates/nexus-runtime/src/fourth_mode_xiv_api.rs`), tests in
`crates/nexus-runtime/tests/fourth_mode_xiv_api.rs` (in the fourth mode evidence `TEST_FILES`).
CAP ids: **CAP-544, CAP-550, CAP-552, CAP-554, CAP-559, CAP-560**.

## 1. Overview

Six Domain XIV API capabilities of the fourth mode encyclopedia, served by `nexus-runtime`:

| CAP | Route | What it does |
|---|---|---|
| 544 | `POST /v1/nexus/stream/state-patch` | Streams RFC 6902 JSON-Patch batches against a schema-checked state document; NDJSON answer; every accepted batch is committed to SQLite with its citations and a SHA-256 of the new state. |
| 550 | `POST /v1/nexus/debug/breakpoint`, `GET /v1/nexus/debug/breakpoint/ws?session=` | Breakpoint debugger for a real generation: watch conditions pause it, then step, edit working memory (injected into the live KV context), change sampler parameters, continue or abort. The WebSocket pushes the session view whenever it changes and accepts the same actions. |
| 552 | `POST /v1/nexus/tuner/profile` | Hardware-aware tuner: paired, interleaved local trials over matvec threads, speculation (off / prompt lookup / early exit) and prefill chunking; picks the fastest configuration inside a RAM cap and quality floor, or reports infeasibility with the measured memory-bandwidth bound. |
| 554 | `GET /v1/nexus/atlas/map?model=&centroids=` | Slice atlas: every slice (layer x role) with parameters, bytes, dtype tags, tensor names, a 64-D weight centroid and the growth history from a verified `<model>.nxdelta` sidecar. |
| 559 | `GET /v1/nexus/wire` | NEXUS-Wire v1: a 16-byte framed binary protocol over a WebSocket that multiplexes up to 8 concurrent generations per socket with typed channels, plus state patches and latent-bus packets. |
| 560 | `POST /v1/assistants`, `/v1/threads/*`, `POST /mcp` | Polyglot gateway: OpenAI Assistants (assistants, threads, messages, runs) and an MCP server (JSON-RPC 2.0) as dialect adapters, both off by default, decoding through the same neutral chat handler as `/v1/chat/completions`. |

## 2. How it works

```mermaid
flowchart LR
  C[Client] -->|HTTP / WebSocket| MW[management middleware: token + local Origin]
  MW --> SP[state-patch: RFC 6902 + schema subset] --> DB[(SQLite state_patch.db)]
  MW --> DBG[debugger worker thread] --> GS[GenSession step / inject_text / set_live_params]
  MW --> TUN[tuner trials] --> GS
  MW --> AT[atlas: manifest tensors + centroids + .nxdelta]
  MW --> W[NEXUS-Wire session] --> GS
  W --> SP
  W --> LB[latent bus]
  C -->|dialect on| AS[Assistants / MCP] --> CH[neutral chat handler]
```

### CAP-544 state patches
- `pointer_tokens` implements RFC 6901 (`~0`, `~1`, `-` for append); `apply_op` implements all six RFC 6902
  operations; `apply_patch` applies a batch to a copy, so a failing op (including `test`) leaves the state
  unchanged (atomic batch). `diff_patch` turns a whole next state into a patch (`next` instead of `batches`).
- `validate_schema` checks a JSON Schema subset (`type`, `properties`, `required`, `additionalProperties: false`,
  `items`, `enum`, `minimum`, `maximum`, `minLength`, `maxLength`, `maxItems`). Unknown keywords are refused so a
  schema never silently means less than it says.
- Data lives in `<models>/.nexus-xiv/state_patch.db` (or `NEXUS_XIV_DATA_DIR`): `state_streams(stream_id, schema)`
  and `state_patches(stream_id, seq, ops, citations, state, state_sha256, created_ms)`, one transaction per batch.
- Answer: one NDJSON line per batch (`seq`, `ops`, `citations`, `state_sha256`, or `rejected` + `error`), then a
  `done` line with the final state and its hash.

### CAP-550 breakpoint debugger
- `start` loads the model, prefills the prompt and steps a `GenSession` on its own thread. Watches:
  `every_n_tokens`, `token_ids`, `text_contains`, `compute_trap` (`<COMPUTE_TRAP` in the output),
  `entropy_above` (nats), `logit_delta_above` (L2 change of the logits between steps, the "state delta") and
  `cell_logit_above` (`[[vocab id, logit]]`, the "cell activation" watch on output logits).
- The view holds every token with its entropy and top probability, the top-5 logits, hits, the memory slots,
  `context_tokens` and `injected_tokens` (the engine's own count of tokens fed through the KV cache).
- `edit {slot, value}` queues `\n[slot] value\n` through `GenSession::inject_text`; the engine feeds it at the next
  positions before the next token. `set_params` calls `GenSession::set_live_params` (temperature, top-p, ...).
- At most 8 sessions; a paused session that gets no command for 10 minutes is aborted.

### CAP-552 tuner
- Configurations: matvec threads {default, 1} x speculation {off, prompt_lookup, early_exit at 3/4 depth} x
  prefill chunk {all, 16}. A greedy reference run sets the expected token sequence; quality is the agreed
  prefix fraction (1.0 = identical output). Every round runs every configuration once (paired, interleaved), so
  drift hits all of them alike; the median is reported.
- RAM = model file size + KV bytes held. `max_ram_gb` and `min_quality_floor` (default 0.95) filter configs.
- `evidence.memory_bandwidth_gb_s` is the read rate of all processor threads over a 256 MiB buffer (`mem_bandwidth`, read
  once per process). `bandwidth_bound_tok_per_sec` is that rate divided by the weight bytes, or `null` when a setting
  without drafting was faster: then a token does not read the whole file, and the quotient is no limit. Until 2026-12-26
  one thread read single bytes, so the limit was many times too low. When nothing reaches the target, `infeasibility`
  gives the shortfall and names the bandwidth bound when there is one and the target is above it.
- In NEXUS Desktop: Runtime › Device tuner › Measure a model on this computer.

### CAP-554 atlas
- Tensors are grouped by slice key `L{n}.{role}` (`blk.N.` GGUF and `model.layers.N.` HF names) or `global.{role}`.
- The centroid is a fixed +-1 random projection (SHA-256 of the sample index) of up to 64 tensors' weights (at most 65 536 sampled values per tensor) onto 64 dimensions, normalised to unit length.
- Growth: `<models>/<model>.nxdelta` is parsed with `NxDeltaOverlay::from_sidecar_bytes`, which re-checks the hash
  chain and the binding to the model file's SHA-256; a tampered sidecar fails the request.

### CAP-559 NEXUS-Wire v1
Frame: `NXW1` | version 1 | channel u8 | flags u8 (1 = END, 2 = ERROR) | reserved 0 | stream u32 LE | seq u32 LE |
payload (rest of the binary WebSocket message, at most 1 MiB).

| Channel | Direction | Payload |
|---|---|---|
| 0 control | both | client JSON `{"op":"generate","model","prompt","max_tokens","temperature","seed"}`, `{"op":"state_patch",...}`, `{"op":"cancel"}`; server error frames (ERROR + END) |
| 1 text | server | UTF-8 token text |
| 2 epistemic | server | `{"token_index","token_id","entropy","top_prob"}` per token |
| 3 compute trap | server | `{"token_index"}` when `<COMPUTE_TRAP` appears |
| 4 state delta | server | state-patch NDJSON lines, END on the last |
| 5 halt | server | `{"finish_reason","tokens"}`, always END |
| 6 pointer | server | `{"token_index"}` when `<COPY_SPAN` appears |
| 7 latent | both | latent-bus packets (`latent_bus::LatentPacket`), answered `{"delivered","sender_backlog","reply_hex"}` |

### CAP-560 polyglot gateway
- Enable with `POST /v1/nexus/dialects {"adapter":"openai-assistants","enable":true}` or `"mcp-server"`. The request
  needs the management token when the runtime has one.
- Assistants: `POST /v1/assistants`, `GET /v1/assistants/{id}`, `POST /v1/threads`, `POST|GET
  /v1/threads/{id}/messages`, `POST /v1/threads/{id}/runs` (synchronous; the run returns `completed` and the
  answer is appended), `GET /v1/threads/{id}/runs/{run_id}`. In-memory stores, 1024 threads x 256 messages.
- MCP (protocol `2025-06-18`, Streamable HTTP with JSON answers): `initialize`, `ping`, `tools/list`, `tools/call`
  for `nexus_chat` and `nexus_models`; notifications get `202`.
- Existing dialects already on the runtime: OpenAI chat/completions, Responses (`/v1/responses`), Anthropic
  Messages (`/v1/messages`), Ollama `/api/*`.

## 3. How it is secure

| Threat | Control | Reference |
|---|---|---|
| A web page or another local user drives debugging, tuning, state writes or the wire | Every CAP-544/550/552/554/559 route is in `MANAGEMENT_PREFIXES` / `MANAGEMENT_READ_PREFIXES`: management token (constant-time compare) and local Origin/Host checks; WebSocket upgrades are GETs and pass the same check | CWE-306, CWE-346, NIST AC-3 |
| SQL injection through stream ids, keys or citations | Only bound parameters; stream ids allow-listed `[A-Za-z0-9-_.:]{1,128}` | CWE-89, ASVS V5.3.4 |
| Log / stream injection through citations | Citations <= 512 chars, control characters refused | CWE-117 |
| Oversized input | api_surface rows (1 MiB control bodies), <= 1024 ops per batch, state <= 1 MiB, wire payload <= 1 MiB, WS debugger messages <= 64 KiB, prompt <= 128 KiB | CWE-400, CWE-770 |
| Resource exhaustion | <= 8 debugger sessions (10 min pause idle), <= 8 wire streams per socket, one tuner run at a time, bounded Assistants stores | CWE-400 |
| Malformed frames | Strict decode: magic, version, reserved byte, channel and size checked; errors answered on the control channel | CWE-20 |
| Path traversal through model names | `validate_model_name` before any file access | CWE-22 |
| Tampered growth history | `.nxdelta` hash chain and base-file SHA-256 verified; failure refuses the request | CWE-345, NIST SI-7 |
| Unexpected exposure of new dialects | Assistants and MCP are off until enabled (dialect adapters) | NIST CM-7 |
| DNS rebinding on MCP | Non-local `Origin` refused with 403 (MCP transport rule) | CWE-350 |
| Guessable ids | Session / assistant / thread / run ids are 128-bit values from `ring::rand::SystemRandom` | CWE-330 |
| Leaking internals | Errors return a short code and message, no paths or stack traces | CWE-209 |

## 4. How to use it

Only the runtime serves these routes. Its default port is 11436; the proxy on port 11435 does not have them.

```bash
export T="$NEXUS_MANAGEMENT_TOKEN"   # placeholder: your own management token
# CAP-544: new stream, then continue it with a whole next state
curl -s -H "Authorization: Bearer $T" -H 'Content-Type: application/json' \
  -d '{"stream_id":"agent-1","schema":{"type":"object","required":["step"]},"base":{"step":0},
       "batches":[{"ops":[{"op":"replace","path":"/step","value":1}],"citations":["doc:README.md"]}]}' \
  http://127.0.0.1:11436/v1/nexus/stream/state-patch
# CAP-550: pause every 8 tokens, then step and edit memory
curl -s -H "Authorization: Bearer $T" -H 'Content-Type: application/json' \
  -d '{"action":"start","model":"qwen2.5-0.5b","prompt":"Plan a refactor","watch":{"every_n_tokens":8}}' \
  http://127.0.0.1:11436/v1/nexus/debug/breakpoint
# -> {"session":"dbg_...","state":"paused",...}; then {"action":"edit","session":"dbg_...","slot":"goal","value":"keep the API"}
# CAP-552
curl -s -H "Authorization: Bearer $T" -H 'Content-Type: application/json' \
  -d '{"model":"qwen2.5-0.5b","target_tok_per_sec":20,"max_ram_gb":4,"min_quality_floor":0.95}' \
  http://127.0.0.1:11436/v1/nexus/tuner/profile
# CAP-554
curl -s -H "Authorization: Bearer $T" 'http://127.0.0.1:11436/v1/nexus/atlas/map?model=qwen2.5-0.5b'
# CAP-560
curl -s -H "Authorization: Bearer $T" -H 'Content-Type: application/json' \
  -d '{"adapter":"mcp-server","enable":true}' http://127.0.0.1:11436/v1/nexus/dialects
curl -s -H 'Content-Type: application/json' -d '{"jsonrpc":"2.0","id":1,"method":"tools/list"}' http://127.0.0.1:11436/mcp
```

NEXUS-Wire (CAP-559) needs a WebSocket client that sends binary frames with the `Authorization` header; the
test file has a complete client (`frame()` and the loop in `cap559_nexus_wire_multiplexes_typed_channels`).

Request keys (all JSON):

| Route | Key | Type | Default | Notes |
|---|---|---|---|---|
| state-patch | `stream_id` | string | required | `[A-Za-z0-9-_.:]{1,128}` |
| | `schema`, `base` | object | required for a new stream | schema subset above |
| | `batches` / `next` | list / value | exactly one | `batches[].ops`, `batches[].citations` |
| | `citations` | list | `[]` | used with `next` |
| debug | `action` | string | required | `start`, `status`, `continue`, `step`, `edit`, `set_params`, `abort` |
| | `model`, `prompt`, `max_tokens` (64), `temperature` (0), `seed` (0), `watch` | | | `start` only |
| | `session`, `steps` (1, max 4096), `slot`, `value` (<= 4096 bytes), `params`, `wait_ms` (10000, max 30000) | | | |
| tuner | `model`, `target_tok_per_sec` | string, number > 0 | required | |
| | `max_ram_gb`, `min_quality_floor` (0.95), `max_tokens` (32, 4..256), `prompt`, `repeats` (2, 1..5) | | | |
| atlas | `model` | query string | required | `centroids` (true) |

Environment: `NEXUS_XIV_DATA_DIR` moves the state-patch database (default `<models>/.nexus-xiv`).

## 5. Dependencies

| Name | Version | Purpose | CVE check |
|---|---|---|---|
| axum `ws` feature | axum 0.7 (workspace) | WebSocket upgrade for CAP-550 / CAP-559 | pulls tokio-tungstenite 0.24.0, tungstenite 0.24.0, utf-8 0.7.6, sha1 0.10.7, data-encoding 2.11.1: OSV queried 2026-12-08, no advisories |
| tokio-tungstenite | =0.24.0 (dev-dependency) | WebSocket client in the tests only | same lock entry, OSV 2026-12-08 clean |
| rusqlite, ring, sha2, serde_json, futures-util | workspace | state store, ids, hashes | already in the workspace audit |

`sha1` is used only by the WebSocket handshake (RFC 6455 `Sec-WebSocket-Accept`), not for security.

## 6. Limitations and known risks

- Tuner trials are CPU only; WGPU trials are not run (GPU work needs the owner's opt-in; PC pass). The answer says
  `"wgpu": "not tried"`.
- The "state delta" watch is the L2 change of the output logits, and "cell activation" watches output-vocab logits,
  not hidden activations.
- NEXUS-Wire carries the six text-model heads, state patches and latent packets; no audio or image ROI channels.
- Assistants runs are synchronous, without file search or code-interpreter tools; stores are in memory and lost on
  restart. MCP has no SSE session stream (JSON answers only).
- Cancel on the wire is checked between tokens, so a token in flight finishes first.

## 7. Troubleshooting

| Symptom | Cause / fix |
|---|---|
| `401 unauthorized` | Send `Authorization: Bearer <management token>` (also on the WebSocket upgrade). |
| `404 dialect-disabled:...` | Enable the adapter with `POST /v1/nexus/dialects`. |
| `409 not_paused` | Debugger commands apply to a paused session; read `status` first. |
| `429 busy` | One tuner run at a time / 8 debugger sessions; abort one. |
| `schema keyword ... is not supported` | Remove keywords outside the subset. |
| `nxdelta: chain broken` / `different base file` | The sidecar was edited or belongs to another model file. |

## 8. Test evidence

`cargo test -p nexus-runtime --test fourth_mode_xiv_api`: 6 tests, one per CAP id, all on the real router with a
real (synthetic tiny) model. The archived run is listed in
[fourth-mode-verification.md](fourth-mode-verification.md) and `docs/track2/fourth-mode-cap-evidence.json`.
