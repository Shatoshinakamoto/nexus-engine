# LM Studio-compatible REST API on the native runtime (`NTI-14`)

Status: **Experimental, opt-in** (2026-12-12). Off unless the operator sets `NEXUS_LMSTUDIO_API=1`. Plan row:
[`NTI-14`](../roadmap/NATIVE-TOOLS-INTEGRATION-PLAN.md) (§7). Code: `crates/nexus-runtime/src/lmstudio_api.rs`.

## 1. Overview

LM Studio has its own REST API next to its OpenAI-compatible one: `/api/v1/models` (list, load, unload, download)
and `/api/v1/chat` (a stateful chat with `response_id` / `previous_response_id` and its own streaming events). Tools
written for that API could not talk to NEXUS. `nexus-runtime serve` already speaks OpenAI (`/v1/*`) and Ollama
(`/api/*`); this layer adds LM Studio's REST shape on the same port, so those tools work against the native runtime
and the models in its models folder (including LM Studio's own folder, `NFL-1`).

The shapes were written from LM Studio's **public documentation** only (lmstudio.ai/docs/developer/rest: quickstart,
chat, stateful chats, streaming events, list, load, unload, download; read 2026-12-12). No LM Studio code was read,
decompiled or copied (the plan's rule for closed apps, §7).

| Route | Method | What NEXUS does |
|---|---|---|
| `/api/v1/models` | GET | Lists every model in the models folder (`.nexus` files and direct GGUF/safetensors/LM Studio/Ollama models) in LM Studio's shape: `type`, `publisher`, `key`, `display_name`, `quantization{name, bits_per_weight}` (read from the file name), `size_bytes`, `params_string`, `loaded_instances[{id, config{context_length, num_experts?}}]`, `max_context_length`, `format`, `architecture` and `capabilities` |
| `/api/v1/models/load` | POST (management) | Loads the model; answers `type`, `instance_id`, `load_time_seconds`, `status: "loaded"`, and `load_config` when `echo_load_config` is true. `context_length`, `eval_batch_size`, `flash_attention`, `num_experts`, `offload_kv_cache_to_gpu` are accepted and checked but not applied: the native runtime decides them |
| `/api/v1/models/unload` | POST (management) | Unloads `instance_id`; 404 when it is not loaded |
| `/api/v1/models/download` | POST (management) | `already_downloaded` when the model is in the models folder; otherwise 501 `not_supported` (the runtime never downloads) |
| `/api/v1/models/download/status/{job_id}` | GET | Always 404 (there are no download jobs) |
| `/api/v1/chat` | POST | Chat: `input` (text, or text and image items), `system_prompt`, `temperature`, `top_p`, `top_k`, `repeat_penalty`, `max_output_tokens`, `context_length` (accepted, not applied), `store`, `previous_response_id`, `stream`. Answers `model_instance_id`, `output[]` (`reasoning` and `message` items), `stats`, `response_id` |

## 2. How it works

```mermaid
flowchart LR
  C[LM Studio client] -->|/api/v1/chat| L[lmstudio_api: check keys, types, ranges]
  L -->|previous_response_id| S[(in-memory chat store, bounded, 1 h)]
  L -->|OpenAI request built in-process| O[handle_v1_chat_completions]
  O --> E[native engine]
  O -->|JSON or OpenAI SSE + nexus_usage| L
  L -->|split think tags| R[LM Studio JSON or events chat.start ... chat.end]
  R --> C
```

- **One chat path.** The layer never generates text itself. It turns the LM Studio request into the runtime's own
  OpenAI chat request and calls the same handler in-process, so the content gates, licence checks, schema checks,
  QoS lanes and engine limits all apply unchanged.
- **Stateful chats.** When `store` is true (the default, as in LM Studio), the full message list including the new
  answer is kept in memory under a new `response_id` (`resp_` + 32 hex characters from the OS random source). A
  later request with `previous_response_id` continues it; `system_prompt` replaces the stored one. `store: false`
  keeps nothing and returns no id.
- **Streaming.** With `stream: true` the answer is LM Studio's event stream: `chat.start`, `model_load.start` /
  `model_load.end` (when the model loads now), `prompt_processing.start` / `.end`, `reasoning.start` / `.delta` /
  `.end`, `message.start` / `.delta` / `.end`, `error`, `chat.end` with the same `result` as the JSON answer. Every
  event's `data.type` is the event name. The token counts and timings in `chat.end` come from a `nexus_usage`
  object the runtime now adds to the last chunk of its own OpenAI stream (ignored by OpenAI clients).
- **Reasoning.** A reply that starts with `<think>...</think>` is split into a `reasoning` item and a `message`
  item, also when the tags arrive cut across stream pieces.

## 3. How it is secure

| Threat | Control | Standard |
|---|---|---|
| A feature the operator did not ask for is reachable | Every route answers 404 `not_enabled` until `NEXUS_LMSTUDIO_API=1` | NIST CM-7 (least functionality) |
| A web page or another local user loads, unloads or downloads models | `/api/v1/models/` POSTs are management routes: management token when one is set, local `Host` and same-origin checks otherwise | CWE-306, CWE-346, CWE-350, NIST AC-3 |
| Server-side requests from client-supplied URLs | `integrations` (ephemeral MCP servers with a client-given URL, plugins) are refused with 400; images must be inline `data:image/...;base64,` URLs; download never fetches | CWE-918 |
| Malformed or unexpected input | Allow-listed keys only (an unknown key is a 400, never ignored), type and range checks, model names through `validate_model_name` (no paths), response ids must match `resp_` + 32 hex, at most 64 input items, at most 32,768 output tokens | CWE-20, CWE-22, OWASP ASVS V5 |
| Memory exhaustion through stored chats | At most 256 stored chats and 4 MiB of text in total, oldest first out, 1 h lifetime; one chat over 1 MiB is not stored at all (so it cannot flush the others); request bodies capped at 4 MiB (`api_surface` row); streamed reply buffer capped at 4 MiB | CWE-400, CWE-770 |
| Chat text lingering or leaking | Stored chats live in memory only, are never written to disk or logged, and expire | CWE-312, CWE-532 |
| Guessable conversation ids | Ids come from the OS CSPRNG (128 bits) | CWE-330 |
| A panic from text that cuts a multi-byte character | The think-tag splitter checks character boundaries before slicing | CWE-248 |

Formal compliance needs an assessment; following these controls does not by itself make a system compliant.

## 4. How to use it

```bash
# Start the native runtime with the layer on (loopback only by default).
NEXUS_LMSTUDIO_API=1 nexus-runtime serve --models-dir ~/models --port 1234

# List models.
curl -s http://127.0.0.1:1234/api/v1/models

# Load (management route; add -H "Authorization: Bearer $TOKEN" when the runtime has a management token).
curl -s http://127.0.0.1:1234/api/v1/models/load -H 'Content-Type: application/json' \
  -d '{"model": "qwen2.5-1.5b-instruct-q4_k_m", "echo_load_config": true}'

# Chat, then continue the same chat.
curl -s http://127.0.0.1:1234/api/v1/chat -H 'Content-Type: application/json' \
  -d '{"model": "qwen2.5-1.5b-instruct-q4_k_m", "input": "My favorite color is blue."}'
curl -s http://127.0.0.1:1234/api/v1/chat -H 'Content-Type: application/json' \
  -d '{"model": "qwen2.5-1.5b-instruct-q4_k_m", "input": "What color did I just mention?", "previous_response_id": "resp_..."}'

# Streamed events.
curl -sN http://127.0.0.1:1234/api/v1/chat -H 'Content-Type: application/json' \
  -d '{"model": "qwen2.5-1.5b-instruct-q4_k_m", "input": "Write a short haiku about sunrise.", "stream": true}'

# Check the documented examples against a running runtime (stdlib Python, loopback only).
python3 -I scripts/research/nti14_rest_examples.py --base http://127.0.0.1:1234 --model qwen2.5-1.5b-instruct-q4_k_m
```

Port 1234 is LM Studio's default; any free port works. Tools that use LM Studio's **OpenAI-compatible** endpoints
(`/v1/chat/completions`, `/v1/models`) already worked with NEXUS before this layer and need no switch.

## 5. Dependencies

No new dependencies. The layer uses crates the runtime already depends on: `axum` (routes, SSE), `tokio`,
`futures-util`, `serde_json`, `getrandom` (response ids). Lock file unchanged; see `docs/SECURITY-LOG.md`
(2026-12-12 entry) for the dependency check.

## 6. Limitations and known risks

- **REST only.** LM Studio's `lms` CLI and the `lmstudio-js` / `lmstudio-python` SDKs talk to LM Studio over its own
  WebSocket protocol, not this REST API, so they do not work against NEXUS yet. That protocol is written down in
  [NTI item 08](../research/nti-items/08-lmstudio-sdk-protocol.md) (from the MIT SDK source only); an opt-in minimal
  subset is the next step of `NTI-79`.
- **No integrations.** The documented MCP and plugin examples are refused by design (CWE-918). NEXUS's own MCP tools
  are the supported path.
- **Not applied:** `context_length`, `eval_batch_size`, `flash_attention`, `num_experts`, `offload_kv_cache_to_gpu`
  (the runtime decides them); `min_p` and `reasoning` levels are refused rather than silently ignored.
- **No progress events.** `model_load.progress` and `prompt_processing.progress` are not sent (the runtime has no
  progress callback there); clients see `.start` then `.end`.
- **Counts.** `reasoning_output_tokens` is always 0 (the runtime does not count reasoning tokens apart from the
  answer); `capabilities` reports `vision` and `trained_for_tool_use` as false unless proven, never true by guess.
- **Stateful chats are per process** and are lost on restart; ids are bearer-style: anyone on the machine who sees
  an id can continue that chat, the same as LM Studio.

## 7. Troubleshooting

| Symptom | Cause and fix |
|---|---|
| 404 `not_enabled` | Start the runtime with `NEXUS_LMSTUDIO_API=1`. |
| 401 on load/unload/download | The runtime has a management token: send `Authorization: Bearer <token>` (same header LM Studio uses). |
| 403 `cross_origin_refused` / `foreign_host_refused` | A browser page or a non-local host name called a management route; call from a local tool instead. |
| 400 `unknown field ...` | The request has a key this layer does not accept; remove it (see the chat key list in §1). |
| 400 on `integrations` | MCP servers and plugins are not taken from clients; use NEXUS's MCP tools. |
| 404 on `previous_response_id` | The chat expired (1 h), was evicted, the runtime restarted, or it was sent with `store: false`. |
| 501 `not_supported` on download | Put the model file in the models folder or download it with NEXUS Desktop. |

## 8. Test evidence

- Unit tests (`cargo test -p nexus-runtime --lib lmstudio_api`): name parsing, think-tag splitting (cut tags and
  multi-byte text), chat request allow-list and refusals, store bounds and random ids.
- End-to-end (`cargo test -p nexus-runtime --test nti14_lmstudio_api`): a synthetic model on a loopback server;
  off-by-default, model list/load/unload/download answers with the management and origin checks, stateful chat (the
  continued prompt grows), `store: false`, the streamed event order and its `chat.end` result, and the chat refusals.
- Documented examples with a real model (`scripts/research/nti14_rest_examples.py`).

| Run (in `HistoryTest/runs/`) | What | Result |
|---|---|---|
| `2026-12-12_173512Z_lmstudio-api_9992786` | end-to-end tests, synthetic model | pass 4/4 |
| `2026-12-12_173519Z_lmstudio-api_9992786` | unit tests + qos / api_surface / management predicate | pass 16/16 |
| `2026-12-12_173528Z_lmstudio-api_9992786` | regression: existing streamed chat suites after the `nexus_usage` stamp | pass 95/95 (3 ignored, as before) |
| `2026-12-12_174140Z_lmstudio-api_9992786` | gate: LM Studio's documented REST examples, release runtime, Qwen2.5-1.5B-Instruct Q4_K_M, CPU | pass: 16/16 shape checks (both MCP examples refused by design); the model recalled "blue" in the stateful example |
- PC check `NTI-PC-3`: the same example script against a real local LM Studio server and against NEXUS on the
  owner's PC, comparing answers side by side (interoperability testing, no inspection of LM Studio's code).
