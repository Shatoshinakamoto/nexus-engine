# LM Studio-compatible REST API and SDK protocol on the native runtime (`NTI-14`, `NTI-79`)

Status: **Experimental, opt-in** (2026-12-12). Off unless the operator sets `NEXUS_LMSTUDIO_API=1`. Plan rows:
[`NTI-14`](../roadmap/NATIVE-TOOLS-INTEGRATION-PLAN.md) (REST, §7) and `NTI-79` (the SDK WebSocket protocol, §9 below).
Code: `crates/nexus-runtime/src/lmstudio_api.rs` (REST) and `crates/nexus-runtime/src/lmstudio_ws.rs` (WebSocket).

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

- **SDKs use the WebSocket subset, not this REST API.** LM Studio's `lms` CLI and the `lmstudio-js` /
  `lmstudio-python` SDKs talk over LM Studio's own WebSocket protocol. NEXUS serves a minimal subset of it (§9);
  everything outside that subset is refused.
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
| 403 `cross_origin_refused` / `foreign_host_refused` | The call used a host name that is not this computer, or a page of another origin sent more than a plain read. The runtime checks this on every route ([local request gate](local-request-gate.md)). Call from a program on this computer and use `localhost` or `127.0.0.1`. |
| 400 `unknown field ...` | The request has a key this layer does not accept; remove it (see the chat key list in §1). |
| 400 on `integrations` | MCP servers and plugins are not taken from clients; use NEXUS's MCP tools. |
| 404 on `previous_response_id` | The chat expired (1 h), was evicted, the runtime restarted, or it was sent with `store: false`. |
| 501 `not_supported` on download | Put the model file in the models folder or download it with NEXUS Desktop. |
| SDK: `Failed to authenticate: authentication failed` | The runtime has a management token. Give the SDK `clientPasskey: <token>`, or pick a token of the shape `sk-lm-<8 letters/digits>:<20 letters/digits>` and use `apiToken` / `LM_API_TOKEN` (§9). |
| SDK: connection refused or 403 on the upgrade | The switch is off (404), the page's `Origin` is not a local app origin, or a non-local `Host` was used without a token. Pass `baseUrl: "ws://127.0.0.1:PORT"`. |
| SDK: `... is not supported by NEXUS` | The call is outside the subset (§9 table); use NEXUS's own API or tools for it. |
| SDK: `custom instance identifiers are not supported` | NEXUS keeps one instance per model; call `client.llm.load(key)` without `identifier`. |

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

## 9. SDK WebSocket protocol subset (`NTI-79`)

### 9.1 Overview

LM Studio's TypeScript and Python SDKs (`@lmstudio/sdk`, `lmstudio`) and its `lms` command do not use the REST API
above. They open one WebSocket per namespace at `<baseUrl>/<namespace>` and speak LM Studio's own frame protocol.
NEXUS now serves a small part of that protocol on the same port and behind the same switch, so SDK scripts written
for LM Studio run against the native runtime with one change: `baseUrl: "ws://127.0.0.1:PORT"` (NEXUS does not
answer LM Studio's port-discovery probe, so the SDK cannot find it by itself, and NEXUS never claims to be LM
Studio). The protocol was written down from the MIT-licensed SDK source only
([NTI item 08](../research/nti-items/08-lmstudio-sdk-protocol.md)); LM Studio itself was never inspected.

### 9.2 How it works

```mermaid
sequenceDiagram
  participant S as SDK (client.llm)
  participant W as lmstudio_ws (/llm)
  participant O as handle_v1_chat_completions
  S->>W: GET /llm (Upgrade) - Origin and Host checked first
  S->>W: {authVersion:1, clientIdentifier, clientPasskey}
  W-->>S: {success:true} (or false + close)
  S->>W: channelCreate getOrLoad {identifier}
  W-->>S: channelSend startLoading / loadProgress / loadSuccess, channelClose
  S->>W: channelCreate predict {modelSpecifier, history, predictionConfigStack}
  W->>O: OpenAI chat request, in-process (stream)
  O-->>W: SSE chunks + nexus_usage
  W-->>S: channelSend fragment ... success{stats}, channelClose
  S->>W: channelSend {type:cancel} (optional)
  S->>W: rpcCall tokenize / countTokens / getModelInfo ...
  W-->>S: rpcResult / rpcError
```

- **Frames.** Client to server: `keepAlive`, `rpcCall`, `channelCreate`, `channelSend` (with optional `ackId`,
  answered by `channelAck`), `channelError`, `signalSubscribe` / `writableSignalSubscribe` (answered with an error:
  live signals are not served). Server to client: `keepAliveAck`, `rpcResult` (an `undefined` result leaves the
  `result` key out, as the SDK expects), `rpcError`, `channelSend`, `channelClose`, `channelError`. Any other frame
  type closes the socket.
- **One prediction path.** `predict` turns the SDK's chat history and config stack into the runtime's own OpenAI
  chat request (`lmstudio_api::openai_stream`, shared with the REST chat), so content gates, licence checks and
  engine limits apply unchanged. `<think>...</think>` becomes structural `reasoningStartTag` / `reasoningEndTag`
  fragments around `reasoning` fragments. `success.stats` carries `stopReason` (`eosFound`,
  `maxPredictedTokensReached`, `userStopped`), `timeToFirstTokenSec`, `tokensPerSecond` and the token counts.
- **Settings read from the config stack** (later layers win): `llm.prediction.temperature` (0 to 2),
  `maxPredictedTokens` (1 to 32,768, or off), `topKSampling`, `topPSampling`, `repeatPenalty`, `stopStrings` (at most
  16 of 256 characters). `tools` and `structured` other than `{type: "none"}` are refused; other keys (CPU threads,
  min-p, speculative decoding ...) are left to the runtime.

| Namespace | Served | Notes |
|---|---|---|
| `/llm` | channels `getOrLoad`, `loadModel`, `predict`; RPCs `listLoaded`, `getModelInfo`, `getLoadConfig`, `getBasePredictionConfig`, `applyPromptTemplate`, `tokenize`, `countTokens`, `unloadModel` | `client.llm.model()` with no key means "any loaded model" (empty query). `getLoadConfig` reports only `llm.load.contextLength`, which `getContextLength()` reads. `loadModel` with a custom `identifier` is refused (one instance per model); `ttl` is accepted and ignored |
| `/embedding` | the same model endpoints, plus `embedString` | A model counts as an embedding model when its key contains `embed` |
| `/system` | `listDownloadedModels`, `version` | `version` is NEXUS's own version |
| anything else | `rpcError` / `channelError` "... is not supported by NEXUS" | plugins, repository downloads, file uploads, runtime engine swaps, signals, tool calling, structured output |

### 9.3 How it is secure

| Threat | Control | Standard |
|---|---|---|
| A feature the operator did not ask for is reachable | `/llm`, `/embedding`, `/system` answer 404 `not_enabled` (upgrade or not) until `NEXUS_LMSTUDIO_API=1` | NIST CM-7 |
| A web page drives the socket (browsers send no CORS preflight for WebSockets) | An `Origin` header that is not a local app origin is refused with 403 before the upgrade and recorded as a security event; native clients send no `Origin` | CWE-1385, CWE-346 |
| DNS rebinding when no token is set | Without a management token the `Host` must name this computer | CWE-350 |
| Another local user or program loads, unloads or uses models | With a management token set, the first frame must prove it: `clientPasskey` equal to the token, or `sk-lm-<clientIdentifier>:<clientPasskey>` equal to it (the SDK's `apiToken` / `LM_API_TOKEN` split). Both compared in constant time; failures recorded without the presented value; fixed error text | CWE-306, CWE-208, CWE-209, CWE-532, NIST IA-2, AU-2 |
| Malformed or hostile frames | Strict shapes; unknown frame types close the socket; model names through `validate_model_name` (no paths); only text chat parts and system/user/assistant roles; tool and schema settings refused, not ignored; `Value` indexing only (no panics on missing keys) | CWE-20, CWE-22, CWE-248 |
| Memory or CPU exhaustion | 4 MiB per frame and message, at most 8 open channels and 16 RPCs in flight per socket, 10 s to authenticate, 60 s idle timeout (the SDK sends `keepAlive` every 5 s), at most 512 chat messages, 1 Mi characters per tokenize/embed input, 32,768 predicted tokens; a WebSocket prediction holds the interactive QoS lane for its run | CWE-400, CWE-770 |
| Server-side requests | Nothing here downloads, installs plugins or connects anywhere; a model that is not in the models folder is refused | CWE-918, CWE-94 |
| Host path disclosure | Model `path` is the name relative to the models folder | CWE-200 |

Formal compliance needs an assessment; following these controls does not by itself make a system compliant.

### 9.4 How to use it

```bash
# Optional but recommended: a management token in LM Studio's token shape, so the SDK's apiToken works.
export NEXUS_MANAGEMENT_TOKEN="sk-lm-$(LC_ALL=C tr -dc 'A-Za-z0-9' </dev/urandom | head -c 8):$(LC_ALL=C tr -dc 'A-Za-z0-9' </dev/urandom | head -c 20)"
NEXUS_LMSTUDIO_API=1 nexus-runtime serve --models-dir ~/models --port 1234
```

```js
import { LMStudioClient } from "@lmstudio/sdk";
// The only change from LM Studio's examples: baseUrl. The SDK reads the token from LM_API_TOKEN
// (or pass apiToken: "sk-lm-...", or the legacy clientPasskey: "<any NEXUS token>").
const client = new LMStudioClient({ baseUrl: "ws://127.0.0.1:1234" });
const model = await client.llm.model("qwen2.5-1.5b-instruct-q4_k_m");
const result = await model.respond("What is the meaning of life?");
console.info(result.content);
```

Gate script (runs the README and docs examples with the real SDK and writes a JSON report):

```bash
mkdir -p /tmp/lmsdk && cd /tmp/lmsdk && printf '{"private":true,"type":"module"}\n' > package.json
npm install --ignore-scripts --save-exact @lmstudio/sdk@2.1.0
LM_API_TOKEN="$NEXUS_MANAGEMENT_TOKEN" node scripts/research/nti79_sdk_examples.mjs \
  --base ws://127.0.0.1:1234 --sdk-dir /tmp/lmsdk \
  --model qwen2.5-1.5b-instruct-q4_k_m --embedding nomic-embed-text-v1.5.Q8_0 --out report.json
```

| Flag | Type | Required | Meaning |
|---|---|---|---|
| `--base` | `ws://` URL | yes | The runtime; only `ws://127.0.0.1`, `ws://[::1]` or `ws://localhost` are accepted (the token goes nowhere else, CWE-918) |
| `--sdk-dir` | folder | yes | Where `@lmstudio/sdk` was installed with lifecycle scripts off; the SDK is loaded from there only (CWE-829) |
| `--model` | model key | yes | A chat model in the runtime's models folder |
| `--embedding` | model key | yes | An embedding model in the models folder |
| `--out` | file | no | Write the report there (new file only, mode 0600) instead of stdout |

Environment: `LM_API_TOKEN` (read by the SDK itself; never printed). Exit code 0 when every counted check passed,
1 otherwise, 2 on bad arguments. Checks that are expected refusals (a second instance with `identifier`, a client
without the token) pass when refused. A docs example that cannot run against any server (see 9.6) is reported as
`excluded` and not counted.

### 9.5 Dependencies

No new runtime dependencies: `axum` 0.7.9 with its existing `ws` feature (already used by the Domain XIV
debugger), `tokio`, `futures-util`, `serde_json`. Lock file unchanged. Test client: `tokio-tungstenite =0.24.0`
(existing dev-dependency). The gate uses `@lmstudio/sdk` 2.1.0 (MIT, npm, installed in a throwaway folder with
`--ignore-scripts`; never part of NEXUS). `npm audit` on 2026-12-12 reports 2 high findings in that folder, both
GHSA-mrhx-c7xc-m3w5 (zod below 4.6.6 can exhaust memory validating oversized collections) through the SDK's own
zod 3.25.76: client-side, test tooling only, talking to our own loopback server (see `docs/SECURITY-LOG.md`).

### 9.6 Limitations and known risks

- **Subset only** (table in 9.2). Tool calling (`act()`), structured output, images and files, plugins, downloads
  from LM Studio's catalog, speculative decoding settings and live signals are refused.
- **One instance per model.** `client.llm.load(key, { identifier })` with a different name is refused; `ttl` is
  ignored (models stay loaded until unloaded or the runtime's own idle handling releases pages).
- **Reported facts.** Native `.nexus` models report `format: "gguf"` (the SDK accepts only LM Studio's format
  names); `maxContextLength` is 0 until a model is loaded; `vision` and `trainedForToolUse` are always false; the
  model kind comes from the key (`embed`).
- **Discovery.** The SDK's default port probe (`/lmstudio-greeting`) is not answered on purpose; always pass
  `baseUrl`.
- **Token shape.** The SDK refuses an `apiToken` that is not `sk-lm-<8>:<20>`; with any other NEXUS token use the
  legacy `clientPasskey` option. Without a management token the socket is open to every local program, as the REST
  API is.
- **Docs drift.** LM Studio's "Get model info" page calls `model.getInfo()` and reads `model.contextLength`; SDK
  2.1.0 has `getModelInfo()` and puts `contextLength` on the info object, so that page's example fails inside the
  SDK against any server.
- **Not tested yet:** the Python SDK `lmstudio` and the `lms` command over this subset (same protocol; PC check
  `NTI-PC-3` adds them).

### 9.7 Test evidence

| Run (in `HistoryTest/runs/`) | What | Result |
|---|---|---|
| `2026-12-12_182822Z_lmstudio-api_d18d327` | unit tests: auth packet incl. the `apiToken` split, predict mapping and refusals, reasoning fragments, REST layer, API surface rows | pass 16/16 |
| `2026-12-12_182835Z_lmstudio-api_d18d327` | `tests/nti79_lmstudio_ws.rs` (6), `tests/nti14_lmstudio_api.rs` rerun after the shared-stream refactor (4), `runtime_integration` regression (65) | pass 75/75 (3 ignored, as before) |
| `2026-12-12_183929Z_lmstudio-sdk_d18d327` | gate: the real `@lmstudio/sdk` 2.1.0 runs the README and docs examples against the release runtime (Qwen2.5-1.5B-Instruct Q4_K_M, nomic-embed-text-v1.5 Q8_0, CPU) with an `sk-lm` token | pass 21/21 counted (both expected refusals refused, "blue" recalled, cancel and AbortController gave `userStopped`); 1 docs example excluded (docs/SDK mismatch, 9.6) |
