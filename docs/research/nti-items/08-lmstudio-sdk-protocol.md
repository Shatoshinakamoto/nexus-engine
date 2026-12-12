# NTI item 08: the LM Studio SDK protocol (`NTI-79` study)

> **Built 2026-12-12:** the subset decided in section 4 is in `crates/nexus-runtime/src/lmstudio_ws.rs`; see
> [features/lmstudio-api.md section 9](../../features/lmstudio-api.md#9-sdk-websocket-protocol-subset-nti-79) for what is served and the gate result.

Date: 2026-12-12. Plan rows: [`NTI-14`](../../roadmap/NATIVE-TOOLS-INTEGRATION-PLAN.md) (REST, done) and `NTI-79`
(this study). Related feature: [LM Studio-compatible REST API](../../features/lmstudio-api.md).

## Why this study

`NTI-14` planned "`lms` and `lmstudio-js` clients use NEXUS". While building the REST layer, LM Studio's docs showed
that those clients do **not** use the REST API: the TypeScript SDK (`@lmstudio/sdk`), the Python SDK (`lmstudio`) and
the `lms` command talk to LM Studio over a WebSocket RPC protocol. This page writes that protocol down so NEXUS can
decide whether to serve it.

**Source and rules.** Read only the MIT-licensed SDK source: `github.com/lmstudio-ai/lmstudio-js`, commit
`71a0bf0e532e6b2671fc37b81ca23a821da8b85e` (2026-12-11), `LICENSE` = MIT, Copyright (c) 2025 Element Labs Inc. The
LM Studio app was not opened, run, decompiled or inspected (plan §7 rule for closed apps). The clone sat in a
throw-away folder outside the repository; nothing from it is committed. If NEXUS builds this, the code is written
from this page (clean-room), and the MIT notice is credited where a schema name is reused.

## 1. Transport

| Part | What the SDK does | File (in the SDK) |
|---|---|---|
| Address | `new LMStudioClient({ baseUrl: "ws://127.0.0.1:1234" })`; must be `ws://` or `wss://`, no path query, hash, user or trailing `/` | `lms-client/src/LMStudioClient.ts` |
| One socket per namespace | Each API namespace opens its own WebSocket at `<baseUrl>/<namespace>`: `llm`, `embedding`, `system`, `diagnostics`, `files`, `repository`, `plugins`, `runtime` | `lms-client/src/createAuthenticatedClientPort.ts` |
| Discovery (no `baseUrl`) | Tries `GET http://127.0.0.1:<port>/lmstudio-greeting` on default ports and expects `{"lmstudio": true}` | `LMStudioClient.ts` |
| Authentication | First frame from the client: `{"authVersion": 1, "clientIdentifier": "<= 256 chars", "clientPasskey": "<= 256 chars"}`; the server answers `{"success": true}` or `{"success": false, "error": "..."}` | `lms-communication/src/authentication.ts`, `WsAuthenticationResult.ts`, `lms-communication-client/src/AuthenticatedWsClientTransport.ts` |
| Messages | JSON text frames with a `type` field (below). Payloads are plain JSON (`"raw"`); one runtime endpoint uses `superjson` | `lms-communication/src/Transport.ts`, `serialization.ts` |
| Parallel data streams | `pds*` frames for large transfers, used on the app's internal IPC tunnel, not needed on the WebSocket path | `lms-communication/src/ParallelDataStreams.ts` |

**Client → server** `type`s: `keepAlive`, `communicationWarning`, `channelCreate {endpoint, channelId, creationParameter}`,
`channelSend {channelId, message, ackId?}`, `channelAck`, `channelError`, `rpcCall {endpoint, callId, parameter}`,
`signalSubscribe` / `signalUnsubscribe`, `writableSignalSubscribe` / `Unsubscribe` / `Update {patches, tags}`.

**Server → client** `type`s: `keepAliveAck`, `communicationWarning`, `channelSend`, `channelAck`, `channelClose`,
`channelError`, `rpcResult`, `rpcError`, `signalUpdate`, `signalError`, `writableSignalUpdate`, `writableSignalError`.

So there are three call styles: an **RPC** (one call, one result), a **channel** (a two-way stream with an id, used
for loading and predicting), and **signals** (server-pushed state).

## 2. Endpoints (86 in total)

| Namespace | Endpoints | Count |
|---|---|---|
| shared model base (served under `llm` and `embedding`) | channels `loadModel`, `getOrLoad`; RPCs `unloadModel`, `listLoaded`, `getModelInfo`, `getLoadConfig`, `getBasePredictionConfig`, `getInstanceProcessingState`, `estimateModelUsage` | 9 |
| `llm` | channels `predict`, `completeRawText`; RPCs `applyPromptTemplate`, `tokenize`, `countTokens`, `preloadDraftModel` | 6 |
| `embedding` | RPCs `embedString`, `tokenize`, `countTokens` | 3 |
| `system` | RPCs `listDownloadedModels`, `listDownloadedModelVariants`, `notify`, `version`, `setExperimentFlag`, `getExperimentFlags`, `startHttpServer`, `stopHttpServer`, `info`, `requestShutdown`; channel `alive` | 11 |
| `files`, `repository`, `plugins`, `runtime`, `diagnostics` | file uploads, Hub search and downloads, plugin install and run, runtime engine management, log streaming | 5 + 24 + 20 + 7 + 1 |

The SDK's own README example is:

```ts
const client = new LMStudioClient();
const model = await client.llm.model("llama-3.2-1b-instruct");
const result = await model.respond("What is the meaning of life?");
```

That needs only `llm` → `getOrLoad` (channel: `creationParameter {identifier, loadConfigStack}`; server sends
`alreadyLoaded`, or `startLoading` → `loadProgress`* → `loadSuccess`; client may send `cancel`) and `llm` → `predict`
(channel: `creationParameter {modelSpecifier, history, predictionConfigStack, fuzzyPresetIdentifier?,
ignoreServerSessionConfig?}`; server sends `fragment`*, `promptProcessingProgress`*, tool-call packets, then
`success {stats, modelInfo, loadModelConfig, predictionConfig}`; client may send `cancel`). Settings arrive as a
**KV config stack**: layers of `{fields: [{key, value}]}` with keys such as `llm.prediction.temperature` and
`llm.prediction.maxPredictedTokens`. A chat history is `{messages: [{role, content: [parts]}]}` with text, file and
tool-call parts. A model is named by `{type: "query", query}` or `{type: "instanceReference", instanceReference}`.

## 3. What serving it would mean for NEXUS

| Concern | Finding | Control NEXUS would need |
|---|---|---|
| Cross-site WebSocket hijacking | Browsers send no CORS preflight for WebSockets; any page could open `ws://127.0.0.1:<port>/llm` | Refuse any `Origin` that is not a local app origin (CWE-1385, CWE-346), as the management routes already do |
| Who may connect | `clientIdentifier` / `clientPasskey` are LM Studio's per-client pairing, not a user secret | Map the passkey to the runtime's management token when one is set; constant-time compare (CWE-306) |
| Code and downloads from the client | `plugins` installs and runs code; `repository` downloads; `files` uploads; `runtime` swaps engines | Do not serve these namespaces: close with a clear error (CWE-94, CWE-918, NIST CM-7) |
| Resource use | Unbounded channels, frames and histories | Caps on frame size (4 MiB, same as the REST body cap), open channels per socket, sockets per process, history length (CWE-400) |
| Pretending to be LM Studio | `/lmstudio-greeting` answers `{"lmstudio": true}` | Do not answer it: clients pass `baseUrl` explicitly. NEXUS does not claim to be another product |
| Deserialising client data | `superjson` reconstructs JS types | Accept `raw` JSON only; refuse `superjson` endpoints (CWE-502) |

## 4. Decision (auto-decided, owner prefers the recommended option)

**Build a minimal, opt-in subset natively** (same switch `NEXUS_LMSTUDIO_API=1`, same port as the REST layer):
`llm` and `embedding` namespaces with `getOrLoad`, `loadModel`, `unloadModel`, `listLoaded`, `getModelInfo`,
`predict`, `tokenize`, `countTokens`, `applyPromptTemplate`, `embedString`; `system` with `listDownloadedModels` and
`version`; everything else answers `rpcError` / `channelError` "not supported by NEXUS". Every predict goes through
the runtime's own chat path, as the REST layer does. The axum `ws` feature is already in the runtime's lock file
(used by the Domain XIV debugger), so no new crate is needed.

**Gate (unchanged):** the SDK's README example and its docs' chat and completion examples run unchanged against
NEXUS with only `baseUrl` set; `lms ls`, `lms ps`, `lms load`, `lms unload` work; a browser page on another origin
cannot connect. Python SDK (`lmstudio-python`, MIT) is expected to speak the same protocol; to be checked from its
source when the subset is built. PC check: `NTI-PC-3` adds the SDK example run.

**Not planned:** plugins, repository (Hub search and downloads go through NEXUS Desktop's own checked flow,
`NTI-31`/`NTI-32`), files, runtime engine swaps, server start/stop, experiment flags.
