# Desktop Command Center (`desktop/`) — F-29 · F-30 · F-31

## Overview

Two shells, one product. `desktop/electron` ships today; `desktop/rust`
(Tauri 2 + React/TypeScript) is the port target. Both render the same five
sections and speak the same `nexus-proxy` contract.

| Item | Value |
| --- | --- |
| Shipping shell | `desktop/electron` — Electron 33, vanilla ES2022 renderer (`6` tabs incl. offline `Wiki & API Docs`, Universal `4-Mode × Low–Ultra` Auto-Configurator + live `/nexus/config` tuning, `5` selectable themes, Fourth Mode $M \times \#B$ Fit Calculator, Safe Diagnostic Summary Copy, `Ctrl+K` tab cycler) |
| Parallel Studio UI | `packages/nexus-desktop` — Loopback Studio (`127.0.0.1:11438`, `8` views incl. Universal `Low–Ultra` Auto-Run Bars across modes, `4×4` Hardware Auto-Configurator Matrix w/ RAM/Storage/GPU/CPU telemetry, `6` themes + `5` accents + UI scale, full Developer Control Plane live-synced with `/nexus/config` & `/v1/nexus/runtime/config`, Configurable Domain Safeguards, Dual-Mode Wiki/Tutorials & API Playground `v2.4.0`) · `32/32` tests (`src-tauri` headless `2/2`) |
| Port target | `desktop/rust` — Tauri 2, pure-Rust backend (`12/12` headless tests, incl. `configGet`/`configPost`) + React 18 / TS frontend (with `5` themes and Universal `4-Mode × Low–Ultra` Auto-Configurator) |
| Electron tests | `npm --prefix desktop/electron test` → **81** `node:test` cases, no display |
| Browser preview | `python3 -m http.server 8090 --directory desktop/electron/src/renderer` → `/preview.html` |
| Milestones | Electron shell (`81/81`) + Studio 8-tab Control Plane (`32/32`, `src-tauri` `2/2`) + `desktop/rust` headless modules (`12/12`) implemented and tested; Vite frontend bundle install, `--features native-webview` Tauri GUI build, packaged installers, & real-display GTK/macOS launch remain environment-dependent |

---

## Screenshots

Captured from live headless Chromium (`1440×900`, zero console or network errors) connected to compiled `nexus-proxy --mock-ollama`, `nexus-runtime serve` with `.nexus` models, `packages/nexus-desktop`, and `desktop/electron` `preview.html`:

### NexusEngineLLM Desktop Studio (`packages/nexus-desktop`)

| View | Capture | Highlights Observed |
|---|---|---|
| Chat Studio, Low–Ultra Bar & X-Ray | ![Chat Studio and X-Ray](../screenshots/studio_01_chat_xray.png) | Universal 4-Mode × `Low–Ultra` Bar (`HIGH`), live SSE turn, Sparkline/Envelope SVGs & 6-section X-Ray |
| Models & `.nexus` Converter | ![Models and Converter](../screenshots/studio_02_models_converter.png) | Discovered `mixtral-moe` & `qwen-demo-ternary` `.nexus` models, Auto-Policy Strip & Track 2 converter |
| MCP Toolkit & Data Airlock | ![MCP Toolkit and Airlock](../screenshots/studio_03_mcp_airlock.png) | Airlock concept-map ingestion (`studio:sample_log`), tool sandbox & task graph |
| Hardware, Storage/GPU & 4×4 Matrix | ![Hardware and Benchmarks](../screenshots/studio_04_benchmarks.png) | 6-Card CPU/SIMD/RAM/Storage/GPU Grid + 16-cell `4-Mode × Low–Ultra` Auto-Configurator Matrix & SVG charts |
| Fourth Mode `5.00T` Swarm & Heatmap | ![Fourth Mode 5.00T Swarm](../screenshots/studio_05a_fourth_mode_swarm.png) | Grown `5.00T` scale, Shared-Trunk vs Naive RAM SVG Gauge (`734.6 MiB`), 20% Cortical Heatmap & `nxcert_` receipt |
| Configurable Safeguards (Profiles) | ![Configurable Safeguards](../screenshots/studio_05b_safeguards.png) | `authorized_pentest_lab` preset, plain-English descriptions, ON/OFF examples & scopes |
| Safeguards Core & Audit Receipt | ![Safeguards Dry-Run Evaluation](../screenshots/studio_05c_safeguards_eval.png) | Locked Immutable Core (`configurable: false`) + live `nxguard_` policy receipt |
| Dual-Mode Wiki & Tutorials | ![Dual-Mode Wiki and Tutorials](../screenshots/studio_06_wiki_tutorials.png) | Offline Plain-English / In-Depth toggleable concepts (`11` topics incl. Auto-Tuner & Safeguards) + `7` tutorials |
| Developer API Docs Playground | ![Developer API Docs](../screenshots/studio_07_api_docs.png) | Filterable `v2.4.0` contract catalog executing `HTTP 200` against loopback runtime |
| Settings, Themes & Auto-Configurator | ![Settings and Control](../screenshots/studio_08_settings_control.png) | `6` Themes, `5` Accents, UI Scale, Universal `4-Mode × Low–Ultra` Auto-Tuner & Preflight Advisor |
| Dev Control Plane (`Midnight Slate`) | ![Developer Control Plane Midnight Theme](../screenshots/studio_08b_dev_control_midnight.png) | Live `proxy: live synced` / `runtime: live synced` developer dials, SQLite SVG chart & diagnostics |

### NEXUS Command Center (`desktop/electron`)

| View | Capture |
|---|---|
| Overview (`/health`, state summary, proxy logs) | ![Electron Overview](../screenshots/electron_01_overview.png) |
| Swarm Graph Topology Editor (`16 GB`, `kv q8`) | ![Electron Swarm Graph](../screenshots/electron_02_graph.png) |
| Offline Dual-Mode Wiki & API Reference | ![Electron Wiki and API Docs](../screenshots/electron_03_docs.png) |
| Settings — `Emerald Matrix` Theme, `4-Mode × Low–Ultra` Auto-Tuner & `/nexus/config` | ![Electron Settings and Auto-Configurator](../screenshots/electron_04_settings_auto.png) |

---

## 1. Process model

```
┌─────────────────────────── Electron main (Node) ───────────────────────────┐
│ supervisor.js ──spawn(shell:false)──▶ nexus-proxy (127.0.0.1:11435)        │
│ proxy-client.js ──fetch──▶ /health /nexus/state/summary /api/chat …        │
│ model-registry.js ──read-only fs──▶ ~/.ollama/models, ~/models, HF cache   │
│ catalog.js ──allow-listed https──▶ huggingface.co/api/models               │
│ graph-session.js ──authoritative editor state──▶ swarm-graph.json          │
│ ipc-guard.js  (channel + action + payload allow-lists)                     │
├──────────────────────────── preload (contextBridge) ───────────────────────┤
│ window.nexus.{call,start,stop,status,logs,models,sources,search,plan,      │
│               graphGet,graphApply,openExternal,on}                         │
├────────────────────────── renderer (sandboxed, no Node) ───────────────────┤
│ Overview · Models · Swarm graph · Chat · Settings · Wiki & API Docs        │
└────────────────────────────────────────────────────────────────────────────┘
```

The renderer never opens a socket and never mutates the graph directly: it sends
operations and renders snapshots.

## 2. Supervisor & client contract

| Behaviour | Detail (`src/lib/supervisor.js`, `proxy-client.js`) |
| --- | --- |
| Spawn | `spawn(binary, args, { shell:false, stdio:['ignore','pipe','pipe'] })` |
| Readiness | polls `GET /health` (default 250 ms interval, 10 s timeout) |
| Restarts | exponential backoff `500ms · 2^(n-1)` capped at 15 s, max 3, then `failed` |
| Logs | ring buffer, default 400 entries, `{ at, stream, line }` |
| Shutdown | `SIGTERM`, then `SIGKILL` after 3 s |
| Endpoints | all 9 proxy routes; loopback-only unless `allowRemote` is explicit |
| Errors | `ProxyError { message, status, body }`; non-JSON bodies preserved as `{raw}` |

## 3. F-30 — Model discovery, catalog and conversion planning

**`src/lib/model-registry.js`** (the Rust twin is `desktop/rust/src/models.rs`)

- Read-only walk of `~/.ollama/models`, `~/models`, `~/.cache/huggingface/hub`,
  `~/.lmstudio/models`, `~/.cache/nexus/models`; `NEXUS_MODEL_DIRS` overrides.
- Never follows symlinks; depth ≤ 6; ≤ 5000 entries per root; errors are
  collected, never thrown.
- Classifies `gguf`, `safetensors`, `nexus-ternary`, `onnx`, `pytorch`, `numpy`,
  `raw`; marks which formats the converter can consume
  (`nexus-ternary` is already converted) and returns an advisory architecture
  hint (llama / qwen / moe / mamba / …) for display only.
- Returns an inventory summary: count, total bytes, convertible count, per-format
  histogram.

**`src/lib/catalog.js`** — sources are described honestly:

| Source | Status | Transport |
| --- | --- | --- |
| Ollama | live | local daemon `/api/pull`; browsing opens ollama.com |
| Hugging Face | live | `huggingface.co/api/models` (allow-listed, 8 s abort, limit ≤ 50) |
| Mamba / SSM | experimental | Hugging Face filtered to `mamba`; **no state-space IR yet** |
| NEXUS ternary registry | planned | local `.nexus` files only; no public registry deployed |

`pullPlan()` returns the ordered path a model takes — pull → inspect → convert →
register → serve — as data (transport + host per step) so the UI can show it and
the runtime can later execute it. `assertHostAllowed()` runs before any socket,
and `shell:openExternal` accepts only `https:` on `ollama.com` /
`huggingface.co`.

## 4. F-31 — Swarm topology editor (MoE, cluster, routing)

`src/lib/graph.js` + `graph-session.js`.

| Node | Controls |
| --- | --- |
| `source` | model reference, format |
| `router` (MoE) | experts (2–64), top-k (1–16), routing temperature (0–2), capacity factor (0.5–4), load-balancing loss toggle |
| `cluster` | node count (1–64), partition strategy (tensor/pipeline/data), VRAM per node (1–128 GB), RAM-offload toggle |
| `convert` | target format, calibration (none/svd/absmean/absmean+svd), keep-original toggle |
| `runtime` | backend (auto/cpu/simd/wgpu), context tokens (512–131072), KV cache (f16/q8/q4), speculative decoding toggle |
| `sink` | port, SSE toggle |

Guarantees enforced in code and covered by tests:

- Operations return **new** graphs (immutability → trivial undo/redo later).
- Params are clamped to the field range, coerced, and unknown keys dropped.
- Edges: no self-links, no duplicates, no cycles (Kahn's algorithm), and a node
  must have the port being targeted.
- Validation returns `error` vs `warn` (missing source/sink/runtime, unconnected
  ports, empty model reference, top-k > experts, privileged port, duplicate
  ports) plus a topological order and per-type stats.
- JSON round-trip rebuilds ids (`n7` → `nextId 8`), restores defaults, drops
  dangling edges, and rejects unknown node types.
- The session persists to `swarm-graph.json` in Electron's `userData` after every
  successful operation; a corrupt file falls back to the in-memory graph.

## 5. Security posture

| Control | Implementation |
| --- | --- |
| Renderer isolation | `contextIsolation`, `sandbox`, no `nodeIntegration` |
| No remote content | only the bundled renderer loads; navigation blocked; `window.open` denied |
| CSP | `default-src 'none'; style-src 'self'; script-src 'self'; img-src 'self' data:; connect-src 'none'` |
| IPC allow-list | `ALLOWED_CHANNELS` + `PROXY_ACTIONS`; raw `request()` is not exposed |
| Payload ceiling | 1 MiB serialised JSON per proxy call |
| Filesystem | read-only, symlinks skipped, bounded walks |
| Egress | main process only, allow-listed hosts, `redirect: 'error'`, 8 s abort |
| Shell | `shell:false`, argument arrays only |

## 6. Tests (81 total cases verified via `npm --prefix desktop/electron test`, `desktop/electron/test/`)

| File | Cases | Covers |
| --- | --- | --- |
| `proxy-client.test.js` | 8 | defaults, loopback refusal, endpoints & `invokeWithHeaders` isolation, error mapping, timeout |
| `supervisor.test.js` | 8 | backoff, spawn args, loopback `healthUrl`, readiness timeouts, ring buffer, secret scrubbing, restart-then-fail |
| `ipc-guard.test.js` | 4 | channel/action allow-lists (incl. `configGet`, `configPost`), payload type and size limits |
| `main-wiring.test.js` | 2 | window/CSP/IPC wiring against a stubbed `electron`, preload surface |
| `model-registry.test.js` | 8 | classification, `-A3B`/`-A2.7B` MoE tagging, symlink skipping, missing roots, totals |
| `catalog.test.js` | 8 | source statuses, URL building, host allow-list, `.nxm`/`nexus-gguf` classification, plans |
| `graph.test.js` | 14 | defaults, clamping, edge rules, cycles, `unlinkNode`, validation, round-trip |
| `graph-session.test.js` | 5 | op dispatch, error non-destructiveness, persistence, corrupt file |
| `renderer.test.js` (+ Auto-Tuner/Themes/Docs) | 24 (81 total suite) | id/HTML/preview parity, tabs, scan, filter, search, plan, board, ops, multi-turn Chat + `#generateBtn`, Overview `memories`/`failures`/`ps`/`v1/models`, offline Wiki/Tutorials/API Docs (`v2.4` incl. Configurable Safeguards & Auto-Tuner), Universal `4-Mode × Low–Ultra` Auto-Configurator + `configPost`, `5` themes, Fit Calculator, Safe Diagnostics Copy, `Ctrl+K` tab cycler |

## 7. F-27 — Parallel Studio/Tauri desktop surface

`packages/nexus-desktop` is the parallel loopback Studio implementation in the
integrated tree (`8` interactive views). It provides Chat/Vision + Context Packer X-Ray
(with Per-Turn Sparkline, Hardware Envelope, and 6-Section Budget SVG visualizations),
Model Library/Converter (incl. `.nxm` v2 discovery), Graphical MCP Toolkit/Airlock/Task Graph,
Hardware/Benchmarks (with Storage/Media, GPU/WGPU, and CPU SIMD telemetry plus a 16-cell
`4-Mode × Low–Ultra` Hardware Auto-Configurator Matrix), live Fourth Mode & 5.00T Swarm sweeps
(`/v1/nexus/sweeps/step`, Shared-Trunk vs Naive RAM SVG gauge) plus Configurable Domain Safeguards
Console (`/v1/nexus/safeguards*` with `summary`/`description`/ON-OFF examples, presets incl.
Authorized Pentest Lab Mode, scope allow-lists & locked sandbox core), Dual-Mode Wiki & Tutorials
(`11` topics, `7` tutorials), Developer API Docs (`10` families, `v2.4.0`), and Day-One
`Settings & Control` (Universal `Low–Ultra` Auto-Configurator across all 4 model modes,
`6` themes + `5` accent swatches + UI Scale `90%/100%/110%`, full live Developer Control Plane
syncing `GET/POST /nexus/config`, `GET/POST /v1/nexus/runtime/config`, and `POST /v1/nexus/auto-configure`,
hardware presets, Preflight Advisor, Daemon Supervisor, SQLite WAL Pruner & SVG storage chart,
Secret-Scrubbed Diagnostics Export, `Ctrl+K` Command Palette) through a local web server (`32/32` unit/HTTP tests).
Its `src-tauri/` crate uses an optional `native-webview` Cargo feature (`--features native-webview`)
so headless builds pass `cargo test --manifest-path packages/nexus-desktop/src-tauri/Cargo.toml` (`2/2`)
without WebKitGTK while real GUI packaging targets can enable the native webview feature.
Its HTTP/SSE test suite is in `packages/nexus-desktop/tests/`. This is separate
from the Electron shell documented above, not a port already completed or a
shared implementation contract proven across both clients. Local packaging and
real model workflow verification remain outstanding.

The Studio Hardware/Benchmarks view can invoke opt-in live streaming HTTP
measurements for the configured local Ollama, proxy and/or native runtime
services. Enter model identifiers, a prompt and trial limits, then explicitly
run; results can be downloaded as JSON. Python 3 (`python3` on Unix, `python`
on Windows) and the repository benchmark script must be present. Calls are
sequential, capped to one live run per Studio server, and bounded by a 30-minute
process timeout. Optional controls request a 0.1–3600 second per-request worker
deadline, a before/after consistency check of server-reported catalog fields,
and exact matching of reported response model names. All are off by default.
Neither model-name nor catalog matching verifies model identity; the deadline
is not a whole-run limit and cannot ensure the backend stops. The UI labels
failed or incomplete checks and retains failed-run measurements only for diagnosis.
`POST /api/desktop/benchmark` accepts `requestDeadlineSeconds` (number),
`requireStableCatalog` and `requireResponseModel` (booleans) in live mode. Stop terminates the client benchmark process; on Unix normal
SIGTERM cleanup also stops an active deadline worker, but abrupt or platform
termination may not. The backend may continue the active inference request, and
canceled partial reports are not retained in the UI. Failed runs may return partial reports. Prompt text is sent
through stdin rather than the subprocess argument list and is omitted from the
report by default, but it is still sent to the selected services. The route uses
same-origin checks for browser requests and configured loopback targets only;
loopback access is not local-user authentication. Do not expose Studio to
untrusted users or networks.

The benchmark measures client-observed HTTP timings and uses server-reported
token counts. It does not verify inference, model/weight equivalence, output
quality or GPU use, and proxy prompt packing changes the workload. Its fixture
integration tests do not demonstrate actual model performance. Details and CLI:
[HTTP benchmark](../commands/benchmark-http.md). The Studio's optional synthetic
demonstration remains separate and is not a performance measurement. This live
view is not the adaptive tuner below and is not yet in the separate Electron
shell.

## 8. Planned — “Tune for my device” workflow (N9 / M9)

The desktop app is intended to let a user set a generation target such as 100
output tokens/second for a selected model, including models ranging from 1B to
600B parameters, then empirically find the best supported configuration for the
user's actual hardware. This is a future workflow, **not a current capability**.

The tuner will collect an opt-in local hardware profile, inspect model topology
and quantization, ask for context length / quality tolerance / memory and latency
limits, and run progressively more expensive benchmark rounds. Candidate settings
will be restricted to working runtime features (quantization, KV cache, context,
batch, thread count, GPU offload; later MoE expert routing and cluster placement).
It will report repeated measured tok/s and variance alongside quality, TTFT,
resource use, model/runtime hashes and configuration details, then require an
explicit user action before applying a recommendation.

A target-rate request is an objective, not a guarantee: the app must identify
resource or architecture bottlenecks and return “not feasible on this device”
when trials cannot meet the target within the user's quality/resource budget. A
600B / 100 tok/s request is an important infeasibility test case, not a claim that
ordinary hardware can achieve it. Estimates must be labelled separately from
measured trials; benchmarks are local by default, opt-in, cancellable and
resource-aware. Detailed phases and exit criteria: [`NXLLM-ROADMAP.md`](../roadmap/NXLLM-ROADMAP.md)
§6, N9.

## 9. Verification status (honest)

| Verify Check | Status |
| --- | --- |
| Electron logic + renderer tests | ✅ 81/81 pass locally (`npm --prefix desktop/electron test`, incl. offline `Wiki & API Docs`, Universal `4-Mode × Low–Ultra` Auto-Tuner + `configPost`, `5` themes, Overview `memories`/`failures`/`ps`/`v1/models`, Chat `#generateBtn` & `chatHistory`, `unlinkNode`, `invokeWithHeaders`, Fit Calculator `coreB`, Safe Diagnostics Copy, `Ctrl+K`) |
| Studio Web UI + HTTP integration tests | ✅ 32/32 pass locally (`npm --prefix packages/nexus-desktop test`, incl. Storage/GPU/CPU hardware detection, 16-cell `4-Mode × Low–Ultra` Matrix, `/api/desktop/auto-configure` + `/api/desktop/backend-config` live proxy/runtime sync, `6` themes / `5` accents / UI scale, CSRF guards, `//` SSRF collapse, sandbox env flags, daemon `/logs/clear`, `modelsDir` reset, Tab `08`, WAL Prune, X-Ray, `Ctrl+K`, API Catalog `v2.4.0`) |
| Browser preview of the identical markup | ✅ served from `src/renderer/preview.html` with synced mock bridge |
| `src-tauri` & `desktop/rust` headless crates | ✅ `12/12` `desktop/rust` unit tests (`models`, `catalog`, `graph`, `proxy_client` incl. `configPost`, `lib`) + `2/2` `src-tauri` headless tests pass locally without GTK (`desktop/rust/frontend` TS/React UI written w/ `5` themes & Universal `Low–Ultra` Auto-Tuner; esbuild bundle verified; `--features native-webview` requires `webkit2gtk-4.1`) |
| Real Electron window | ⚠️ not executed here — no display, no Xvfb, no GTK/NSS/GBM |
| Packaged installers | ⚠️ not built here; `electron-builder` targets configured |
| Live catalogue search | ⚠️ unit-tested with fixtures; the sandbox cannot reach huggingface.co |


## How it works

The Electron main process supervises the proxy and brokers allow-listed IPC;
the isolated renderer displays its responses. Model discovery is read-only and
graph changes go through the authoritative graph session described above.

## How it is secure

The controls in §5 address, among others, CWE-94 (code injection), CWE-22
(path traversal), and CWE-918 (server-side request forgery); they are aligned
with the input-validation and boundary principles of OWASP ASVS. They are not
an independent security certification.

## How to use it

Install the desktop dependencies, then follow `desktop/electron/README.md` to
start the shell. For headless logic tests run `npm --prefix desktop/electron test`.

## Dependencies

The Electron shell uses Node.js, Electron and a local `nexus-proxy` binary; the
optional catalog requires network access to its allow-listed service.

## Limitations

Packaging and real-window verification are separate from headless tests; the
Tauri implementation and automatic device tuning remain incomplete.

## Troubleshooting

If the UI cannot connect, inspect supervisor logs and verify the proxy binary
path and local port. A missing model directory is reported as an empty or
partial inventory rather than proof that models were converted successfully.
