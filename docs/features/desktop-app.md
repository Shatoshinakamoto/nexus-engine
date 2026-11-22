# Desktop Command Center (`desktop/`) — F-29 · F-30 · F-31

## Overview

Two shells, one product. `desktop/electron` ships today; `desktop/rust`
(Tauri 2 + React/TypeScript) is the port target. Both render the same five
sections and speak the same `nexus-proxy` contract.

| Item | Value |
| --- | --- |
| Shipping shell | `desktop/electron` — Electron 33, vanilla ES2022 renderer (`6` tabs incl. offline `Wiki & API Docs`, Fourth Mode $M \times \#B$ Fit Calculator, Safe Diagnostic Summary Copy, `Ctrl+K` tab cycler) |
| Parallel Studio UI | `packages/nexus-desktop` — Loopback Studio (`127.0.0.1:11438`, `8` views incl. `Fourth Mode & 5T Swarm`, `Dual-Mode Wiki & Tutorials`, `Developer API Docs`, `Settings & Control`) · `29/29` tests (`src-tauri` headless `1/1`) |
| Port target | `desktop/rust` — Tauri 2, Rust backend, React 18 + TS frontend |
| Electron tests | `npm --prefix desktop/electron test` → **76** `node:test` cases, no display |
| Browser preview | `python3 -m http.server 8090 --directory desktop/electron/src/renderer` → `/preview.html` |
| Milestones | Electron shell + model catalog + graph + offline Wiki/API Docs + Studio 8-tab Day-One Control Plane implemented and tested; packaged installers, `--features native-webview` Tauri GUI build, & real-display GTK/macOS launch remain environment-dependent |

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

## 6. Tests (74 total cases verified via `npm --prefix desktop/electron test`, `desktop/electron/test/`)

| File | Cases | Covers |
| --- | --- | --- |
| `proxy-client.test.js` | 8 | defaults, loopback refusal, 9 endpoints, error mapping, timeout |
| `supervisor.test.js` | 7 | backoff, spawn args, readiness, ring buffer, shutdown, restart-then-fail |
| `ipc-guard.test.js` | 4 | channel/action allow-lists, payload type and size limits |
| `main-wiring.test.js` | 2 | window/CSP/IPC wiring against a stubbed `electron`, preload surface |
| `model-registry.test.js` | 7 | classification, symlink skipping, missing roots, totals |
| `catalog.test.js` | 8 | source statuses, URL building, host allow-list, normalisation, plans |
| `graph.test.js` | 12 | defaults, clamping, edge rules, cycles, validation, round-trip |
| `graph-session.test.js` | 5 | op dispatch, error non-destructiveness, persistence, corrupt file |
| `renderer.test.js` (+ Wiki/Fit/Diag additions) | 15+ (74 total suite) | id/HTML contract, tabs, scan, filter, search, plan, board, ops, payloads, settings, offline Wiki/API Docs, Fourth Mode $M \times \#B$ Fit Calculator, Safe Diagnostics Copy, `Ctrl+K` tab cycler |

## 7. F-27 — Parallel Studio/Tauri desktop surface

`packages/nexus-desktop` is the parallel loopback Studio implementation in the
integrated tree (`8` interactive views). It provides Chat/Vision + Context Packer X-Ray,
Model Library/Converter (incl. `.nxm` v2 discovery), Graphical MCP Toolkit/Airlock/Task Graph,
Hardware/Benchmarks, live Fourth Mode & 5.00T Swarm sweeps (`/v1/nexus/sweeps/step`),
Dual-Mode Wiki & Tutorials, Developer API Docs, and Day-One `Settings & Control`
(hardware presets, Preflight Advisor, persistent loopback settings, Daemon Supervisor,
SQLite WAL Pruner, Secret-Scrubbed Diagnostics Export, `Ctrl+K` Command Palette, Onboarding,
themes/compact density) through a local web server (`29/29` unit/HTTP tests).
Its `src-tauri/` crate uses an optional `native-webview` Cargo feature (`--features native-webview`)
so headless builds pass `cargo test --manifest-path packages/nexus-desktop/src-tauri/Cargo.toml` (`1/1`)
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

| Check | Status |
| --- | --- |
| Electron logic + renderer tests | ✅ 76/76 pass locally (`npm --prefix desktop/electron test`, incl. offline `Wiki & API Docs`, Overview inspect/prune, Fit Calculator `coreB` fix, Safe Diagnostics Copy, `Ctrl+K`) |
| Studio Web UI + HTTP integration tests | ✅ 29/29 pass locally (`npm --prefix packages/nexus-desktop test`, incl. Tab `08 Settings & Control`, Daemons, `externalOnline`/`restartRequired`, WAL Prune, Diagnostics, X-Ray, `Ctrl+K`, `/api/desktop/wiki` & `/api/desktop/api-catalog` v2.2.0) |
| Browser preview of the identical markup | ✅ served from `src/renderer/preview.html` with a mock bridge |
| `src-tauri` headless crate check | ✅ 1/1 passes locally (`cargo test --manifest-path packages/nexus-desktop/src-tauri/Cargo.toml` for `is_loopback_endpoint` / `sidecar_launch_args`; `--features native-webview` requires `libsoup-3.0`/WebKitGTK and was not compiled here) |
| Real Electron window | ⚠️ not executed here — no display, no Xvfb, no GTK/NSS/GBM |
| Packaged installers | ⚠️ not built here; `electron-builder` targets configured |
| Live catalogue search | ⚠️ unit-tested with fixtures; the sandbox cannot reach huggingface.co |
| Rust/Tauri port (`desktop/rust`) | 🟡 model registry (`src/models.rs`) supports `.nxm` (`nxm-v2`) & passes `4/4` unit tests via `rustc --test`, and `src/main.rs` adds `try_wait()` dead-child detection + `USERPROFILE`/cache roots; full Tauri Cargo binary link fails here without `javascriptcoregtk-4.1` (`webkit2gtk-4.1`) dev libraries — see `desktop/rust/README.md` |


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
