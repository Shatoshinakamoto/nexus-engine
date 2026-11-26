# Desktop Command Center (`deprecated/`) — F-29 · F-30 · F-31

> **Deprecated on 2026-11-24.** At the owner's request, the apps on this page moved into the `deprecated/`
> folder on 2026-11-24. They are replaced by **NEXUS Desktop** (`claude-ui/` and `claude-rust/`), which is now the
> default desktop app. See [`docs/features/claude-desktop.md`](claude-desktop.md) for the current app and
> [`deprecated/README.md`](../../deprecated/README.md) for the old-path to new-path table. The apps on this page get
> no new features and are not shipped, but they still build and their tests still run in CI.
>
> | Old path | Path now |
> | --- | --- |
> | `desktop/electron/` | `deprecated/desktop-electron/` |
> | `desktop/rust/` | `deprecated/desktop-rust/` |
> | `desktop/README.md` | `deprecated/desktop-shells-README.md` |
> | `packages/nexus-desktop/` | `deprecated/nexus-desktop/` |
>
> The paths and commands on this page use the new locations. The test counts below were first measured at the old
> paths. After the move, on 2026-11-24, the tests were run again at the new paths: the Electron tests passed 84/84,
> `cargo test` for `deprecated/desktop-rust` passed 12/12, `deprecated/nexus-desktop/src-tauri` passed 2/2, and the
> `deprecated/nexus-desktop` workspace tests (34) passed as part of the root `npm test`.

## Overview

Two shells, one product, both deprecated since 2026-11-24 and not shipped. `deprecated/desktop-electron` was the
shipping shell until then; `deprecated/desktop-rust` (Tauri 2 + React/TypeScript) was its planned port, and NEXUS
Desktop (`claude-rust/`) replaced both. Both render the same sections,
support Google Material 3 translucent utility bars with selectable **Simple**
(consumer-friendly default) vs. **Advanced** (full developer/telemetry controls)
display modes plus **Drag-and-Drop customizable layouts**, and speak the same
`nexus-proxy` contract.

| Item | Value |
| --- | --- |
| Electron shell (deprecated, formerly the shipping shell) | `deprecated/desktop-electron` — Electron 33, vanilla ES2022 renderer (`7` tabs, `6` in Simple Mode: `Home`, `AI Models`, `Ask AI`, `Preferences`, `Learn`, `Apps, Councils & P2P`; opaque sticky Google Material 3 utility bar w/ `[ Simple \| Advanced ]` toggle, `4` layout presets + `Reset Layout`, draggable tab & card customizer w/ `↑`/`↓`, `Full/Half Width`, `Hide`/`+ Show` tray; `Unified Models` container classification, `Sliced Execution, Toolkits & P2P` w/ Autonomous 1B-Token Resource Governor & Policy Pool, Multi-User P2P Audit Sweep Planner, Multi-Runtime MCP Registry + `.nxmcp.json`/`.nxquorum.json` Importer + Community Quorums Hub + **Verify & Publish PR Composer**, Chat Quick Auto-Run Bar & Universal `4-Mode × Low–Ultra` Auto-Configurator + live `/nexus/config` tuning & `configReset`, `5` themes, Fourth Mode $M \times \#B$ Fit Calculator, Safe Diagnostic Summary Copy, `Ctrl+K` tab cycler) |
| Parallel Studio UI | `deprecated/nexus-desktop` — Loopback Studio (`127.0.0.1:11438`, sticky translucent topbar w/ `[ Simple \| Advanced ]` Display Mode switch persisted across reloads & `/api/desktop/settings` `uiMode` + `layoutConfig`, **Drag-and-Drop Layout Customizer** w/ draggable `⋮⋮` card handles & sidebar nav tabs, `↑`/`↓` keyboard reordering, `Full/Half Width` toggle, `Hide`/`+ Show` restore tray, and `4` curated layout presets; `8` views [`6` consumer views in Simple Mode, `8` full engineering views in Advanced], Persistent Sidebar Mode Ribbon, 5-Stage Pipeline Flow SVG, **Unified Model Collection & `.nxm`/`.nexus` Format Verifier**, Multi-Runtime Public MCP Registry w/ repo/branch sync + `.nxmcp.json` import + `Publish Public MCP Package` + Custom Builder w/ opt-in stdio JSON-RPC probe + SQLite registration, **`05 · Sliced Execution & P2P Swarm`** w/ **Autonomous 1B-Token Resource Governor & Allowed Execution Policy Pool** + **Multi-User P2P Full Audit Sweep Connector** + **Community Quorums Hub & Graphical Designer**, Universal `Low–Ultra` Auto-Run Bars, N9/M9 Analytic Roofline Device Tuner & Context Scaling SVG, `4×4` Hardware Auto-Configurator Matrix, `6` themes + `5` accents + UI scale, full Developer Control Plane live-synced with `/nexus/config` & `/v1/nexus/runtime/config` + `reset` + Live Config Diff, Configurable Domain Safeguards, Dual-Mode Wiki/Tutorials [`17` topics / `13` tutorials] & API Playground `v2.9.0` [`13` families]) · `34/34` tests (`src-tauri` headless `2/2`) |
| Port target | `deprecated/desktop-rust` — Tauri 2, pure-Rust backend (`12/12` headless tests, incl. `configGet`, `configPost`, `configReset`) + React 18 / TS frontend (`Simple \| Advanced` Display Mode toggle, React HTML5 Drag-and-Drop card & tab customizer w/ `↑`/`↓`, `Full/Half Width`, `Hide`/`+ Show` tray, and Layout Presets, `Unified Models` capabilities, `5` themes, persistent Quick Auto-Run Strip, live proxy tuning + `/nexus/config` reset, and `Sliced Execution, Toolkits & P2P` tab w/ 1B-Token Governor & P2P Audit Sweep) |
| Electron tests | `npm --prefix deprecated/desktop-electron test` → **84** `node:test` cases, no display |
| Browser preview | `python3 -m http.server 8090 --directory deprecated/desktop-electron/src/renderer` → `/preview.html` |
| Public registry | [`registry/README.md`](../../registry/README.md) (`20` curated multi-runtime MCP toolkits + `8` built-in/community quorums generated via `node scripts/generate-registry.mjs`) |
| Milestones | Electron shell (`84/84`) + Studio 8-tab Control Plane (`34/34`, `src-tauri` `2/2`) + `deprecated/desktop-rust` headless modules (`12/12`) implemented and tested; Vite frontend bundle install, `--features native-webview` Tauri GUI build, packaged installers, & real-display GTK/macOS launch remain environment-dependent |

---

## Screenshots

Captured from live headless Chromium (`1440×900`, zero console errors; `28` views total) connected to compiled `nexus-proxy --mock-ollama`, `nexus-runtime serve`, `deprecated/nexus-desktop`, and `deprecated/desktop-electron` `preview.html`:

### NexusEngineLLM Desktop Studio (`deprecated/nexus-desktop`)

| View | Capture | Highlights Observed |
|---|---|---|
| Consumer Simple Mode (Default Boot) | ![Studio Simple Mode](../screenshots/studio_00_simple_mode.png) | Sleek Google Material 3 topbar (`Simple \| Advanced`, `Layout: Balanced`, `Customize Layout`), clean `Chat`..`Preferences` nav without skipped numbers, and distraction-free `Ask AI` + `Quality / Speed` quick selector |
| Drag-and-Drop Workspace Customizer | ![Studio Layout Customizer](../screenshots/studio_00b_layout_customizer.png) | Draggable sidebar tabs & card `⋮⋮ Drag` toolbars, keyboard `↑`/`↓`, `Half/Full Width`, `Hide`, `Reset Layout`, and live `+ Show ...` hidden widget restore tray |
| Chat Studio, Mode Ribbon, Pipeline Flow & X-Ray | ![Chat Studio and X-Ray](../screenshots/studio_01_chat_xray.png) | Persistent Sidebar Mode Ribbon, Universal 4-Mode × `Low–Ultra` Bar (`HIGH`), live SSE turn, 5-Stage Pipeline Flow SVG & 6-section X-Ray |
| Unified Models & `.nxm` / `.nexus` Verifier | ![Models and Converter](../screenshots/studio_02_models_converter.png) | Consolidated Unified Model Collection (`safetensors-nx`, `1.58-bit-ternary`, `mamba-ssm`, `sliced-execution` badges), Universal Auto-Run strip (`ternary-hybrid · Group 64`), live `Runtime: ON`, Track 2 `.nexus`/`.nxm` converter & live format verifier (`/v1/nexus/format/verify`) |
| MCP Toolkit & Data Airlock | ![MCP Toolkit and Airlock](../screenshots/studio_03_mcp_airlock.png) | Airlock concept-map ingestion (`studio:sample_log`), tool sandbox & task graph |
| Public MCP Registry (`npx`/`uvx`/`docker`/`binary`), Importer & Publisher | ![Public Multi-Runtime MCP Registry](../screenshots/studio_03b_mcp_public_toolkits.png) | Repo/branch GitHub sync, `.nxmcp.json` import, live `PATH` badges, 1-click `+ Add Toolkit`, `Publish Public MCP Package` & custom builder w/ stdio probe |
| Hardware, Storage/GPU & 4×4 Matrix | ![Hardware and Benchmarks](../screenshots/studio_04_benchmarks.png) | CPU/SIMD/RAM/Storage/GPU Grid + 16-cell `4-Mode × Low–Ultra` Auto-Configurator Matrix |
| N9 / M9 "Tune for My Device" Preflight | ![Device Tuner and Scaling](../screenshots/studio_04b_device_tuner_scaling.png) | Honest `NOT_FEASIBLE_ON_THIS_PROFILE` verdict for `600B @ 100 tok/s`, estimated swarm node count & SVG analytic roofline chart |
| Sliced Execution `5.00T` Swarm & Heatmap | ![Fourth Mode 5.00T Swarm](../screenshots/studio_05a_fourth_mode_swarm.png) | Grown `5.00T` scale, Shared-Trunk vs Naive RAM SVG Gauge (`734.6 MiB`), 20% Cortical Heatmap & `nxcert_` receipt |
| Autonomous 1B-Token Governor & Policy Pool | ![Studio Autonomous 1B-Token Governor](../screenshots/studio_05f_governor_1b_p2p.png) | Target CPU `75%` / GPU `80%` / RAM `800 MiB`, `1,000,000,000` (`1B`) tokens (`Mamba Spatial Graph O(1)`), `Overload Auto-Re-Slice`, `Anti-Hallucination Diversity Guard`, and `5`-policy Allowed Execution Policy Pool auto-picking `random_weighted_hotspot` under `+94%` burst load |
| Multi-User P2P Full Audit Sweep Connector | ![Studio Multi-User P2P Audit Sweep](../screenshots/studio_05g_p2p_audit_sweep.png) | SSRF-guarded (`CWE-918`) LAN/Tailscale/Loopback peer registration (`peer-workstation-1`, `peer-alice-lan`) scheduling disjoint parallel audit waves (`600B`, `1B` tokens -> `150` solo steps accelerated `2x` to `75` network waves) |
| Configurable Safeguards (Profiles) | ![Configurable Safeguards](../screenshots/studio_05b_safeguards.png) | `authorized_pentest_lab` preset, plain-English descriptions, ON/OFF examples & scopes |
| Safeguards Core & Audit Receipt | ![Safeguards Dry-Run Evaluation](../screenshots/studio_05c_safeguards_eval.png) | Locked Immutable Core (`configurable: false`) + live `nxguard_` policy receipt |
| Community Quorums Hub & Topology Designer | ![Community Quorums Hub and Topology SVG](../screenshots/studio_05d_quorum_designer.png) | Browseable Community Quorums Hub w/ category & `#tag` filters, `@author`, host RAM fit badges, `.nxquorum.json` importer, live SVG slice topology & per-seat sliders |
| Publish to Community Quorums Workflow | ![Publish to Community Quorums](../screenshots/studio_05e_community_publish.png) | 4-Point Publish Readiness Checklist, `gh` CLI detection, SHA-256 verified `.nxquorum.json` bundle, local `registry/` merge staging, & GitHub Issue/PR links |
| Dual-Mode Wiki & Tutorials | ![Dual-Mode Wiki and Tutorials](../screenshots/studio_06_wiki_tutorials.png) | Offline Plain-English / In-Depth toggleable concepts (`17` topics incl. Autonomous 1B-Token Governing & P2P Audit Sweep) + `13` tutorials |
| Developer API Docs Playground | ![Developer API Docs](../screenshots/studio_07_api_docs.png) | Filterable `v2.9.0` contract catalog (`13` families) executing `HTTP 200` against loopback runtime |
| Settings, Themes & Auto-Configurator | ![Settings and Control](../screenshots/studio_08_settings_control.png) | `6` Themes, `5` Accents, UI Scale, Display Mode selector, Universal `4-Mode × Low–Ultra` Auto-Tuner & Preflight Advisor |
| Dev Control Plane (`Midnight Slate`) & Config Diff | ![Developer Control Plane Midnight Theme](../screenshots/studio_08b_dev_control_midnight.png) | Live `proxy: live synced` / `runtime: live synced` dials, `Reset Backend Defaults`, and Live vs. Auto-Preset Config Diff |

### NEXUS Command Center (`deprecated/desktop-electron`)

| View | Capture |
|---|---|
| Consumer Simple Mode (`Home` & Quick Start) | ![Electron Simple Mode](../screenshots/electron_00_simple_mode.png) |
| Drag-and-Drop Layout Customizer (`⋮⋮ Drag`, Restore Tray) | ![Electron Custom Layout](../screenshots/electron_00b_custom_layout.png) |
| Overview (`/health`, state summary, proxy logs) | ![Electron Overview](../screenshots/electron_01_overview.png) |
| Swarm Graph Topology Editor (`16 GB`, `kv q8`) | ![Electron Swarm Graph](../screenshots/electron_02_graph.png) |
| Chat — Persistent Quick `4-Mode × Low–Ultra` Auto-Run Bar | ![Electron Chat Quick Auto-Run](../screenshots/electron_02b_chat_quick_auto.png) |
| Offline Dual-Mode Wiki & API Reference | ![Electron Wiki and API Docs](../screenshots/electron_03_docs.png) |
| Settings — `Emerald Matrix`, Auto-Tuner & `/nexus/config` Reset | ![Electron Settings and Auto-Configurator](../screenshots/electron_04_settings_auto.png) |
| Sliced Execution, Toolkits & P2P — Multi-Runtime MCP & Custom Quorums | ![Electron Toolkits and Quorums](../screenshots/electron_05_toolkits_quorums.png) |
| Autonomous 1B-Token Governor & P2P Audit Sweep Planner | ![Electron Governor and P2P Sweep](../screenshots/electron_05b_governor_p2p.png) |

---

## 1. Process model

```
┌─────────────────────────── Electron main (Node) ───────────────────────────┐
│ supervisor.js ──spawn(shell:false)──▶ nexus-proxy (127.0.0.1:11435)        │
│ proxy-client.js ──fetch──▶ /health /nexus/state/summary /api/chat …        │
│ model-registry.js ──read-only fs──▶ ~/.ollama/models, ~/models, HF cache   │
│ catalog.js ──allow-listed https──▶ huggingface.co/api/models               │
│ toolkits.js ──no shell──▶ registry/{mcp-toolkits,community-quorums}.json   │
│ graph-session.js ──authoritative editor state──▶ swarm-graph.json          │
│ ipc-guard.js  (channel + action + payload allow-lists)                     │
├──────────────────────────── preload (contextBridge) ───────────────────────┤
│ window.nexus.{call,start,stop,status,logs,models,sources,search,plan,      │
│               graphGet,graphApply,toolkitsCatalog,quorumsManage,           │
│               openExternal,on}                                             │
├────────────────────────── renderer (sandboxed, no Node) ───────────────────┤
│ Overview · Models · Swarm graph · Chat · Settings · Wiki · Toolkits/Quorum│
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

**`src/lib/model-registry.js`** (the Rust twin is `deprecated/desktop-rust/src/models.rs`)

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
| `convert` | target format, calibration (none/svd/absmean/absmean+svd — label only: no code reads this field or passes it to a compiler call; the converter is Absmean round-to-nearest post-training quantisation with no calibration-data path. Tracked for the desktop redesign beside `UNX-DSK-08`; see `UNX-GAP-21` / `UNX-DOC-12`), keep-original toggle |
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

## 6. Tests (84 total cases verified via `npm --prefix deprecated/desktop-electron test`, `deprecated/desktop-electron/test/`)

| File | Cases | Covers |
| --- | --- | --- |
| `proxy-client.test.js` | 8 | defaults, loopback refusal, endpoints & `invokeWithHeaders` isolation, error mapping, timeout |
| `supervisor.test.js` | 8 | backoff, spawn args, loopback `healthUrl`, readiness timeouts, ring buffer, secret scrubbing, restart-then-fail |
| `ipc-guard.test.js` | 4 | channel/action allow-lists (incl. `configGet`, `configPost`, `configReset`, `toolkits:catalog`, `quorums:manage`), payload type and size limits |
| `main-wiring.test.js` | 2 | window/CSP/IPC wiring against a stubbed `electron`, preload surface incl. toolkit/quorum IPC checks |
| `model-registry.test.js` | 8 | classification, `-A3B`/`-A2.7B` MoE tagging, symlink skipping, missing roots, totals |
| `catalog.test.js` | 8 | source statuses, URL building, host allow-list, `.nxm`/`nexus-gguf` classification, plans |
| `graph.test.js` | 14 | defaults, clamping, edge rules, cycles, `unlinkNode`, validation, round-trip |
| `graph-session.test.js` | 5 | op dispatch, error non-destructiveness, persistence, corrupt file |
| `toolkits.test.js` | 2 | multi-runtime MCP validation (`npx`/`uvx`/`uv`/`npm`/`python`/`node`/`docker`/`go`/`rust`/`binary`), `CWE-78` shell-meta blocking, secret scrubbing, `raw.githubusercontent.com` SSRF guard, custom quorum CRUD/veto evaluation & Tab 07 DOM checks |
| `renderer.test.js` (+ Auto-Tuner/Themes/Docs) | 25 (84 total suite) | id/HTML/preview parity, Simple/Advanced Display Mode toggle & Graph fallback redirect, Drag-and-Drop Layout Customizer & preset persistence, tabs, scan, filter, search, plan, board, ops, multi-turn Chat + `#generateBtn` + `#quickAutoBar`, Overview `memories`/`failures`/`ps`/`v1/models`, offline Wiki/Tutorials/API Docs (incl. Configurable Safeguards & Auto-Tuner), Universal `4-Mode × Low–Ultra` Auto-Configurator + `configPost` + `configReset`, `5` themes, Fit Calculator, Safe Diagnostics Copy, `Ctrl+K` tab cycler |

## 7. F-27 — Parallel Studio/Tauri desktop surface

`deprecated/nexus-desktop` is the parallel loopback Studio implementation in the
integrated tree (`8` interactive views). It provides a persistent Sidebar Active
Mode Ribbon, Chat/Vision + Context Packer X-Ray (with Per-Turn Sparkline,
Hardware Envelope, 5-Stage NEXUS Pipeline Flow SVG, and 6-Section Budget SVG
visualizations), Model Library/Converter (incl. `.nxm` v2 discovery), Graphical
MCP Toolkit/Airlock/Task Graph plus **Tab 03 Multi-Runtime Public MCP Registry & Custom Builder**
(browsing curated & community `npx`, `uvx`, `uv`, `npm`, `python`, `node`, `docker`, `go`, `rust`,
and native `binary` MCP servers from [`registry/mcp-toolkits.json`](../../registry/mcp-toolkits.json),
reporting local `PATH` binary availability, syncing from `https://raw.githubusercontent.com` (`CWE-918`),
generating secret-scrubbed PR manifests & Gateway JSON, registering ToolCards to SQLite, and running
opt-in live stdio JSON-RPC `initialize` + `tools/list` probes), Hardware/Benchmarks (with Storage/Media, GPU/WGPU,
and CPU SIMD telemetry, Context Memory Scaling SVG comparison, a 16-cell
`4-Mode × Low–Ultra` Hardware Auto-Configurator Matrix, and N9/M9 Analytic
Roofline "Tune for My Device" preflight), live Fourth Mode & 5.00T Swarm sweeps
(`/v1/nexus/sweeps/step`, Shared-Trunk vs Naive RAM SVG gauge) plus **Tab 05 Community Quorums Hub & Graphical Designer** (browse/sync/filter Community Quorums by category/`#tag`/host-RAM-fit, `.nxquorum.json` import, live SVG Slice Topology diagram with dashed amber VETO gates, interactive Role Seat/Weight/Arbiter-Veto/Sim-Score sliders, Clean vs. Adversarial VETO presets, offline & `/v1/nexus/quorums/evaluate` deliberation simulator emitting `nxquorum_` receipts, and **Publish to Community Quorums** with 4-point Readiness Checklist, local `registry/` merge staging, & GitHub Issue/PR links paired with [`registry/community-quorums.json`](../../registry/community-quorums.json)), Configurable Domain Safeguards
Console (`/v1/nexus/safeguards*` with `summary`/`description`/ON-OFF examples, presets incl.
Authorized Pentest Lab Mode, scope allow-lists & locked sandbox core), Dual-Mode Wiki & Tutorials
(`15` topics, `11` tutorials), Developer API Docs (`12` families, `v2.7.0`), and Day-One
`Settings & Control` (Universal `Low–Ultra` Auto-Configurator across all 4 model modes,
`6` themes + `5` accent swatches + UI Scale `90%/100%/110%`, full live Developer Control Plane
syncing `GET/POST/reset` across `/nexus/config*`, `/v1/nexus/runtime/config*`,
`/v1/nexus/auto-configure`, and Live Config Diff table, hardware presets, Preflight Advisor,
Daemon Supervisor, SQLite WAL Pruner & SVG storage chart,
Secret-Scrubbed Diagnostics Export, `Ctrl+K` Command Palette) through a local web server (`33/33` unit/HTTP tests).
Its `src-tauri/` crate uses an optional `native-webview` Cargo feature (`--features native-webview`)
so headless builds pass `cargo test --manifest-path deprecated/nexus-desktop/src-tauri/Cargo.toml` (`2/2`)
without WebKitGTK while real GUI packaging targets can enable the native webview feature.
Its HTTP/SSE test suite is in `deprecated/nexus-desktop/tests/`. This is separate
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

## 8. “Tune for my device” workflow (N9 / M9 — Analytic Preflight Implemented; Empirical Multi-Round Calibration Remaining)

The desktop Studio now includes the **N9 / M9 Analytic Roofline Feasibility Preflight**
(`POST /v1/nexus/tune-for-device` via `crates/nexus-runtime/src/hardware.rs` and
`POST /api/desktop/tune-for-device` in Studio). Given target parameters (`modelSizeB`,
`targetTps`, `minContextTokens`, optional `preferredMode` and `maxRamBudgetMb`),
it evaluates all `4 Model Modes × 4 Low–Ultra Tiers`, computes theoretical optimistic
memory/storage bandwidth bounds, flags bottlenecks (`storage_streaming_bandwidth`,
`ram_budget_exceeded`, etc.), explicitly returns `NOT_FEASIBLE_ON_THIS_PROFILE` with
estimated swarm node count when single-host limits cannot meet a request (such as
`600B @ 100 tok/s`), and requires explicit user action to apply any winning candidate.

**Honest distinction**: this preflight reports **analytic upper bounds** (`analytic_optimistic_tps_bound`)
clearly labeled as estimates; automated multi-round empirical live model trials
measuring real tok/s variance and quality under user-approved workloads remain
separate from this analytic pass (use the opt-in live benchmark runner above for
HTTP streaming measurements). Detailed phases and exit criteria: [`NXLLM-ROADMAP.md`](../roadmap/NXLLM-ROADMAP.md) §6, N9.

## 9. Verification status (honest)

| Verify Check | Status |
| --- | --- |
| Electron logic + renderer tests | ✅ 84/84 pass locally (`npm --prefix deprecated/desktop-electron test`, incl. `Simple`/`Advanced` Display Mode toggle + Graph redirect safety, Drag-and-Drop Layout Customizer & preset persistence, `Toolkits & Quorums` tab + Multi-Runtime MCP Registry & Custom Quorum CRUD/veto logic, offline `Wiki & API Docs`, `#quickAutoBar` + Universal `4-Mode × Low–Ultra` Auto-Tuner + `configPost` + `configReset`, `5` themes, Overview `memories`/`failures`/`ps`/`v1/models`, Chat `#generateBtn` & `chatHistory`, `unlinkNode`, `invokeWithHeaders`, Fit Calculator `coreB`, Safe Diagnostics Copy, `Ctrl+K`) |
| Studio Web UI + HTTP integration tests | ✅ 33/33 pass locally (`npm --prefix deprecated/nexus-desktop test`, incl. `uiMode` [`simple`/`advanced`] & bounded `layoutConfig` persistence + HTML/JS assertions, Community Quorums Hub `/api/desktop/quorums/{sync,import,publish}` + `.nxquorum.json`/`.nxmcp.json` bundles + `CWE-798` secret-leak blocking + `generate-registry.mjs --merge && --check` staging, Multi-Runtime MCP Public Catalog, `CWE-78` shell-meta blocking, secret-scrubbed public `mcp-toolkits.json` generator, live stdio JSON-RPC `initialize`+`tools/list` probe, `raw.githubusercontent.com` SSRF guard, Custom & Community Quorum CRUD + VETO evaluation + built-in protection, Storage/GPU/CPU hardware detection, N9/M9 `/api/desktop/tune-for-device`, 16-cell `4-Mode × Low–Ultra` Matrix, `/api/desktop/auto-configure` + `/api/desktop/backend-config{,/reset}` live proxy/runtime sync, `6` themes / `5` accents / UI scale, CSRF guards, `//` SSRF collapse, sandbox env flags, daemon `/logs/clear`, `modelsDir` reset, Tab `08`, WAL Prune, X-Ray, `Ctrl+K`, API Catalog `v2.7.0`) |
| Browser preview of the identical markup | ✅ served from `src/renderer/preview.html` with synced mock bridge |
| `src-tauri` & `deprecated/desktop-rust` headless crates | ✅ `12/12` `deprecated/desktop-rust` unit tests (`models`, `catalog`, `graph`, `proxy_client` incl. `configPost`/`configReset`, `lib`) + `2/2` `src-tauri` headless tests pass locally without GTK (`deprecated/desktop-rust/frontend` TS/React UI written w/ `5` themes, persistent Quick Auto-Run Strip, `/nexus/config` reset, and `Toolkits & Quorums` tab; esbuild bundle verified; `--features native-webview` requires `webkit2gtk-4.1`) |
| Third-party MCP runtimes & community quorum PRs | ⚠️ Running third-party toolkits live requires their CLI runtimes (`npx`, `uvx`, `docker`, or native binaries) on `PATH`; missing executables render sample tool schemas safely instead of probing/spawning. Future cryptographic signing & reputation checks for community-contributed quorums remain planned roadmap items. |
| Real Electron window | ⚠️ not executed here — no display, no Xvfb, no GTK/NSS/GBM |
| Packaged installers | ⚠️ not built here; `electron-builder` targets configured |
| Live catalogue search | ⚠️ unit-tested with fixtures; the sandbox cannot reach huggingface.co or raw.githubusercontent.com |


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

These apps are deprecated. For everyday use, run NEXUS Desktop instead (`make desktop`, see
[`docs/features/claude-desktop.md`](claude-desktop.md)). To work on the old apps, use the commands below from the
repository root.

```bash
# Electron shell: install, start and run the headless logic tests (84 cases, no display needed)
npm --prefix deprecated/desktop-electron install
npm --prefix deprecated/desktop-electron start
npm --prefix deprecated/desktop-electron test

# The same Electron tests through the root scripts
npm run desktop:deprecated:test
make desktop-deprecated-test

# Browser preview of the Electron UI with demo data (dev only, loopback)
python3 -m http.server 8090 --bind 127.0.0.1 --directory deprecated/desktop-electron/src/renderer

# Tauri port and Studio scaffold: headless Rust tests (no WebKitGTK needed)
cargo test --manifest-path deprecated/desktop-rust/Cargo.toml
cargo test --manifest-path deprecated/nexus-desktop/src-tauri/Cargo.toml

# Studio web server on 127.0.0.1:11438 (npm workspace)
npm run build --workspace @nexus-engine/nexus-desktop
npm run start --workspace @nexus-engine/nexus-desktop
```

See [`deprecated/desktop-electron/README.md`](../../deprecated/desktop-electron/README.md) and
[`deprecated/desktop-shells-README.md`](../../deprecated/desktop-shells-README.md) for more detail. Note that
`npm run desktop:test` and `make desktop-test` now test NEXUS Desktop, not these apps.

## Dependencies

The Electron shell uses Node.js, Electron and a local `nexus-proxy` binary; the
optional catalog requires network access to its allow-listed service. Executing
custom or public registry MCP toolkits live requires the matching runtime CLI on `PATH` (`npx`, `uvx`, `uv`, `npm`, `python3`, `node`, `docker`, `go`, `cargo`, or native executable).

## Limitations

These apps are deprecated since 2026-11-24. They get no new features and are not shipped; known gaps below
will not be closed here. Use NEXUS Desktop ([`claude-desktop.md`](claude-desktop.md)) for new work.

Packaging, GTK/macOS real-window verification, full Vite bundle install for
`deprecated/desktop-rust/frontend`, automated multi-round empirical live-model calibration
for N9/M9, and decentralized cryptographic signing/reputation scoring for community-contributed
quorum/toolkit PRs remain separate from headless verification and analytic roofline preflight.

## Troubleshooting

If the UI cannot connect, inspect supervisor logs and verify the proxy binary
path and local port. A missing model directory is reported as an empty or
partial inventory rather than proof that models were converted successfully.
