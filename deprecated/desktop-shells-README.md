# NEXUS Command Center — desktop shells and Studio

The `desktop/` umbrella keeps the requested Electron/Rust split. A separate
`deprecated/nexus-desktop` Studio implementation also exists in the integrated
repository; it is a parallel surface, not yet merged into the two-shell shared
contract below. Avoid claiming feature parity among all three until the
integration milestone is verified.

The Electron and `deprecated/desktop-rust` shells target the same five sections —
**Overview, Models, Swarm graph, Chat, Settings** — over the `nexus-proxy`
contract. `deprecated/nexus-desktop` adds a broader standalone Studio prototype and
Tauri scaffold, with its own API and tests.

```
desktop/
├── electron/        # shipping shell today — vanilla JS + Electron 33
│   ├── src/main.js            window, tray, menu, IPC + supervisor
│   ├── src/preload.js         allow-listed contextBridge
│   ├── src/lib/               supervisor, proxy-client, ipc-guard,
│   │                          model-registry, catalog, graph, graph-session
│   ├── src/renderer/          index.html, app.js, styles.css, preview.html
│   └── test/                  80 node:test cases (no Electron, no display)
└── rust/            # headless-tested Tauri 2 port — Rust backend + React/TypeScript
    ├── src/                   main.rs, lib.rs, models.rs, catalog.rs, graph.rs, proxy_client.rs
    └── frontend/              React + TS + Vite, interactive 5-tab UI + typed command wrapper
```

## Which shell is which

| | `deprecated/desktop-electron` | `deprecated/desktop-rust` |
| --- | --- | --- |
| Status | **Shipped / logic-tested** — 80 automated tests green (`6` tabs incl. offline Wiki/API Docs & Fit Calculator) | **Headless Rust tested (`12/12`)** — pure-Rust modules pass Cargo tests + React/TS UI written; Vite bundle requires `npm install` & `--features native-webview` needs OS WebKitGTK |
| Runtime | Electron 33 (Chromium + Node) | Tauri 2 (system WebView + Rust) |
| Frontend | Vanilla ES2022, no build step | React 18 + TypeScript + Vite |
| Process control | `child_process` supervisor in `src/lib/supervisor.js` | `ProxyProcess` launch/reap in `src/lib.rs` & Tauri commands in `src/main.rs` |
| Bundle size | ~90 MB baseline | ~10 MB baseline (system WebView) |
| Distribution | AppImage / dmg / nsis via `electron-builder` | AppImage / dmg / nsis via `tauri-bundler` |

`deprecated/nexus-desktop` is a parallel loopback Studio implementation (`30/30` tests + `2/2` headless `src-tauri` tests) with its
own server/API and Tauri scaffold. It complements this two-shell
contract; see [`docs/features/desktop-app.md`](../docs/features/desktop-app.md)
(F-27) for its status and boundaries.

Why keep both: the Electron build ships now, the Tauri build is the long-term
target for a smaller footprint and a Rust-native backend that can call
`nexus-ir` / `nexus-ternary-kernels` directly instead of shelling out.

## Shared contract (do not fork it)

Both shells expose the shared capabilities (while Electron adds the offline Wiki & API Docs view):

1. **Supervise** `nexus-proxy` on `127.0.0.1:11435` (health polling, bounded
   restarts, log ring buffer, `SIGTERM` → `SIGKILL` / `Drop` cleanup).
2. **Proxy calls** through `/health`, `/nexus/state/summary`, `/nexus/memories*`,
   `/nexus/failures*`, `/api/chat`, `/api/generate`, `/v1/chat/completions`,
   `/v1/models`, `/api/embed`, `/api/tags`, `/api/ps`, `/nexus/airlock/ingest`,
   `/nexus/tools/execute`, `/nexus/workflows/execute`.
3. **Model discovery** — read-only scan of `~/.ollama/models`, `~/models`,
   `~/.cache/huggingface/hub`, `~/.lmstudio/models`, `~/.cache/nexus/models`
   (override with `NEXUS_MODEL_DIRS` or UI roots), classifying `gguf`, `safetensors`,
   `nexus-ternary`, `onnx`, `pytorch`, `numpy`, `raw` (with `.nxm` v2 hints).
4. **Catalog** — Ollama, Hugging Face, Mamba/SSM, NEXUS ternary registry (`nexus-gguf`, `nxm-v2`), with
   allow-listed egress hosts and an explicit pull → inspect → convert →
   register → serve plan.
5. **Swarm graph** — `source`, `router` (MoE), `cluster`, `convert`, `runtime`,
   `sink` nodes; immutable edits, cycle rejection, `unlinkNode`, validation, JSON persistence.

## Running the Electron shell

```bash
npm --prefix deprecated/desktop-electron install     # Electron dev dependency
npm --prefix deprecated/desktop-electron start
npm --prefix deprecated/desktop-electron test        # 80 tests, no display needed
```

Browser preview of the same UI with demo data (no Electron required):

```bash
python3 -m http.server 8090 --directory deprecated/desktop-electron/src/renderer
# open http://127.0.0.1:8090/preview.html
```

## Running the Tauri shell

```bash
cargo test --manifest-path deprecated/desktop-rust/Cargo.toml   # 12 headless Rust unit tests (no WebKitGTK needed)
npm --prefix deprecated/desktop-rust/frontend install && npm --prefix deprecated/desktop-rust/frontend run build
cargo install tauri-cli --version "^2"
# On desktop hosts with system WebKitGTK / WebView2 / WebKit:
cargo tauri dev -- --features native-webview
```

Because a system WebKitGTK runtime/display is unavailable in headless Linux containers, full `--features native-webview` GUI launch remains **unverified** here — see [`rust/README.md`](rust/README.md) for the exact checklist.
