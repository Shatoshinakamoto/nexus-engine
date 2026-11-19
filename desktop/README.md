# NEXUS Command Center — desktop shells and Studio

The `desktop/` umbrella keeps the requested Electron/Rust split. A separate
`packages/nexus-desktop` Studio implementation also exists in the integrated
repository; it is a parallel surface, not yet merged into the two-shell shared
contract below. Avoid claiming feature parity among all three until the
integration milestone is verified.

The Electron and `desktop/rust` shells target the same five sections —
**Overview, Models, Swarm graph, Chat, Settings** — over the `nexus-proxy`
contract. `packages/nexus-desktop` adds a broader standalone Studio prototype and
Tauri scaffold, with its own API and tests.

```
desktop/
├── electron/        # shipping shell today — vanilla JS + Electron 33
│   ├── src/main.js            window, tray, menu, IPC + supervisor
│   ├── src/preload.js         allow-listed contextBridge
│   ├── src/lib/               supervisor, proxy-client, ipc-guard,
│   │                          model-registry, catalog, graph, graph-session
│   ├── src/renderer/          index.html, app.js, styles.css, preview.html
│   └── test/                  68 node:test cases (no Electron, no display)
└── rust/            # port target — Tauri 2 + Rust backend + React/TypeScript
    ├── src/                   main.rs (commands), models.rs (scan + formats)
    └── frontend/              React + TS + Vite, typed command wrapper
```

## Which shell is which

| | `desktop/electron` | `desktop/rust` |
| --- | --- | --- |
| Status | **Shipped / logic-tested** — 68 automated tests green | **Scaffold** — code written, not yet compiled here |
| Runtime | Electron 33 (Chromium + Node) | Tauri 2 (system WebView + Rust) |
| Frontend | Vanilla ES2022, no build step | React 18 + TypeScript + Vite |
| Process control | `child_process` supervisor in `src/lib/supervisor.js` | `std::process::Command` commands in `src/main.rs` |
| Bundle size | ~90 MB baseline | ~10 MB baseline (system WebView) |
| Distribution | AppImage / dmg / nsis via `electron-builder` | AppImage / dmg / nsis via `tauri-bundler` |

`packages/nexus-desktop` is a separate loopback Studio implementation with its
own server/API and Tauri scaffold. It is not yet wired into this two-shell
contract; see [`docs/features/desktop-app.md`](../docs/features/desktop-app.md)
(F-27) for its status and boundaries.

Why keep both: the Electron build ships now, the Tauri build is the long-term
target for a smaller footprint and a Rust-native backend that can call
`nexus-ir` / `nexus-ternary-kernels` directly instead of shelling out.

## Shared contract (do not fork it)

Both shells must expose exactly these capabilities:

1. **Supervise** `nexus-proxy` on `127.0.0.1:11435` (health polling, bounded
   restarts, log ring buffer, `SIGTERM` → `SIGKILL`).
2. **Proxy calls** through `/health`, `/nexus/state/summary`, `/api/chat`,
   `/v1/chat/completions`, `/api/embed`, `/api/tags`,
   `/nexus/airlock/ingest`, `/nexus/tools/execute`,
   `/nexus/workflows/execute`.
3. **Model discovery** — read-only scan of `~/.ollama/models`, `~/models`,
   `~/.cache/huggingface/hub`, `~/.lmstudio/models`, `~/.cache/nexus/models`
   (override with `NEXUS_MODEL_DIRS`), classifying `gguf`, `safetensors`,
   `nexus-ternary`, `onnx`, `pytorch`, `numpy`, `raw`.
4. **Catalog** — Ollama, Hugging Face, Mamba/SSM, NEXUS ternary registry, with
   allow-listed egress hosts and an explicit pull → inspect → convert →
   register → serve plan.
5. **Swarm graph** — `source`, `router` (MoE), `cluster`, `convert`, `runtime`,
   `sink` nodes; immutable edits, cycle rejection, validation, JSON persistence.

The JavaScript implementation of (3)–(5) is the reference; `desktop/rust` is
being ported to match it, not the other way around.

## Running the Electron shell

```bash
npm --prefix desktop/electron install     # Electron dev dependency
npm --prefix desktop/electron start
npm --prefix desktop/electron test        # 68 tests, no display needed
```

Browser preview of the same UI with demo data (no Electron required):

```bash
python3 -m http.server 8090 --directory desktop/electron/src/renderer
# open http://127.0.0.1:8090/preview.html
```

## Running the Tauri shell (once the toolchain is available)

```bash
cargo install tauri-cli --version "^2"
cd desktop/rust
cargo tauri dev            # or: cargo test  (models::scan_root unit tests)
```

Neither `cargo` nor a system WebKit is available in the current build
environment, so the Rust shell is **unverified** — see `rust/README.md` for the
exact status of every file.
