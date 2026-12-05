# `deprecated/desktop-rust` — Tauri 2 shell (Rust + React/TypeScript)

> **Deprecated.** On 2026-11-24, at the owner's request, this port moved from `desktop/rust/` to
> `deprecated/desktop-rust/`. It gets no new features and is not shipped, but its Cargo tests still run in CI. The
> default desktop app is now NEXUS Desktop, described in
> [`docs/features/claude-desktop.md`](../../docs/features/claude-desktop.md). See
> [`deprecated/README.md`](../README.md) for the old-path to new-path table.

The port target for the Command Center: same five sections as the Electron
build, but on a Rust backend and the system WebView instead of bundling
Chromium.

## Status: pure-Rust backend tested (`12/12`); React UI written; Vite bundle & native-webview GUI packaging require host dependencies

| Item | State |
| --- | --- |
| `Cargo.toml`, `build.rs`, `tauri.conf.json` | `tauri` + `tauri-build` gated behind `--features native-webview` (`default = []`), so headless Cargo builds & tests run cleanly without WebKitGTK headers |
| `src/models.rs` | pure-std scanner + format classifier (`nxm-v2` + precise numeric `-A3B`/`-A2.7B` MoE tagging), mirrors `../desktop-electron/src/lib/model-registry.js` |
| `src/catalog.rs`, `src/graph.rs`, `src/proxy_client.rs`, `src/lib.rs` | pure-Rust ports of source catalog + pull plans, `SwarmGraph` + `GraphSession` cycle validation & persistence, pure-`TcpStream` loopback SSRF-guarded `nexus-proxy` client (`x-nexus-*` header capture), and `ProxyProcess` launch spec + `Drop` child reaper (`12/12` `cargo test` passing) |
| `src/main.rs` | CLI diagnostic entrypoint + `#[cfg(feature = "native-webview")]` Tauri v2 command handlers wired for health, models, catalog, graph, and proxy calls |
| `frontend/` | React 18 + TS + Vite (`App.tsx`, `api.ts`), interactive 6-tab Command Center (`Overview` w/ `/v1/models`, `Models + Catalog Planner`, `Swarm Graph`, `Chat & Tools` w/ multi-turn history + `/api/generate` + `/nexus/airlock/ingest`, `Fit & Settings` + Safe Diagnostics, and `Wiki & API Docs` incl. Configurable Safeguards) written alongside bundled `icons/icon.png` (Vite bundle requires `frontend/npm install`) |
| CI / GUI build | `cargo test` runs standalone (`12/12`); `--features native-webview` requires `webkit2gtk-4.1` / `libsoup-3.0` on Linux |

The pure-Rust modules (`models`, `catalog`, `graph`, `proxy_client`, `lib`) are compiled and unit-tested here; Vite frontend bundling and full GUI `tauri build` require an online npm registry / OS WebKit libraries.

## Build

Run these commands from this folder (`deprecated/desktop-rust/`). From the repository root, the tests are
`cargo test --manifest-path deprecated/desktop-rust/Cargo.toml`.

```bash
cargo test                 # 12 headless pure-Rust unit tests (no WebKitGTK needed)
npm --prefix frontend install && npm --prefix frontend run build
cargo install tauri-cli --version "^2"
cargo tauri dev -- --features native-webview   # needs webkit2gtk-4.1, libsoup-3.0
cargo tauri build -- --features native-webview
```

## Port checklist

- [x] `cargo test` green headlessly (`12/12` across `models`, `catalog`, `graph`, `proxy_client`, `lib`)
- [x] `scan_models` mirrors the JS registry rules and avoids `-awq`/`-alpha` MoE false positives
- [x] pure-std `proxy_client` (`TcpStream`) with loopback guard and header capture
- [x] `ProxyProcess` child launch validation & `Drop` reaper in `src/lib.rs`
- [x] `graph.rs` ported: node catalogue, Kahn cycle checks, integer port coercion, `unlinkNode`, JSON persistence
- [x] 256×256 RGBA PNG app icons generated for `deprecated/desktop-rust/icons/icon.png` & `deprecated/nexus-desktop/src-tauri/icons/icon.png`
- [x] React 6-tab UI (`src/App.tsx` + `src/api.ts` written with full Electron parity) *(Superseded 2026-11-24 / no longer aligned with project scope: replaced by active NEXUS Desktop in `claude-rust/` Tauri 2 + `claude-ui/`, verified 2026-12-02 in `HistoryTest/runs/2026-12-02_204818Z_claude-rust_4eb55d3` `13/13` and `HistoryTest/runs/2026-12-02_205239Z_claude-ui_4eb55d3` `242` passed.)*
- [x] `--features native-webview` Tauri GUI bundling & real-display launch on Linux/macOS/Windows targets *(Superseded 2026-11-24 / no longer aligned with project scope: replaced by `claude-rust/` Tauri desktop app, verified on Windows window in `HistoryTest/runs/2026-12-01_152447Z_desktop-mpi-window_ae05175` and `2026-12-02_204818Z_claude-rust_4eb55d3`.)*
