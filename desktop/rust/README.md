# `desktop/rust` — Tauri 2 shell (Rust + React/TypeScript)

The port target for the Command Center: same five sections as the Electron
build, but on a Rust backend and the system WebView instead of bundling
Chromium.

## Status: scaffold, not yet built

| Item | State |
| --- | --- |
| `Cargo.toml`, `build.rs`, `tauri.conf.json` | written, **never compiled** (no `cargo` or WebKit in the build environment) |
| `src/models.rs` | pure-std scanner + format classifier, mirrors `electron/src/lib/model-registry.js`; has 4 `#[cfg(test)]` unit tests |
| `src/main.rs` | Tauri commands `proxy_health`, `scan_models`, `start_proxy`, `stop_proxy` |
| `frontend/` | React 18 + TS + Vite, typed `invoke` wrapper, Models tab rendering a real scan |
| Graph editor / chat | **not ported yet** — placeholders in `frontend/src/App.tsx` |
| CI | not wired: `cargo build --workspace` at the repo root does not include this package (`[workspace]` in its manifest keeps it standalone) |

Nothing here is claimed to work. It is a reviewed starting point, not a
finished port.

## Build

```bash
cargo install tauri-cli --version "^2"
cd desktop/rust
cargo test                 # models::* unit tests
cargo tauri dev            # needs webkit2gtk-4.1, libsoup-3, node 22 + npm
cargo tauri build          # AppImage / dmg / nsis
```

## Port checklist

- [ ] `cargo test` green on Linux and macOS
- [ ] `scan_models` matches the JS registry field-for-field (add a fixture test)
- [ ] `proxy-client` equivalent in Rust (`reqwest`) with the same loopback guard
- [ ] supervisor equivalent (health polling, backoff, log ring buffer)
- [ ] graph engine ported (`graph.rs`): node catalogue, cycles, validation
- [ ] React graph editor (canvas or flow library) replacing the placeholder
- [ ] chat + tool/airlock panels
- [ ] packaging smoke test on all three targets
- [ ] CI job once the toolchain is available
