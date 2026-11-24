# NexusEngineLLM Native Desktop Shell (Tauri v2 Scaffold)

> **Deprecated.** On 2026-11-24, at the owner's request, NEXUS Studio and this scaffold moved from
> `packages/nexus-desktop/` to `deprecated/nexus-desktop/`. They get no new features and are not shipped, but the
> workspace tests and this crate's Cargo tests still run in CI. The default desktop app is now NEXUS Desktop,
> described in [`docs/features/claude-desktop.md`](../../../docs/features/claude-desktop.md). See
> [`deprecated/README.md`](../../README.md) for the old-path to new-path table. The commands below use the new paths.

This directory contains the **standalone** Tauri v2 desktop wrapper for `@nexus-engine/nexus-desktop`.

> **Why is `src-tauri/` intentionally excluded from the root `Cargo.toml`?**
> Compiling Tauri on Linux requires native GUI system headers (`libwebkit2gtk-4.1-dev`, `libgtk-3-dev`, `libayatana-appindicator3-dev`). Keeping `src-tauri/` as an independent Cargo package (`[workspace]` in `src-tauri/Cargo.toml`) guarantees that `cargo test --workspace` and headless CI servers stay fast and green without GUI libraries.

## 1. Quick Start (Run Studio Immediately Without Native Packaging)

You can run the full NexusEngineLLM Desktop Studio right now in any browser on loopback:

```bash
npm run build --workspace @nexus-engine/nexus-desktop
npm run start --workspace @nexus-engine/nexus-desktop
# Open http://127.0.0.1:11438
```

The headless tests of this crate run from the repository root with
`cargo test --manifest-path deprecated/nexus-desktop/src-tauri/Cargo.toml`.

## 2. Building Native Windows / macOS / Linux Installers (`cargo tauri build`)

### Prerequisites
- **Rust toolchain** (`rustup`, stable 1.80+)
- **Tauri CLI v2**:
  ```bash
  cargo install tauri-cli --version "^2"
  ```
- **Platform WebView libraries**:
  - **Windows 10/11**: Microsoft Edge WebView2 Runtime (pre-installed on Windows 11) + Visual Studio C++ Build Tools.
  - **macOS**: Xcode Command Line Tools (`xcode-select --install`).
  - **Linux (Debian/Ubuntu)**:
    ```bash
    sudo apt-get update && sudo apt-get install -y \
      libwebkit2gtk-4.1-dev build-essential curl wget file \
      libxdo-dev libssl-dev libayatana-appindicator3-dev librsvg2-dev
    ```

### Step 1: Build NEXUS Sidecar Binaries
From the monorepo root:

```bash
cargo build --release -p nexus-proxy -p nexus-runtime -p nexus-ollama
```

Copy the compiled sidecars into `deprecated/nexus-desktop/src-tauri/binaries/` with your target triple suffix (e.g., `nexus-proxy-x86_64-pc-windows-msvc.exe` on Windows, `nexus-proxy-aarch64-apple-darwin` on Apple Silicon, or `nexus-proxy-x86_64-unknown-linux-gnu` on Linux).

### Step 2: Package the Native Desktop App
From `deprecated/nexus-desktop/src-tauri/`:

```bash
cargo tauri build --features native-webview
```

Artifacts (`.msi` / `.exe` on Windows, `.dmg` / `.app` on macOS, `.deb` / `.AppImage` on Linux) are generated in `deprecated/nexus-desktop/src-tauri/target/release/bundle/`.

## 3. Security Notes
- **Loopback-Only Binding (`NIST SP 800-53 SC-7`)**: `src/main.rs` asserts that all sidecar and Studio URLs target `127.0.0.1` / `localhost` / `::1`.
- **Strict CSP (`OWASP ASVS L2 V14.4`)**: `tauri.conf.json` enforces `default-src 'self'`, `script-src 'self'`, and loopback-only `connect-src`.
- **No Global Tauri Exposure**: `withGlobalTauri` is set to `false` to minimize WebView attack surface (`CWE-79`).
