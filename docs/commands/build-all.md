# `scripts/build-all.py` - build every binary and the desktop installers

**Purpose.** One command that automates what the release and desktop workflows do by hand: the five workspace release binaries (`nexus-proxy`, `nexus-runtime`, `nexus-ollama`, `nexus-ir`, `nexus-ternary`), the NEXUS Desktop installers (shared interface, bundled MCP gateway, Tauri bundles with the two service programs), and a SHA-256 manifest over everything under `dist/`. It mirrors the pinned steps of `.github/workflows/release.yml` and `.github/workflows/claude-desktop.yml` so a local build matches CI's.

**Synopsis.**

```
python3 -I scripts/build-all.py [--out DIR] [--skip STAGE,...] [--desktop-bundles LIST] [--dry-run]
```

Stages: `workspace` (cargo release build + binary check + package archive), `desktop` (lockfile npm installs with lifecycle scripts disabled, interface build, service programs, `claude-rust/scripts/package.mjs`), `manifest` (SHA-256 over every `dist/` file into `BUILD-MANIFEST.json`). A missing tool BLOCKs only the stages that need it, with the exact remediation. `--dry-run` prints the plan and the tool report without building.

**Privileges.** An ordinary user. It runs the repository's own build tools as child processes with argument lists, never a shell; it writes only under the artifact folder (`dist/` by default) and never deletes from it. Dependencies come only from lock files (`npm ci --ignore-scripts`, `cargo --locked`), and no environment overrides are passed to children (`package.mjs` itself refuses `TAURI_CONFIG` and `ESBUILD_BINARY_PATH`).

## Evidence level

A successful local build is a build, not a release: installers are unsigned (the script never passes `--sign`; SignPath signing stays in the `claude-desktop.yml` release path), and a build does not measure anything. CI remains the release authority.

## Related

- [`../features/claude-desktop.md`](../features/claude-desktop.md): what the desktop installers contain.
- [`claude-rust-package.md`](claude-rust-package.md): the packaging script this stage drives.
- [`docs-tests.md`](docs-tests.md): the repository's documentation checks.
