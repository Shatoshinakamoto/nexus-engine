# `claude-rust/scripts/package.mjs` - make the Tauri variant's installers

**Purpose.** Builds the installers of NEXUS Desktop, Tauri variant (plan PR 5, row P52 and section 10.1): it builds
the shared interface, bundles the MCP gateway, optionally adds the two service programs, and runs the pinned Tauri
CLI with a generated configuration that turns bundling on. It copies the installers, a CycloneDX SBOM,
`package-manifest.json` and `SHA256SUMS` to the output folder. Nothing is signed. Feature page:
[`docs/features/claude-desktop.md`](../features/claude-desktop.md).

**Synopsis.**

```
npm ci --ignore-scripts                                     # once, repository root (gateway bundle)
npm --prefix claude-ui ci --ignore-scripts                  # once
npm --prefix claude-rust ci --ignore-scripts                # once (Tauri CLI 2.12.4)
cargo build --release --locked -p nexus-proxy -p nexus-runtime   # only for --services
node claude-rust/scripts/package.mjs --out <new folder> [--bundles <list>] [--services <folder>] [--allow-dirty]
```

`npm --prefix claude-rust run package -- --out …` runs the same thing.

**Privileges.** An ordinary user (CWE-250). It writes only the output folder and its own staging folder
`claude-rust/target/package/`. Linux needs the WebKitGTK build packages (see
[`docs/commands/claude-rust.md`](./claude-rust.md)) and `rpm` for rpm bundles.

## Options

| Option | Type | Default | Allowed values | What it does |
|---|---|---|---|---|
| `--out <folder>` | path | none (required) | a folder that does not exist yet, or an empty one | Where the results go. Nothing in it is overwritten or deleted (CWE-73). |
| `--bundles <list>` | comma-separated | Linux `deb,rpm`; Windows `nsis`; macOS `app` | Linux `deb`, `rpm`, `appimage`; Windows `nsis`, `msi`; macOS `app`, `dmg` | Installer types. Anything else stops the script before work starts. |
| `--services <folder>` | path | none | a folder holding `nexus-proxy` and `nexus-runtime` (`.exe` on Windows) | Bundles the two service programs as resources (`bin/`). Each must be a regular file, not a link, and answer `--version` with its own name (CWE-59, CWE-345). Without it the first-run wizard looks for the programs. |
| `--allow-dirty` | flag | off | | **INSECURE — DEV ONLY.** Packages a tree with uncommitted changes; the manifest then says `"clean": false`. Never publish such an installer (SLSA provenance). |

## Environment variables

Refused (the script stops): `TAURI_CONFIG` (would merge extra JSON into the configuration and could turn the CSP,
the capability list or the asset protocol back on; NIST CM-5, CWE-15) and `ESBUILD_BINARY_PATH` (would replace the
locked esbuild compiler). Everything else is passed to the Tauri CLI as usual.

## Outputs

| File | What it is |
|---|---|
| `nexus-desktop-tauri_<version>_<arch>.deb`, `nexus-desktop-tauri-<version>-1.<arch>.rpm`, `…setup.exe`, `….msi`, `….dmg` | The installers, renamed from Tauri's "NEXUS Desktop…" names (no spaces). The deb installs `/usr/bin/claude-rust` and the resources in `/usr/lib/NEXUS Desktop/`. |
| `gateway/nexus-gateway` (`.exe` on Windows), inside the installer | The MCP gateway as one program with its own Node.js (plan section 11.2 step N1), made by [`build-gateway-sea.mjs`](#the-single-executable-gateway) from the Node.js running the script. A release build starts it instead of `node gateway.js` while `services.gateway.binary` is the default `node`, so the computer needs no Node.js. Its SHA-256 and Node.js version are in the manifest (`gatewayProgram`). |
| `nexus-desktop-tauri-<version>.cdx.json` | CycloneDX 1.6 SBOM of the shipped third-party code ([`desktop-sbom`](./desktop-sbom.md)). |
| `package-manifest.json` | Commit, clean tree yes/no, tool versions, `"signed": false`, each installer's size and SHA-256, every bundled resource's SHA-256, the service programs and the SBOM. |
| `SHA256SUMS` | `sha256sum -c` format for the installers, the SBOM and the manifest. |

Exit codes: 0 on success, 1 with a `package:` message on any failure.

## The single-executable gateway

`node claude-rust/scripts/build-gateway-sea.mjs <gateway folder>` (the package script calls it) writes
`nexus-gateway` beside `gateway.js`: Node.js makes the SEA blob (`--experimental-sea-config`, no code cache or
snapshot) and postject 1.0.0-alpha.6 injects it into a copy of the running Node.js binary. It refuses a Node.js that
is not an official nodejs.org release or older than 22.13, an existing output file and a linked `gateway.js`. On
macOS it removes the copied signature first and signs ad hoc afterwards. The program reads `re2.wasm` from its own
folder. It adds about 120 MB unpacked (the Node.js binary). A program entered in Settings › Services is still used as
chosen, after the usual Node.js version check.

## Examples

```
# Basic: Linux deb and rpm without service programs, from a clean checkout.
node claude-rust/scripts/package.mjs --out /tmp/nexus-tauri

# Common: with the service programs bundled.
cargo build --release --locked -p nexus-proxy -p nexus-runtime
node claude-rust/scripts/package.mjs --out /tmp/nexus-tauri --services target/release

# Advanced: Windows NSIS and MSI, then check the sums.
node claude-rust\scripts\package.mjs --out %TEMP%\nexus-tauri --bundles nsis,msi --services target\release
cd /tmp/nexus-tauri && sha256sum -c SHA256SUMS
```

Check an installed deb in a real window:
`xvfb-run -a node claude-rust/tests/e2e/tauri-smoke.mjs --app /usr/bin/claude-rust --resources "/usr/lib/NEXUS Desktop"`.

## Troubleshooting

| Message | Fix |
|---|---|
| `the working tree has uncommitted changes` | Commit first, or use `--allow-dirty` for a local test build only. |
| `TAURI_CONFIG is set` | Unset it; the configuration comes from `src-tauri/tauri.conf.json` and this script only. |
| `<name> --version did not answer …` | `--services` points at the wrong folder or an old build; rebuild the services. |
| `Cargo build fails on webkit2gtk-4.1` | Install the WebKitGTK development packages. |
