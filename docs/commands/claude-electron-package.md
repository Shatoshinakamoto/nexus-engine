# `claude-electron/scripts/package.mjs` and `test/package-check.mjs` - make and check the Electron variant's installers

**Purpose.** `scripts/package.mjs` builds the installers of NEXUS Desktop, Electron variant (plan PR 5, row P52 and
section 9.3) with electron-builder 26.18.0: the app packed into an `app.asar` whose integrity Electron checks, the
fuses of plan section 9.3 written into the Electron binary, and the service programs as resources. It reads the fuse
wire back and fails on any mismatch, then writes a CycloneDX SBOM, `package-manifest.json` and `SHA256SUMS`.
`test/package-check.mjs` then checks the packaged app the way an installer ships it. Feature page:
[`docs/features/claude-desktop.md`](../features/claude-desktop.md).

**Synopsis.**

```
cd claude-electron
npm ci                                   # installs electron 45.4.1 and electron-builder 26.18.0 from the lock file
npm run build:ui && npm run build        # build/ with build/manifest.json
node scripts/package.mjs --out <new folder> [--targets <list>] [--services <folder>] [--allow-dirty]
xvfb-run -a node test/package-check.mjs --app pkg-work/out/linux-unpacked [--out <folder>]
```

`npm run package -- …` and `npm run package-check -- …` run the same scripts.

**Privileges.** An ordinary user. `package-check.mjs` refuses to run as root, so Chromium's sandbox stays on.

## `package.mjs` options

| Option | Type | Default | Allowed values | What it does |
|---|---|---|---|---|
| `--out <folder>` | path | none (required) | new or empty folder | Where the results go (CWE-73). |
| `--targets <list>` | comma-separated | Linux `deb`; Windows `nsis`; macOS `dmg` | Linux `deb`, `rpm`, `AppImage`; Windows `nsis`; macOS `dmg`, `zip` | Installer types for this system only. |
| `--services <folder>` | path | none | folder with `nexus-proxy` and `nexus-runtime` (`.exe` on Windows) | Bundles them into `resources/bin/` after the same regular-file and `--version` checks as the Tauri script. |
| `--allow-dirty` | flag | off | | **INSECURE — DEV ONLY.** Packages uncommitted changes; the manifest says `"clean": false`. |

The electron-builder settings are fixed in the script, not read from a file: appId `dev.nexusengine.claude-electron`,
`asar: true`, files `build/**` and `package.json` only (never `node_modules`), `electronDist` from the installed
`electron` package (no download at packaging time), `publish: null`, a per-user NSIS installer without elevation, and
no macOS signing identity (`identity: null`, `CSC_IDENTITY_AUTO_DISCOVERY=false`).

Fuses written and checked (plan section 9.3):

| Fuse | Value | Effect |
|---|---|---|
| RunAsNode | off | `ELECTRON_RUN_AS_NODE` cannot turn the app into a plain Node.js (CWE-94). |
| EnableCookieEncryption | on | Cookies are encrypted with the OS key store. |
| EnableNodeOptionsEnvironmentVariable | off | `NODE_OPTIONS` is ignored (CWE-15). |
| EnableNodeCliInspectArguments | off | `--inspect` and friends open no debugger. |
| EnableEmbeddedAsarIntegrityValidation | on | Electron checks `app.asar` against the hash embedded in the binary (macOS and Windows; NIST SI-7). |
| OnlyLoadAppFromAsar | on | No code is loaded from beside the asar. |
| GrantFileProtocolExtraPrivileges | off | `file:` gets no extra privileges. |

## Environment variables

Refused: every `ELECTRON_BUILDER_*` variable, `CSC_LINK`, `CSC_KEY_PASSWORD`, `WIN_CSC_LINK`, `WIN_CSC_KEY_PASSWORD`
(signing needs the owner's certificates, which only a future signing step of the release workflow reads),
`ELECTRON_MIRROR`, `ELECTRON_CUSTOM_DIR` (would change where Electron comes from) and `ESBUILD_BINARY_PATH`.

Supply-chain note: on its first run electron-builder downloads its own helper tools (fpm 1.17.0 for deb and rpm, and
7-Zip) from its GitHub releases into its cache and checks them against SHA-256 checksums built into electron-builder (a download without a checksum would be logged as a warning; the package logs are checked for it).
They run only at packaging time and are not shipped.

## `package-check.mjs`

| Option | Default | What it does |
|---|---|---|
| `--app <folder>` | `pkg-work/out/linux-unpacked` | Folder with `nexus-desktop-electron` and `resources/app.asar` (for an installed deb: `"/opt/NEXUS Desktop"`). |
| `--out <folder>` | `test-output/package-check` | Where `results.json` and the app's stderr for each run go. |

Checks (TAP output, 18 when services are bundled): the seven fuses in the binary; `app.asar` holds every file of
`build/manifest.json` with the same SHA-256 and nothing else; `resources/bin` holds the services; a normal start stays
up for 12 seconds and creates an owner-only (0700) data folder with its settings; the MCP gateway runs from inside
`app.asar` and answers `GET /health` (setup marked done, only the gateway on, the echo fixture as its one tool); a
positive control that the stock Electron binary does run a script with `ELECTRON_RUN_AS_NODE=1`, and that the packaged
one does not; `NODE_OPTIONS=--require` is ignored; `--inspect` opens no port. Exit codes: 0 all pass, 1 a check
failed, 2 the test cannot start (not Linux, no display, root, app missing). It uses temporary data folders only and
stops every process it started.

## Examples

```
# Basic: a deb from a clean checkout.
node scripts/package.mjs --out /tmp/nexus-electron

# Common: deb and rpm with the services, then check the packaged app.
node scripts/package.mjs --out /tmp/nexus-electron --targets deb,rpm --services ../target/release
xvfb-run -a node test/package-check.mjs --app pkg-work/out/linux-unpacked --out /tmp/nexus-electron/check

# Advanced: Windows per-user installer.
node scripts\package.mjs --out %TEMP%\nexus-electron --targets nsis --services ..\target\release
```

## Troubleshooting

| Message | Fix |
|---|---|
| `build/ does not match build/manifest.json` | Run `npm run build` again; something changed `build/` after it was made. |
| `installed electron … does not match package.json` | Run `npm ci`. |
| `fuse … is … in the packed binary` | electron-builder did not apply the fuses; do not ship the build; check the electron-builder version. |
| `No X display` (package-check) | Run under `xvfb-run -a`. |
