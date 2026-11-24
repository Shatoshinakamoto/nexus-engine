# `build-gateway-bundle` - bundle the MCP gateway for the desktop apps

**Purpose.** `scripts/build-gateway-bundle.mjs` turns the MCP gateway service (`packages/mcp-gateway`, entry
`src/host/service.ts`) into one self-contained JavaScript file that the redesigned desktop apps ship and start
(plan section 4.9). Until its removal on 2026-11-24 (step N5) claude-electron ran it in an Electron utility process; claude-rust
runs it with a system Node.js 22.13 or newer. The bundle needs nothing from `node_modules` at run time. Feature
page: [`docs/features/claude-desktop.md`](../features/claude-desktop.md); the gateway itself:
[`docs/features/mcp-gateway.md`](../features/mcp-gateway.md).

**Synopsis.**

```
npm ci --ignore-scripts                                    # once, in the repository root
node scripts/build-gateway-bundle.mjs <out-folder>
```

`claude-rust/scripts/package.mjs` runs it for every installer. For a development build of claude-rust, run
it yourself into `gateway/` beside the binary until packaging (plan PR 5) copies it into the installer's resources:
`claude-rust/target/debug/gateway` or `claude-rust/target/release/gateway`.

**Privileges.** An ordinary user (least privilege, CWE-250). It reads the repository and writes only the new output
folder; it opens no network connection and starts no program other than esbuild's own compiler.

## Arguments and options

| Argument | Type | Default | Allowed values | What it does |
|---|---|---|---|---|
| `<out-folder>` | path, absolute or relative to the current folder | none (required) | a folder that does not exist yet, or an empty folder; not the repository root, not under `packages/`, `node_modules/` or `.git/` | Where the four output files go. Created when missing. |

There are no other flags. Any other number of arguments stops the script with its usage line (exit code 1).

Security of the argument: the script never deletes or replaces anything, so a wrong path cannot destroy files
(CWE-73), and it refuses to write into the sources it bundles from or into Git's folder. A symbolic link given as the
output folder is refused (it is not a directory to `lstat`), and `re2.wasm` is copied only as a regular file
(CWE-59).

## Environment variables

The script reads none. It refuses to run when `ESBUILD_BINARY_PATH` is set, because esbuild's JavaScript API would
then run that program instead of the compiler installed from the lockfile (SLSA build integrity). esbuild also
reads `ESBUILD_WORKER_THREADS` and `ESBUILD_MAX_BUFFER`; they change only how esbuild talks to its compiler, not
the output.

## What it checks

1. The repository's dependencies are installed (`node_modules/esbuild/package.json` exists) and the loaded esbuild
   reports the version that the root `package-lock.json` records (0.28.2).
2. esbuild bundles the entry for `platform: node`, `format: cjs`, `target: node22`, with only `node:` built-ins
   external, no source maps (no source paths shipped), no minification (readable for review), licence comments at
   the end of the file, and `nodePaths: []` (no `NODE_PATH` lookups).
3. Every input file esbuild used must be gateway source (`packages/mcp-gateway/src/`) or belong to a package that
   the root `package-lock.json` records, and that package's installed `package.json` must have the recorded name
   and version. Anything else stops the build. `npm ci` checks each package's integrity hash when it installs; this
   check makes sure the tree is still that locked tree when the bundle is made (NIST SI-7, NIST SP 800-161).
4. `re2-wasm` must be among the bundled packages (the gateway's argument validator needs it), and its
   `build/wasm/re2.wasm` must be a regular file.

## Output

In `<out-folder>`:

| File | Contents |
|---|---|
| `gateway.js` | The gateway as one CommonJS file (about 1.5 MB). Start it with `node gateway.js` and the gateway's environment variables (see the gateway's feature page); the desktop apps set them from `claude-desktop.json`. |
| `re2.wasm` | RE2's WebAssembly module, which `re2-wasm` reads from the folder of the running script. Mode 644: data, not a program. |
| `gateway-packages.json` | `{entry, format, target, packages: [{name, version, license, integrity, resolved}]}` for every bundled package, from the lockfile. A software bill of materials for the bundle. |
| `THIRD-PARTY-NOTICES.txt` | Each bundled package's own licence file (MIT, ISC and BSD ask for their notice in copies; Apache-2.0 for its licence text). |

On standard output: one line per file with its SHA-256 and size (`<sha256>  gateway.js (1554444 bytes)`), then
`build-gateway-bundle: 18 packages bundled: <name@version, ...>`. Messages go to standard error as
`build-gateway-bundle: <message>`.

The same sources and the same lockfile give the same bytes: the runs of 2026-11-23 all produced `gateway.js` with
SHA-256 `9d127de12fa2d0d354e99de6b48fa338bcded623bef523ee2e99e879c474730d` (see Test evidence).

**Exit codes.** 0 when all four files were written; 1 with a message for any failure (bad arguments, output folder
not empty, dependencies missing, esbuild error, a file from outside the locked tree, `re2.wasm` missing).

## Tests

`node --test scripts/build-gateway-bundle.test.mjs` from the repository root (after `npm ci --ignore-scripts`; no
other dependencies). Nine tests: the usage line for a missing or extra argument; the repository root, `packages/`,
`node_modules/` and `.git/` refused with nothing created; a non-empty folder refused with its file unchanged; a
symbolic link refused even to an empty folder (skipped on Windows); `ESBUILD_BINARY_PATH` refused before esbuild
loads; the four files, their SHA-256 lines, every bundled package at its locked version with its integrity hash, the
notices, no source map and no path of the build machine; byte-identical files from two builds; and the bundle run on
its own from a temporary folder with no `node_modules` above it and only `PATH` and the gateway's variables in its
environment: it must start with the echo MCP server (`claude-ui/tests/support/mcp-echo-server.mjs`), answer
`/health`, refuse `/v1/tools` without the token or with a wrong one, list `fixture:echo` as read-only, run a tool call,
refuse arguments the tool's schema does not allow (422), keep its state in `node:sqlite` and stop on SIGTERM. That
last test needs Node.js 22.13 or newer and is skipped, with the reason, on an older one. Exit code 0 when all pass.

## Bundled packages (2026-11-23)

`@modelcontextprotocol/sdk` 1.32.2, `ajv` 8.20.0, `ajv-formats` 3.0.1, `cross-spawn` 7.0.6, `eventsource` 3.0.7,
`eventsource-parser` 3.1.1, `fast-deep-equal` 3.1.3, `fast-uri` 3.1.9, `isexe` 2.0.0, `json-schema-traverse` 1.0.0,
`path-key` 3.1.1, `pkce-challenge` 5.0.1, `re2-wasm` 1.0.2, `shebang-command` 2.0.0, `shebang-regex` 3.0.0,
`which` 2.0.2, `zod` 4.6.7, `zod-to-json-schema` 3.25.2. Advisory check and versions: see the feature page's
Dependencies section and the security log.

## Third-party commands used

| Command | Where | Flags and what they do | Reference |
|---|---|---|---|
| `npm ci --ignore-scripts` | repository root, before the first bundle | `ci` installs exactly the root `package-lock.json` and checks every package's integrity hash, failing on any difference; `--ignore-scripts` runs no package's install scripts, so installing cannot run code from a package (CWE-829). Other relevant flags: `--omit=dev` (skip development packages; esbuild is one, so not usable here), `--audit=false` (skip the audit report). | [npm ci](https://docs.npmjs.com/cli/commands/npm-ci) |
| esbuild 0.28.2 (JavaScript API, not the command line) | inside the script | Options as listed under What it checks. | [esbuild API](https://esbuild.github.io/api/) |

## Examples

```bash
# Basic: the bundle into a new folder.
npm ci --ignore-scripts
node scripts/build-gateway-bundle.mjs /tmp/gateway-bundle

# Common: beside the claude-rust binary, then the app finds it (resources folder of a build without an installer).
cargo build -p claude-rust --release --manifest-path claude-rust/Cargo.toml
node scripts/build-gateway-bundle.mjs claude-rust/target/release/gateway

# Common: the package script builds it into the installer (with the single-executable gateway).
node claude-rust/scripts/package.mjs --out /tmp/nexus-out
node scripts/build.mjs --no-gateway

# Advanced: check that a shipped bundle is the one this checkout makes (the script prints each file's SHA-256),
# then archive a build in HistoryTest.
node scripts/build-gateway-bundle.mjs "$(mktemp -d)/gw" | grep ' gateway.js '
sha256sum claude-rust/target/package/gateway/gateway.js
python3 scripts/history_test.py run --area claude-rust --kind build --title "MCP gateway bundle" \
  --what "..." --how "..." -- node scripts/build-gateway-bundle.mjs claude-rust/target/release/gateway
```

## Troubleshooting

| Message | Cause and fix |
|---|---|
| `the repository's dependencies are not installed: run npm ci --ignore-scripts in the repository root` | `node_modules/` in the repository root is missing. Run that command there. |
| `<folder> must not exist yet or be an empty folder` | The output folder holds files. Choose a new folder, or empty it yourself after checking what is in it; the script never deletes. |
| `refusing to write into ...` | The output folder is the repository root or under `packages/`, `node_modules/` or `.git/`. Choose a folder outside them. |
| `ESBUILD_BINARY_PATH is set ...` | Unset it (`env -u ESBUILD_BINARY_PATH node scripts/...`); the bundle is made only with the compiler from the lockfile. |
| `esbuild <x> is installed, the lockfile says <y>` | `node_modules` is not the locked tree. Run `npm ci --ignore-scripts` again. |
| `<package> is installed as ..., the lockfile says ...` | Same cause: a package in `node_modules` was changed or updated outside the lockfile. Run `npm ci --ignore-scripts`. |
| `<package> is not in the root package-lock.json` / `unexpected file in the bundle` | The gateway now imports something that is not a locked dependency (or a file from outside the repository). Add the dependency to `packages/mcp-gateway/package.json`, run `npm install` in the root to update the lockfile, review the change, and build again. |
| The app shows the gateway as Unavailable: "This build does not include the MCP gateway." | `gateway/gateway.js` is not beside the binary (claude-rust) or in `build/gateway` (claude-electron). Build the bundle as above. |

## Test evidence

| What | Run |
|---|---|
| Bundle build at 1a29e77, beside the claude-rust release binary (18 packages, `gateway.js` SHA-256 `9d127de1…`) | [`2026-11-23_204357Z_claude-rust_1a29e77`](../../HistoryTest/runs/2026-11-23_204357Z_claude-rust_1a29e77/RUN.md) |
| The same bytes from the Electron build at 1a29e77 | [`2026-11-23_204801Z_claude-electron_1a29e77`](../../HistoryTest/runs/2026-11-23_204801Z_claude-electron_1a29e77/RUN.md) |
| The bundle in both apps at 1a29e77: Tauri end-to-end test 27 of 27, Electron smoke test 20 of 20 (gateway check 6 in both) | [`2026-11-23_204738Z_claude-rust_1a29e77`](../../HistoryTest/runs/2026-11-23_204738Z_claude-rust_1a29e77/RUN.md), [`2026-11-23_204801Z_claude-electron_1a29e77-2`](../../HistoryTest/runs/2026-11-23_204801Z_claude-electron_1a29e77-2/RUN.md) |
| Advisories (osv-scanner) and newest releases (npm registry) of the bundled packages | [`2026-11-23_204358Z_security-scan_1a29e77`](../../HistoryTest/runs/2026-11-23_204358Z_security-scan_1a29e77/RUN.md), [`2026-11-23_205302Z_security-scan_1a29e77`](../../HistoryTest/runs/2026-11-23_205302Z_security-scan_1a29e77/RUN.md) |
| Tests of this script at the hardening commit ec6d3e1: 9 of 9 | [`2026-11-23_205847Z_gateway-bundle_ec6d3e1`](../../HistoryTest/runs/2026-11-23_205847Z_gateway-bundle_ec6d3e1/RUN.md) |
| Electron build at ec6d3e1 with the hardened scripts: the same 26 file digests as the build at 1a29e77 (see its note) | [`2026-11-23_205902Z_claude-electron_ec6d3e1`](../../HistoryTest/runs/2026-11-23_205902Z_claude-electron_ec6d3e1/RUN.md) |
| Tests of this script, development run before the hardening commit: 9 of 9 | [`2026-11-23_205120Z_gateway-bundle_1a29e77`](../../HistoryTest/runs/2026-11-23_205120Z_gateway-bundle_1a29e77/RUN.md) |
