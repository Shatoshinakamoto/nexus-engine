# `claude-electron` - build, test and start NEXUS Desktop (Electron variant)

**Purpose.** The npm scripts in `claude-electron/package.json` build the Electron variant of the redesigned NEXUS
Desktop app, check and test it, and start it. The app shows the shared interface from `claude-ui/` and starts the
local NEXUS services (`nexus-proxy`, `nexus-runtime`, the MCP gateway) on 127.0.0.1. Feature page:
[`docs/features/claude-desktop.md`](../features/claude-desktop.md). Settings file:
[`docs/configuration/claude-desktop-json.md`](../configuration/claude-desktop-json.md).

**Synopsis.**

```
cd claude-electron
npm ci                                  # install the pinned tools from package-lock.json
(cd .. && npm ci --ignore-scripts)      # once: the MCP gateway's packages, from the root package-lock.json
npm run build:ui                        # build ../claude-ui into ../claude-ui/dist
npm run build                           # type check, then bundle into build/ (with the gateway in build/gateway)
npm run typecheck
npm test
npm start [-- --nexus-data-dir=<absolute path>]
npm run smoke [-- --out <folder>]       # needs a display; run as a normal user
```

**Privileges.** An ordinary user for every script. Never run the app or the smoke test as root: Chromium turns its
renderer sandbox off for root, and the smoke test refuses to start (exit code 2). The app needs no administrator
rights, opens no port of its own and binds every service it starts to 127.0.0.1. Node.js 22.5 or newer and npm are
needed to build; the built app brings its own Node.js inside Electron.

## Scripts

| Script | Runs | What it does | Exit code |
|---|---|---|---|
| `build:ui` | `npm --prefix ../claude-ui run build` | Type checks and builds the shared interface into `../claude-ui/dist/` (see [`claude-ui.md`](claude-ui.md)). Run it whenever `claude-ui/` changed. | 0 when built, else non-zero |
| `build` | `npm run typecheck && node scripts/build.mjs` | Bundles the main process to `build/main.cjs` and the preload script to `build/preload.cjs` with esbuild, copies `../claude-ui/dist/` to `build/ui/` (symbolic links refused), builds the MCP gateway bundle into `build/gateway/` with [`../scripts/build-gateway-bundle.mjs`](build-gateway-bundle.md), and writes `build/manifest.json` with the SHA-256 of every file. Stops with a message when `../claude-ui/dist/index.html` is missing or the gateway bundle fails (for example when `npm ci --ignore-scripts` was not run in the repository root). One flag, `--no-gateway` (`npm run build -- --no-gateway` or `node scripts/build.mjs --no-gateway`): leave the gateway out, so the app shows it as Unavailable; any other argument is refused. Refuses to run when `ESBUILD_BINARY_PATH` is set, because esbuild would then run that program as its compiler (CWE-114); reads no other environment variables. | 0, or 1 with a `build:` message |
| `typecheck` | `tsc -p tsconfig.json --noEmit` | Strict TypeScript check of `src/`, `test/` and the shared `claude-ui` code the shell imports. Writes nothing. | 0 clean, non-zero on errors |
| `test` | `tsx --test test/*.test.ts` | The unit tests (Node's built-in test runner). They run without Electron, a display or the services: Electron parts are injected fakes, HTTP tests use servers on 127.0.0.1. | 0 when all pass, 1 otherwise |
| `start` | `electron .` | Starts the app from `build/` (the `main` field is `build/main.cjs`). Run `build` first. | the app's exit code |
| `smoke` | `node test/electron-smoke.mjs` | Headless end-to-end test of the built app with Playwright, against the real `nexus-proxy` from `../target/release/` in mock-upstream mode. See [Smoke test](#smoke-test). | 0 pass, 1 a check failed, 2 could not start or took longer than 240 s |
| `package` | `node scripts/package.mjs` | Makes the unsigned installers with the section 9.3 fuses, SBOM, manifest and checksums. Options and checks: [`claude-electron-package.md`](claude-electron-package.md). | 0, or 1 with a `package:` message |
| `package-check` | `node test/package-check.mjs` | Checks a packaged app (fuses, `app.asar`, gateway from the asar, turned-off switches). Run under `xvfb-run -a` as a normal user. See [`claude-electron-package.md`](claude-electron-package.md). | 0 pass, 1 a check failed, 2 could not start |

`build/`, `node_modules/` and `test-output/` are git-ignored. `build/` is the whole app: nothing in it loads code
from `node_modules` at run time except `electron` itself. The gateway in `build/gateway/gateway.js` runs in an
Electron utility process with Electron's own Node.js 24, so the computer needs no Node.js of its own for it.

## Options of the app

| Option | Type, default | What it does | Security note |
|---|---|---|---|
| `--nexus-data-dir=<path>` | absolute folder path; default `<app data>/dev.nexusengine.claude-electron` | Uses this folder for settings, keys, the vault, the audit log, service data and Chromium's profile. For a portable copy or a throw-away test folder. The folder is created owner-only (0700). Use the `=` form: Chromium reads `--nexus-data-dir <path>` with a space as a switch without a value. A relative path is ignored and the default folder is used. | Point it only at a folder on a local disk that you alone can write. Anyone who can write the folder can change the settings the app starts services with. |

`<app data>` is `~/.config` (or `$XDG_CONFIG_HOME`) on Linux, `~/Library/Application Support` on macOS and
`%APPDATA%` on Windows. Folder layout: [`docs/files/claude-desktop-data-folder.md`](../files/claude-desktop-data-folder.md).

With `npm start`, pass app options after `--`: `npm start -- --nexus-data-dir="$HOME/nexus-test"`.

## Environment variables

| Variable | Read by | Effect |
|---|---|---|
| `NEXUS_DESKTOP_DEV=1` | the app, **unpackaged builds only** | Turns on DevTools, the Reload and Toggle DevTools menu items, and lets `devtools://` pages load. A packaged app ignores it. SECURITY-WARNING: development only; DevTools can read everything the window shows. |
| `PATH` | the app | Where bare program names (`nexus-proxy`, `nexus-runtime`) are looked up, after `target/release/` (unpackaged) or the app's own `bin/` folder (packaged). Only absolute entries are used; empty, `.` and relative entries are skipped (CWE-427). |
| `HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY`, `NO_PROXY` (and lower-case forms) | the services the app starts | Passed through for the services' internet traffic. The app always adds `127.0.0.1,localhost,::1` to `NO_PROXY` and `no_proxy`, so traffic between the services never reaches a proxy (CWE-668). Chromium uses the system proxy settings for catalog search. |
| `NODE_OPTIONS`, `ELECTRON_*`, every `NEXUS_*` | removed | Never passed to a service, so options from outside the app cannot preload code or change a service's address, database or upstream (CWE-15, CWE-454). The app sets the `NEXUS_*` variables a service needs itself (for example `NEXUS_MCP_SERVERS`, `NEXUS_MCP_TOOL_POLICIES`, `NEXUS_MCP_GATEWAY_TOKEN`). |

The app writes no secret into an environment variable it does not hand to a service, and never logs one.

## Third-party commands used

| Command and flags | Where | What the flags do | Notes |
|---|---|---|---|
| `npm ci` | install | Installs exactly the versions and integrity hashes in `package-lock.json`; fails when the lock file and `package.json` disagree. | Prefer it to `npm install`, which may change the lock file. [npm ci](https://docs.npmjs.com/cli/commands/npm-ci) |
| `npm --prefix <dir> run <script>` | `build:ui` | Runs a script of the package in `<dir>`. | [npm run](https://docs.npmjs.com/cli/commands/npm-run-script) |
| `tsc -p <file> --noEmit` | `typecheck` | `-p` picks the project file; `--noEmit` checks without writing output. | [tsc options](https://www.typescriptlang.org/docs/handbook/compiler-options.html) |
| `tsx --test <files>` | `test` | Runs TypeScript test files with Node's test runner. | [tsx](https://tsx.is/) |
| `electron .` | `start` | Starts the app in this folder. | Never add `--no-sandbox`, `--disable-web-security`, `--remote-debugging-port` or `--inspect` to a real data folder: they turn off the renderer sandbox or open a debugging port any local program can drive. `--password-store=basic` makes Linux keys unencrypted, so the app then refuses to store keys. Packaged builds get Electron fuses that refuse the inspect flags and `NODE_OPTIONS` (packaging step). [Electron command-line switches](https://www.electronjs.org/docs/latest/api/command-line-switches) |
| `xvfb-run -a <command>` | smoke test on a machine without a screen | Starts a virtual X display; `-a` picks a free display number. | [xvfb-run(1)](https://manpages.debian.org/stable/xvfb/xvfb-run.1.en.html) |
| `env -u NODE_OPTIONS <command>` | smoke test | Removes `NODE_OPTIONS` for the run, so the test machine's Node options cannot change the app. | [env(1)](https://man7.org/linux/man-pages/man1/env.1.html) |

## Smoke test

`npm run smoke -- --out <folder>` (or `node test/electron-smoke.mjs --out <folder>`).

| Option | Type, default | What it does |
|---|---|---|
| `--out <folder>` | path; default `claude-electron/test-output/smoke` | Where the results go. Created when missing. |

Before it runs: `npm run build` (the test stops with exit code 2 when `build/main.cjs` or
`build/gateway/gateway.js` is missing),
`cargo build --release -p nexus-proxy -p nexus-runtime` in the repository root, a display (`xvfb-run -a` on a
server), a normal user account and the Playwright package (`require("playwright")` must resolve; its own
browsers are not needed, because the test drives Electron's Chromium).

What it does: picks free loopback ports between 20000 and 29999 (bound once to see that they are free, outside the
kernel's own range for outgoing connections where `/proc` tells it, and never the same port twice in a run), writes a
fresh `claude-desktop.json` into a new temporary data folder, points every
proxy variable at a local canary server with `NODE_USE_ENV_PROXY=1` and an empty `NO_PROXY`, removes
`NODE_OPTIONS`, `NEXUS_*` and `ELECTRON_*`, starts the app with Chromium's network log on, and runs 23 checks: the
window and the interface; no Node.js in the page; renderer sandbox (seccomp and no-new-privileges) and DevTools off;
the CSP and no `eval`; the proxy starts and answers; the bundled MCP gateway runs in a utility process and answers
on loopback (running and managed with a PID, `/health` answers as `nexus-mcp-gateway`, `/v1/tools` refuses a call
without the token, its log shows the one configured server); a streamed chat reply; a declined and an allowed
approval with the audit chain checked; the method allow-list; payload caps; catalog privacy lock; no network, local
service or file access from the page; navigation, new windows and frames refused; permissions refused; no console
errors; owner-only files (including the proxy and gateway databases and logs); a clean quit that stops the proxy and
the gateway and closes their ports; a second launch with a fresh data folder whose settings say the first-run setup
is not done, where the setup wizard opens, nothing starts by itself (both services Stopped, their ports closed, the
proxy log saying why), skipping the setup saves only `setupDone: true` and then starts the proxy and the gateway,
and quitting stops both; and network logs of both launches with only loopback and zero canary hits. The gateway is
turned on with one stdio MCP server, `claude-ui/tests/support/mcp-echo-server.mjs` (a dependency-free test fixture
with one read-only tool, `echo`), run with the test's own Node.js. The approval dialog is answered by replacing `dialog.showMessageBox` through
Playwright, so the product has no test hook.

Output in `--out`: TAP lines on stdout (`ok 3 - ...`), `results.json` (one entry per check with its detail),
`summary.txt`, `main-process.log` (the app's stderr), `netlog.json` and `netlog-first-run.json` (Chromium's network
logs of the two launches) and the run's
`claude-desktop.json`. The temporary data folders are deleted only when every check passed, so a failure can be
examined.

Playwright adds `--remote-debugging-port` and `--inspect` to drive the app. That is acceptable for the test with a
throw-away data folder; never start the app that way on your real data folder.

## Examples

```bash
# Basic: build everything and start the app with the default data folder.
cd claude-ui && npm ci && npm run build
cd ../claude-electron && npm ci && npm run build && npm start

# Common: a throw-away data folder for trying settings.
D="$(mktemp -d)" && npm start -- --nexus-data-dir="$D"

# Development: DevTools and reload, unpackaged build only.
NEXUS_DESKTOP_DEV=1 npm start

# Checks before a commit.
npm run typecheck && npm test

# Advanced: headless smoke test on a Linux server, as a normal user, archived in HistoryTest.
cargo build --release -p nexus-proxy -p nexus-runtime
OUT="$(mktemp -d)"
env -u NODE_OPTIONS xvfb-run -a node test/electron-smoke.mjs --out "$OUT"
python3 ../scripts/history_test.py add --area claude-electron --kind e2e --title "Electron smoke test" \
  --verdict pass --passed 20 --failed 0 --results "$OUT/results.json" --log "$OUT/main-process.log" \
  --artifact "$OUT/netlog.json" --what "..." --how "..."
```

## Troubleshooting

| Message | Cause and fix |
|---|---|
| `build: ../claude-ui/dist/index.html is missing. Run npm run build:ui first.` | Build the shared interface first. |
| `build: refusing the symbolic link ... in the UI build` | A symbolic link appeared in `claude-ui/dist/`. Rebuild the interface from a clean checkout. |
| `build: the MCP gateway bundle could not be built (see above)` | The lines above it name the cause ([`build-gateway-bundle.md`](build-gateway-bundle.md#troubleshooting)); most often the repository root's packages are missing: run `npm ci --ignore-scripts` there. To build without the gateway, use `--no-gateway`. |
| `build: ESBUILD_BINARY_PATH is set; unset it` | Unset the variable (`env -u ESBUILD_BINARY_PATH npm run build`); the app is built only with the esbuild from `package-lock.json`. |
| `build: unknown argument ...` | The only flag is `--no-gateway`. |
| The app starts with an empty window | `build/ui/` is missing or old. Run `npm run build:ui && npm run build`. |
| `Run the smoke test as a normal user` | You ran it as root. Use a normal account (for example `sudo -u <user>` with a folder that user owns). |
| `watchdog: the smoke test took longer than 240 s` | The app or the proxy did not start. Read `main-process.log` in the output folder. |
| `build/gateway/gateway.js is missing` (smoke test, exit code 2) | The app was built with `--no-gateway` or before the gateway bundle existed. Run `npm run build`. |
| Keys and the vault are unavailable on Linux | No keyring runs, or `--password-store=basic` was passed. Start GNOME Keyring or KWallet. |
