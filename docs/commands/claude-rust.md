# `claude-rust` - build, test and start NEXUS Desktop (Rust and Tauri 2 variant)

**Purpose.** The Cargo commands and scripts in `claude-rust/` build the Rust variant of the redesigned NEXUS Desktop
app, check and test it, keep its generated files up to date, and run its end-to-end test. The app shows the same
shared interface (`claude-ui/`) in the system web view (WebKitGTK on Linux, WKWebView on
macOS, WebView2 on Windows) and starts the local NEXUS services (`nexus-proxy`, `nexus-runtime`, the MCP gateway)
on 127.0.0.1. Feature page: [`docs/features/claude-desktop.md`](../features/claude-desktop.md). Settings file:
[`docs/configuration/claude-desktop-json.md`](../configuration/claude-desktop-json.md). Tauri configuration:
[`docs/configuration/claude-rust-tauri-conf.md`](../configuration/claude-rust-tauri-conf.md). Window permissions:
[`docs/files/claude-rust-capabilities.md`](../files/claude-rust-capabilities.md).

**Synopsis.**

```
cd claude-ui && npm ci && npm run build          # 1. the interface, into claude-ui/dist (needed by every build)
cd ../claude-rust
cargo build -p claude-rust [--release]           # 2. the app: target/debug/claude-rust or target/release/claude-rust
node ../scripts/build-gateway-bundle.mjs target/release/gateway   # 3. the MCP gateway beside it (or target/debug/gateway)
cargo run -p claude-rust [--release] [-- --nexus-data-dir=<absolute path>]
cargo test --workspace                           # unit tests of core and the app, and the parity test
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
../claude-ui/node_modules/.bin/tsx parity/generate-fixtures.ts [--check]   # from claude-rust/, see below
node scripts/render-icons.mjs [--check]
xvfb-run -a -s "-screen 0 1440x900x24" dbus-run-session -- node tests/e2e/tauri-smoke.mjs [options]
```

`claude-rust/` is its own Cargo workspace (members `core` and `src-tauri`), so run Cargo from inside it. The
repository's root workspace (`crates/*`) does not include it, and `cargo build --workspace` at the root is
unaffected. Build artifacts go to `claude-rust/target/`, which is git-ignored, as is `claude-rust/test-output/`.

**Privileges.** An ordinary user for every command (least privilege, CWE-250). The app needs no administrator
rights, opens no port of its own and binds every service it starts to 127.0.0.1, so there is no reason to run it, or
the end-to-end test, as root or as an administrator. The archived end-to-end runs use an ordinary account.

**Build requirements.** Rust 1.92 or newer (Tauri 2.12 needs 1.90; the macOS and Windows dialog crate rfd 0.18
needs 1.92; the cloud builds used 1.97, the Windows builds 1.99.1), Node.js 22.13 or newer and npm for the
interface. On Linux, to build: the WebKitGTK 4.1 development files and what they bring (Debian and Ubuntu:
`libwebkit2gtk-4.1-dev`, which pulls in GTK 3, libsoup 3 and JavaScriptCore), `libdbus-1-dev`, `build-essential`
and `pkg-config` (the cloud builds used Ubuntu 24.04 with WebKitGTK 2.52.6 and GTK 3.24.41). To run: `bubblewrap`
(`/usr/bin/bwrap`) and `xdg-dbus-proxy` for WebKit's page sandbox, and a Secret Service keyring (GNOME Keyring or
KWallet) for keys and the vault. On Windows, to build: the MSVC C++ build tools (the Windows builds used Visual
Studio Community 2026); to run: the WebView2 runtime, which Windows 11 includes. The NEXUS services come from the
repository root: `cargo build --release -p nexus-proxy -p nexus-runtime --features nexus-runtime/docconv`. To run the MCP gateway: Node.js 22.13 or
newer (23.4+ or 24+ also work) on `PATH`, or its full path in Settings › Services, because the gateway keeps its state
with `node:sqlite`, which older releases have only behind a flag; the app asks `node --version` at every start of
the gateway and refuses an older or unreadable one with a message. The gateway bundle itself comes from
`npm ci --ignore-scripts` in the repository root and [`scripts/build-gateway-bundle.mjs`](build-gateway-bundle.md).

## Commands

| Command | What it does | Exit code |
|---|---|---|
| `npm run build` in `claude-ui/` | Type checks and builds the shared interface into `claude-ui/dist/` ([`claude-ui.md`](claude-ui.md)). Tauri embeds that folder into the app at compile time (`build.frontendDist`), so build the interface first and again after every change to `claude-ui/`. | 0 when built |
| `cargo build -p claude-rust` | Debug build of the app (`target/debug/claude-rust`). `build.rs` reads `tauri.conf.json` and `capabilities/`, generates the `allow-bridge-call` permission, embeds the interface and the icon, and records the compiler version for the support bundle. A build stops when the configuration or the capability does not validate. Debug builds also look for the services in the repository's `target/release/`. | 0 when built |
| `cargo build -p claude-rust --release` | Release build (`target/release/claude-rust`): LTO, one codegen unit, overflow checks kept, debug information stripped, no console window on Windows. It is not an installer yet; packaging comes with plan PR 5. | 0 when built |
| `cargo run -p claude-rust [--release] [-- <app options>]` | Builds and starts the app. App options go after `--` (see [Options of the app](#options-of-the-app)). | the app's exit code |
| `cargo test --workspace` | All tests: the core's unit tests (101), the parity test against the TypeScript rules (10 test functions over the generated fixtures) and the app's unit tests (11). None needs a display, WebKitGTK at run time, a keyring, Node.js or the network. | 0 when all pass, 101 when a test fails |
| `cargo test -p claude-rust-core --lib` / `--test parity` / `cargo test -p claude-rust` | The same groups one by one. | as above |
| `cargo fmt --all --check` | Checks the formatting of both crates; writes nothing. `cargo fmt --all` applies it. | 0 clean, 1 when a file needs formatting |
| `cargo clippy --workspace --all-targets -- -D warnings` | Lints both crates and their tests; every warning fails the run. | 0 clean, 101 on a warning |
| `../claude-ui/node_modules/.bin/tsx parity/generate-fixtures.ts` (from `claude-rust/`) | Runs the TypeScript rules of `claude-ui/src/shared/` (and replays the removed Electron shell's answers from `parity/frozen-electron.json`, checking each input) over fixed and generated inputs (fixed seed, so the output is the same every time) and writes `parity/fixtures.json`, which the parity test reads. Run it after changing any of those TypeScript files. Needs `npm ci` in `claude-ui/` (it uses that lockfile's `tsx`). | 0 when written |
| `... generate-fixtures.ts --check` | Writes nothing; exits 1 when the committed `fixtures.json` differs from what the TypeScript code gives now. For CI. | 0 up to date, 1 out of date |
| `node scripts/render-icons.mjs` | Renders `src-tauri/icons/icon.svg` into the PNG sizes, `icon.ico` and `icon.icns` with headless Chromium (Playwright's, JavaScript off, every request except the drawing refused). The rendered files are committed, because Tauri embeds them at compile time. | 0 when written |
| `node scripts/render-icons.mjs --check` | Renders in memory and exits 1 when a committed icon differs. A different Chromium build can anti-alias edges differently, so a difference after a Playwright update is not necessarily a changed drawing. | 0 same, 1 differs |
| `node ../scripts/build-gateway-bundle.mjs target/<debug or release>/gateway` | Builds the MCP gateway bundle into `gateway/` beside the binary, which is where a build without an installer looks for its resources (Tauri's resource folder is the binary's folder under `target/`). Without it the gateway shows "This build does not include the MCP gateway." Packaging (plan PR 5) will copy it into the installer. The folder must be new or empty. See [`build-gateway-bundle.md`](build-gateway-bundle.md). | 0 when built, 1 with a message |
| `node tests/e2e/tauri-smoke.mjs` | The end-to-end test of the real window (Linux). See [End-to-end test](#end-to-end-test). | 0 pass, 1 a check failed, 2 could not start or ran over 300 s |

## Cargo feature of the app

| Feature | Default | What it does | Security note |
|---|---|---|---|
| `custom-protocol` | on | The window loads the interface built into the app from Tauri's own origin (`tauri://localhost` on Linux and macOS, `http://tauri.localhost` on Windows). Only these origins may call the bridge, and the web inspector is off. | Keep it on for anything but interface development. |
| (off: `--no-default-features`) | | Development build: the window loads the Vite dev server at `http://127.0.0.1:5173` (`npm run dev` in `claude-ui/`), accepts calls from that origin, and turns the web inspector on. | SECURITY-WARNING: development only. Any program that can serve that port can call the bridge, and the inspector can read everything the window shows. Use a throw-away data folder. Not covered by the end-to-end test. |

## Options of the app

| Option | Type, default | What it does | Security note |
|---|---|---|---|
| `--nexus-data-dir=<path>` | absolute folder path; default `<app data>/dev.nexusengine.nexus-desktop` | Uses this folder for settings, the activity log, encrypted keys and vault data, service data and the web view's storage (`webview/`). Created owner-only (0700). The runtime the app starts also keeps the community hub's publisher keys (`share-keys/`) and the peer swarm (`peer-swarm/`) there since 2026-12-22, so such a copy signs with its own key, is its own peer and never touches your usual ones: see [A copy with its own data folder](#a-copy-with-its-own-data-folder). Use the `=` form. A relative or empty path is ignored and the default folder is used; when the switch is given more than once, the last one counts. | Point it only at a folder on a local disk that you alone can write: anyone who can write the folder can change the settings the app starts services with. |

Every other argument is ignored. Only one copy runs per user session: a second launch brings the running window
forward and exits with status 0, and its arguments (including `--nexus-data-dir`) are not used.

`<app data>` is Tauri's app data folder: `~/.local/share` (or `$XDG_DATA_HOME`) on Linux,
`~/Library/Application Support` on macOS and `%APPDATA%` on Windows. Folder layout:
[`docs/files/claude-desktop-data-folder.md`](../files/claude-desktop-data-folder.md).

Exit status: 0 after a normal quit (menu, window close on Linux and Windows, SIGTERM, SIGINT), 1 when the app
could not start (the reason is shown in a dialog and written to standard error).

### A copy with its own data folder

Since 2026-12-22 a copy started with `--nexus-data-dir=<folder>` is a separate computer to the community and to the
peer swarm (plan row `SWM-20` in [`docs/roadmap/PEER-SWARM-PLAN.md`](../roadmap/PEER-SWARM-PLAN.md)). With the usual
data folder nothing changed.

| What | Usual data folder | Copy with `--nexus-data-dir=<folder>` |
|---|---|---|
| Publisher keys that sign shared packages | `~/.nexus/share-keys` (Windows `%USERPROFILE%\.nexus\share-keys`) | `<folder>/share-keys/` |
| Peer swarm settings, with your consent | `~/.config/nexus/swarm.json` (Windows `%APPDATA%\nexus\swarm.json`) | `<folder>/peer-swarm/swarm.json` |
| Peer identity, shared and downloaded packages, search list, hub address and saved hub key | `swarm/` beside that file | `<folder>/peer-swarm/swarm/` |
| Growth limits, retrieval settings, 9router settings | per account | the same files as the usual copy: these are still shared |

A new copy starts like a fresh install: its swarm is off until someone accepts the consent text there, it has no hub
and no hub key, and it gets a node identity and a signing key only when it first needs one. Your usual key folder and
swarm folder are not read, moved, copied or deleted.

**If you already use such a copy regularly**: until 2026-12-22 it used your usual swarm folder, so after the update it
has a new peer identity, the swarm is off in it, and its Community page is empty. Your old data is still in the usual
folder. People who trust your computer by its node id have to add the new id. Choose one:

1. **Start fresh** (recommended for test copies): do nothing, and accept the consent in the copy if you want the
   swarm there.
2. **Keep using the usual folder**, as before the update: close the copy and make `<folder>/peer-swarm` a link to it.
   If the copy already made that folder, rename it first.

   ```bash
   ln -s ~/.config/nexus "<folder>/peer-swarm"                # Linux and macOS
   ```

   ```powershell
   cmd /c mklink /J "<folder>\peer-swarm" "%APPDATA%\nexus"   # Windows; a junction needs no administrator rights
   ```

3. **Give the copy the old identity for good** (for example when you move to a portable copy): start the copy once and
   close it, then copy, do not move, `swarm.json` and the folder `swarm` from the usual folder into
   `<folder>/peer-swarm/`. On Windows copied files take the access list of the new folder, which only you can open;
   moved files keep their old one.

SECURITY: never run two copies with one node identity at the same time (choices 2 and 3 make that possible). Other
peers see one computer with two addresses and drop one of the two as a replay (CWE-294), and whoever gets one copy of
the key can act as both (NIST SP 800-57 5.2). Keep `<folder>` on a local drive that only you can write. A USB stick
formatted as FAT32 or exFAT has no access rights: whoever holds it can read the node key and a saved hub key.

The commands read the usual folder unless you name another one. For a copy, add its settings file:

```bash
nexus-runtime swarm --settings "<folder>/peer-swarm/swarm.json" status
```

## Environment variables

| Variable | Read by | Effect |
|---|---|---|
| `WEBKIT_DISABLE_SANDBOX_THIS_IS_DANGEROUS` | WebKitGTK, and the app on Linux | Any value other than `0` turns WebKit's page sandbox off; the app then does not ask for it, writes `Page sandbox off: turned off with WEBKIT_DISABLE_SANDBOX_THIS_IS_DANGEROUS` to standard error and shows the same in the support bundle's version list. SECURITY-WARNING: a page process taken over by an attacker then runs with the person's full rights. Use it only to diagnose a system where the sandbox cannot start. |
| `WEBKIT_FORCE_SANDBOX` | WebKitGTK | Set to `1` by the app itself at start-up when bubblewrap works, which turns WebKit's sandbox on (the WebKitGTK 4.1 API leaves it off unless the app asks). You do not need to set it. |
| `TAURI_WEBVIEW_AUTOMATION=true` | Tauri | Turns on WebKit's automation mode, so WebKitWebDriver can drive the window. The end-to-end test sets it for its own run only. SECURITY-WARNING: test only; Tauri honours it in release builds too, so never start the app on your real data folder with it. |
| `WEBKIT_INSPECTOR_SERVER` | WebKitGTK | Opens WebKit's remote inspector on the given address; WebKitWebDriver sets it for the app it starts. SECURITY-WARNING: any local program that can reach that port can read and drive the page. Never set it on a real data folder. |
| `GDK_BACKEND` | GTK | `x11` or `wayland`. The Quick Ask shortcut works in X11 sessions only; in a Wayland session it does nothing. |
| `XDG_DATA_HOME`, `HOME` | Tauri (Linux) | Where the default data folder is (`$XDG_DATA_HOME/dev.nexusengine.nexus-desktop`, else `~/.local/share/...`). |
| `XDG_DOWNLOAD_DIR` (in `~/.config/user-dirs.dirs`) | Tauri (Linux) | The Downloads folder the settings export is saved in. Without a known Downloads folder, exports are refused and the reason is logged. |
| `PATH` | the app | Where bare program names (`nexus-proxy`, `nexus-runtime`) are looked up, after the app's own `bin/` folder and, in debug builds, the repository's `target/release/`. Only absolute entries are used; empty, `.` and relative entries are skipped (CWE-427). |
| `HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY`, `NO_PROXY` (and lower-case forms) | catalog search, and the services the app starts | Catalog search (reqwest) uses them for its https requests. Services get them for their own internet traffic, with `127.0.0.1,localhost,::1` always added to `NO_PROXY` and `no_proxy`, so traffic between the services never reaches a proxy (CWE-668). The app's own loopback client reads no proxy settings. |
| `NODE_OPTIONS`, `ELECTRON_*`, every `NEXUS_*` | removed | Never passed to a service (compared without case on Windows), so options from outside the app cannot preload code or change a service's address, database or upstream (CWE-15, CWE-454). The app sets the `NEXUS_*` variables a service needs itself. |

The app writes no secret into an environment variable it does not hand to a service, and never logs one.

## Third-party commands used

| Command and flags | Where | What the flags do | Notes |
|---|---|---|---|
| `cargo build -p <package> [--release]` | build | `-p` picks the package of the workspace; `--release` uses the release profile in `claude-rust/Cargo.toml`. `--no-default-features` turns `custom-protocol` off (development build). `--locked` refuses to change `Cargo.lock`; use it in CI. | [cargo build](https://doc.rust-lang.org/cargo/commands/cargo-build.html) |
| `cargo test [--workspace] [-p <package>] [--lib] [--test <name>]` | tests | `--workspace` all members; `--lib` only the library's unit tests; `--test parity` only that integration test. | [cargo test](https://doc.rust-lang.org/cargo/commands/cargo-test.html) |
| `cargo fmt --all [--check]` | format | `--all` every package; `--check` reports without writing. | [rustfmt](https://github.com/rust-lang/rustfmt) |
| `cargo clippy --workspace --all-targets -- -D warnings` | lint | `--all-targets` includes tests; `-D warnings` turns every warning into an error. | [clippy](https://doc.rust-lang.org/clippy/) |
| `npm ci`, `npm run build` | `claude-ui/` | Installs exactly the locked versions, then builds the interface. | [npm ci](https://docs.npmjs.com/cli/commands/npm-ci) |
| `tsx <file> [--check]` | parity fixtures | Runs a TypeScript file with Node.js; the flag belongs to the script. | [tsx](https://tsx.is/) |
| `xvfb-run -a -s "-screen 0 1440x900x24" <command>` | end-to-end test on a machine without a screen | Starts a virtual X display; `-a` picks a free display number; `-s` passes the screen size and depth to Xvfb. | [xvfb-run(1)](https://manpages.debian.org/stable/xvfb/xvfb-run.1.en.html) |
| `dbus-run-session -- <command>` | end-to-end test | Runs the command with its own D-Bus session bus; the single-instance hand-over uses the session bus on Linux. | [dbus-run-session(1)](https://dbus.freedesktop.org/doc/dbus-run-session.1.html) |
| `WebKitWebDriver --port=<n> --host=127.0.0.1` | started by the end-to-end test | The WebDriver server of WebKitGTK (Debian and Ubuntu package `webkit2gtk-driver`, from the same WebKitGTK as the app). `--host=127.0.0.1` keeps it on loopback. | [WebKitGTK WebDriver](https://webkitgtk.org/reference/webkit2gtk/stable/) |
| `xdotool search`, `xdotool windowfocus`, `xdotool key` | end-to-end test | Finds the app's windows and presses keys through XTEST, so the confirmation dialogs are answered with real key presses. | [xdotool(1)](https://manpages.debian.org/stable/xdotool/xdotool.1.en.html) |
| `xprop -id <window>` | end-to-end test | Reads `WM_TRANSIENT_FOR` and `_NET_WM_STATE` to prove a dialog is modal and over the app window. | [xprop(1)](https://manpages.debian.org/stable/x11-utils/xprop.1.en.html) |
| `import -window root <file>` (ImageMagick) | end-to-end test | Screenshots of the whole screen, including native dialogs WebDriver cannot see. | [import](https://imagemagick.org/script/import.php) |
| `python3 -I tests/e2e/x11_close.py <window id>` | end-to-end test | Sends the window-manager close request (`WM_DELETE_WINDOW`) under Xvfb, where no window manager runs. `-I` imports nothing from the current folder or the environment. | [python3 -I](https://docs.python.org/3/using/cmdline.html#cmdoption-I) |

## Installers

`node scripts/package.mjs --out <new folder> [--bundles …] [--services …]` (or `npm run package -- …` after
`npm ci --ignore-scripts` in this folder) makes the unsigned installers; see
[`claude-rust-package.md`](claude-rust-package.md).

## End-to-end test

```
xvfb-run -a -s "-screen 0 1440x900x24" dbus-run-session -- \
  node tests/e2e/tauri-smoke.mjs [--app <binary>] [--services <folder>] [--out <folder>] [--driver <program>]
```

| Option | Type, default | What it does |
|---|---|---|
| `--app <binary>` | path; default `claude-rust/target/debug/claude-rust` | The built app to test. Pass `target/release/claude-rust` to test a release build. |
| `--services <folder>` | path; default `<repository>/target/release` | The folder with `nexus-proxy`; it is put first on the app's `PATH`. |
| `--out <folder>` | path; default `claude-rust/test-output/tauri-smoke` | Where the results go. Created when missing. |
| `--driver <program>` | name or path; default `WebKitWebDriver` | The WebDriver server to start. |
| `--bundled-gateway` | flag; off | Expects `gateway/nexus-gateway` (a release build from the package script), gives the app a PATH of only `/usr/bin` and `/bin` (the test stops if a Node.js is there) and checks that the gateway runs as that program. |
| `--resources <folder>` | path; default the folder of `--app` | Where the app's `gateway/` folder is. For an installed deb: `"/usr/lib/NEXUS Desktop"` with `--app /usr/bin/nexus-desktop`. |

Before it runs: build the interface and the app, `cargo build --release -p nexus-proxy` in the repository root, the
gateway bundle beside the binary you test (`node ../scripts/build-gateway-bundle.mjs target/release/gateway`), Node.js
22.13 or newer on `PATH`, and install `webkit2gtk-driver`, `xdotool`, `x11-utils` (xprop), ImageMagick, Python 3, Xvfb
(`xvfb`) and D-Bus (`dbus`). The test stops with exit code 2 and a message naming what is missing.

What it does: picks free loopback ports between 20000 and 29999 for the services and for the WebDriver (bound once
to see that they are free, outside the kernel's own range for outgoing connections where `/proc` tells it, and never
the same port twice in a run; a port from the kernel's "any free port" range was once handed to the WebDriver after
it had been written into the settings for the proxy), writes a fresh `claude-desktop.json` (proxy on, mock upstream, privacy switches off,
the MCP gateway on with one stdio server, `claude-ui/tests/support/mcp-echo-server.mjs` run with the test's Node.js,
whose one tool `fixture:echo` is allowed as read-only) into a new temporary home and data folder, and gives the app an allow-listed environment: only `DISPLAY`,
`XAUTHORITY`, `DBUS_SESSION_BUS_ADDRESS`, `LANG`, `LANGUAGE`, `LC_*`, `TZ` and `TMPDIR` come from the caller;
`HOME` is the temporary home, `GDK_BACKEND=x11`, `PATH` starts with the services folder, and every proxy variable
points at a local canary server. Nothing else of the caller's environment (`NEXUS_*`, `TAURI_*`, `WEBKIT_*`, the XDG
folder variables, `WAYLAND_DISPLAY`) reaches the app. The test then starts the app through WebKitWebDriver with
`TAURI_WEBVIEW_AUTOMATION=true` (set for the driver only), samples the sockets of every process of the app every
200 ms from `/proc`, and runs 30 checks:

1. the window shows the shared interface from `tauri://localhost`;
2. the page has no Tauri API, no Node.js and frozen prototypes;
3. `tauri://` responses carry the strict CSP (with `connect-src 'self' ipc:` only) and the security headers;
4. the page runs in WebKit's sandbox (bubblewrap, seccomp, no new privileges, its own PID namespace) and the
   support bundle says so;
5. the app starts `nexus-proxy` on its own port;
6. the bundled MCP gateway runs with the system Node.js and answers on loopback: running and managed with a PID,
   `/health` answers as `nexus-mcp-gateway`, `/v1/tools` refuses a call without the token, its log shows it
   listening on 127.0.0.1 with the one configured server, and its process is Node.js;
7. a proxy call goes through the bridge to the running proxy;
8. a chat reply streams from the real proxy as `meta`, deltas and `done`;
9. every view opens from the sidebar (with screenshots);
10. the settings export is saved in Downloads under its own name, owner-only, without replacing a file, and the
    notice closes with Return;
11. a sensitive action asks in a modal dialog over the window, and Return and Escape both decline it;
12. moving to the allow button and pressing Return runs the action once, and every decision is in the verified
    activity log;
13. no errors, rejections or CSP violations during normal use;
14. unknown and prototype method names are refused;
15. payloads are capped per method and malformed calls are refused;
16. Tauri commands outside the app's capability are refused (events, windows, web views, app, path, resources,
    global shortcut, menu);
17. catalog search is refused while the privacy switch is off;
18. `eval` and injected inline scripts are blocked;
19. the page cannot reach the internet, the local services, `http://ipc.localhost` or files outside the app;
20. navigation, new windows and frames to other sites are blocked;
21. web permissions are denied (notifications, location, clipboard read, camera);
22. a second launch hands over to the running app and exits;
23. the data folder and everything in it is owner-only (including the gateway's database and log);
24. closing the window quits the app and stops the services it started (the proxy and the gateway, their ports
    closed, `pids.json` empty);
25. started without automation, the page also has its own network namespace;
26. SIGTERM quits through the same stop sequence (also with the gateway);
27. a last launch with a fresh data folder whose settings say the first-run setup is not done opens the setup
    wizard and starts nothing by itself (both services Stopped, their ports closed, the proxy log saying why);
28. skipping the setup (its dialog clicked through WebDriver) saves only `setupDone: true`, opens Home and then
    starts the proxy and the gateway;
29. closing that window quits the app and stops both, with no page errors;
30. nothing was sent to the canary or an outside host, and nothing listened outside loopback (all launches).

Output in `--out`: TAP lines on stdout (`ok 3 - ...`), `results.json` (one entry per check with its detail, the
tool versions and the ports), `summary.txt`, `driver.log` (WebKitWebDriver and app output), `sockets.json`,
`screens/*.png` (among them `20-first-run.png`, `21-skip-dialog.png` and `21-after-skip.png` from the fresh install; `21-skip-failed.png` only when the skip check fails) and `data/` (the run's settings, service logs and activity log). The temporary folders are removed
at the end; processes left over from a failed run are stopped (matched by PID and start time).

Notes on the method:

- With automation on, WebKit was seen to keep the page process in the host's network namespace. Check 24 therefore
  starts the app once more without automation and checks the page's network namespace there.
- The dialogs are answered with `xdotool` key presses into the focused GTK dialog. The test depends on GTK's focus
  rules and on Xvfb without a window manager; under a real desktop, focus stealing prevention could need a click.
- The canary proxy is set only for the app; WebKitWebDriver itself and the app's connection back to it need
  loopback without a proxy, so `NO_PROXY` holds the loopback names.
- The environment is an allow-list rather than the caller's environment minus some names: started with `su` from
  root, the app once inherited an `XDG_DATA_DIRS` entry under root's home, WebKit's sandbox refused to bind it and
  the page never started (two runs at 4eeb097, kept as fail with a note; fixed in 6845144).

## Native click-through with a real model

```
xvfb-run -a -s "-screen 0 1440x1000x24" dbus-run-session -- \
  node tests/e2e/tauri-native-clickthrough.mjs --model <absolute .gguf> [--app <binary>] [--services <folder>] \
  [--out <folder>] [--driver <program>] [--skip-merge]
```

Added 2026-11-30 (thread "Bring all new features into the desktop app"). It drives the real window on the **native
NEXUS runtime** with a real model; no Ollama, llama.cpp or mock upstream is started (runs through those count as
mocks in this project).

Since 2026-12-07 it also chats with the GGUF loaded directly (`Chat (direct load):`, no conversion; the reply must
name Paris) and runs Runtime › Retrieval "Try a sweep" (`Runtime › Retrieval:`): an incremental, in-order sweep of
one slice per call over the test's own three short sections, then "Next cycle" until it is answered or every slice
was read; the resumed call must continue the cycle count. Both are skipped by `--mpi-only`. Re-check just these with
`--only "Chat (direct load):,Runtime › Retrieval:"`.

| Option | Type, default | What it does |
|---|---|---|
| `--model <file>` | absolute path, required | A GGUF text model. It is copied into the run's models folder and, as `*-copy.gguf`, into a separate folder picked with Browse folder. |
| `--app <binary>` | path; default `claude-rust/target/debug/claude-rust` | The built app. |
| `--services <folder>` | path; default `<repository>/target/release` | The folder with `nexus-proxy` and `nexus-runtime`. |
| `--out <folder>` | path; default `<repository>/test-output/native-clickthrough` | Results, `driver.log` and `screens/`. |
| `--driver <program>` | default `WebKitWebDriver` | The WebDriver server. |
| `--skip-merge` | flag | Leaves out the Merge check (it needs disk for two more model copies). |
| `--keep-work` | flag | Keeps the temporary home, data and models folder (removed by default; each run copies the model several times). |
| `--only <prefixes>` | comma-separated text; default none | Runs only the checks whose name starts with one of the prefixes, plus the start check and the every-view check. Added 2026-12-06 for SWM-13: `--only "Peer swarm:"` re-verifies the Peer swarm screen with just one GGUF. The prefixes only select checks; they never reach a shell or path. |
| `--peer-tool` | path | `<repo>/target/release/examples/peer_updates`. The test-only example that signs "peer" updates with throwaway keys for the Updates check (build it with `cargo build -p nexus-runtime --release --example peer_updates`). When missing, that check fails with this hint. |

Checks: (1) the app starts the proxy and the runtime; (2) Models › Model Workshop › Convert: Browse folder… answers
the GTK folder dialog (Ctrl+L, the path, Return), the queued GGUF converts to `.nexus` after the native
confirmation; (3) Chat lists the converted model (through the proxy's runtime upstream) and a typed message gets a
reply; (4) Train LoRA runs a native job to "Adapter kept", Inspect update shows the manifest, Use in chat installs
the adapter and chat answers with it; (5) Merge (SLERP) of two copies completes; (6) Grow: Scan lists the model, a
26-layer depth grow of the 24-layer model is placed in the models folder, and the Passive training step loads;
(7) Updates (.nxu): the trained update is verified against the model and inspected, three peers' updates made from it
(each signed by its own throwaway key) plus a junk file are combined from an inbox by the confirmed aggregate job, the
junk is refused, and the combined update is installed and used in chat; (8) every main view opens without page errors. Confirmations are approved with Tab then Return (Cancel is the default button). Exit codes: 0 all
passed, 1 a check failed, 2 the run could not start. Run it as an ordinary account (not root), with `xdotool`,
ImageMagick `import` and `webkit2gtk-driver` installed. A failed check saves both the web view (`fail-N.png`) and
the whole X screen (`fail-N-screen.png`), because native dialogs are not in the web view.

Security: test-only, not shipped. A fresh home, data and models folder under the temp folder; an allow-listed
environment for the app; child programs started with argument arrays (CWE-78); nothing is downloaded.

**On Windows** (added 2026-11-30): the same script drives the app through WebView2 instead of WebDriver.

```
node tests\e2e\tauri-native-clickthrough.mjs --model A:\nexus-tests\models\<model>.gguf --work A:\nexus-tests\ct-work ^
  --app <claude-rust.exe> --services <folder with nexus-proxy.exe and nexus-runtime.exe> --peer-tool <peer_updates.exe> --out A:\nexus-tests\ct-out
```

| Option | Type, default | What it does |
|---|---|---|
| `--work <folder>` | absolute path, required on Windows | The run's home, data and models folders. `USERPROFILE`, `APPDATA`, `LOCALAPPDATA` and `TEMP` of the app point into it, so nothing lands on the system drive. |

How it differs from Linux: the app is started with `WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS=--remote-debugging-port=<port>`
and driven over the Chrome DevTools Protocol (`scripts/win/cdp.mjs`, loopback only); native confirmations are
answered through UI Automation (`scripts/win/dialog.ps1`, which presses the one button that is not Cancel); the
process tree is closed with `taskkill /T /F` at the end. The Windows folder picker is **not driven**: check 2
converts the model the Workshop detected in the models folder, and Merge ticks the detected `-copy` model. Run it as
an ordinary account; the debugging port is bound to 127.0.0.1 and only for the test's own app process
(SECURITY-WARNING: never set that variable for a normal app start, it opens the web view to local debuggers).

## Examples

```bash
# Basic: build the interface and the app, then start it with the default data folder.
cd claude-ui && npm ci && npm run build
cd ../claude-rust && cargo build -p claude-rust && ./target/debug/claude-rust

# Common: a throw-away data folder for trying settings.
D="$(mktemp -d)" && cargo run -p claude-rust -- --nexus-data-dir="$D"

# Checks before a commit.
cargo fmt --all --check && cargo clippy --workspace --all-targets -- -D warnings && cargo test --workspace
../claude-ui/node_modules/.bin/tsx parity/generate-fixtures.ts --check
node scripts/render-icons.mjs --check

# Interface development (INSECURE - DEV ONLY): dev server plus a development build of the app.
(cd ../claude-ui && npm run dev) &
cargo run -p claude-rust --no-default-features -- --nexus-data-dir="$(mktemp -d)"

# Advanced: release build and the end-to-end test on a Linux server, archived in HistoryTest.
(cd .. && cargo build --release -p nexus-proxy -p nexus-runtime --features nexus-runtime/docconv)
cargo build -p claude-rust --release
node ../scripts/build-gateway-bundle.mjs target/release/gateway      # a new folder; the script never replaces one
OUT="$(mktemp -d)"
python3 ../scripts/history_test.py run --area claude-rust --kind e2e --title "Tauri end-to-end test (release)" \
  --what "..." --how "..." --results "$OUT/results.json" --log "$OUT/driver.log" -- \
  xvfb-run -a -s "-screen 0 1440x900x24" dbus-run-session -- \
  node tests/e2e/tauri-smoke.mjs --app target/release/claude-rust --out "$OUT"
```

## Troubleshooting

| Message | Cause and fix |
|---|---|
| `failed to read ... claude-ui/dist` or an empty window | The interface was not built. Run `npm ci && npm run build` in `claude-ui/`, then build the app again. |
| `Package webkit2gtk-4.1 was not found` | The WebKitGTK development files are missing. Install `libwebkit2gtk-4.1-dev` (and the other packages under Build requirements). |
| `Page sandbox off: bubblewrap (/usr/bin/bwrap) is not installed` | Install `bubblewrap` (and `xdg-dbus-proxy`) and restart the app. |
| `Page sandbox off: bubblewrap could not start on this system` | User namespaces are turned off (some containers, hardened kernels, AppArmor policies that restrict unprivileged namespaces). Allow them for bubblewrap, or accept the risk; the app keeps working without the sandbox. |
| `NEXUS Desktop could not start` dialog | The data folder could not be opened or the window could not be created. The reason is in the dialog and on standard error; check that the folder exists, is yours and is not a symbolic link. |
| Keys and the vault are unavailable | No Secret Service answers (Linux without GNOME Keyring or KWallet), or the macOS or Windows key store refused. Start a keyring and restart the app. Nothing is ever written in plain text instead. |
| The Quick Ask shortcut does nothing | The session is Wayland-only (the shortcut needs X11), or another program holds the same keys. Choose another shortcut in Settings › Shortcuts. |
| A second launch only shows the existing window | One copy runs per user session; a second `--nexus-data-dir` is ignored. Quit the running copy first. |
| End-to-end test: `... is needed (...); see docs/commands/claude-rust.md` | Install the named tool (see End-to-end test). |
| End-to-end test: `No D-Bus session bus` | Run it under `dbus-run-session --`. |
| End-to-end test: `.../gateway/gateway.js is missing` (exit code 2) | Build the gateway bundle beside the binary you test: `node ../scripts/build-gateway-bundle.mjs target/release/gateway` (or `target/debug/gateway`). |
| The gateway shows "The MCP gateway needs Node.js 22.13 or newer (found ...)" | The `node` the app found is older, or its version could not be read. Install Node.js 22.13 or newer (nodejs.org or the system's packages), or enter the full path of a newer `node` in Settings › Services › MCP Gateway › Node.js program. |
| The gateway shows "The MCP gateway needs Node.js 22.13 or newer, and node was not found" | No `node` is in the app's folder or in an absolute `PATH` entry. Install Node.js, or enter its full path in Settings › Services › MCP Gateway › Node.js program. |
| The gateway shows "This build does not include the MCP gateway." | `gateway/gateway.js` is not in the app's resource folder. For a build without an installer, build the bundle into `target/<profile>/gateway`. |
| End-to-end test: `# watchdog: the smoke test took longer than 300 s` | The app or the driver did not start. Read `driver.log` in the output folder. |
| `bwrap: Can't find source path ...: Permission denied`, then the app closes | An entry in `XDG_DATA_DIRS` names a folder this account cannot read (for example after `su` from another account without a login shell). WebKit's sandbox binds the folders listed there and refuses to start, and the app closes rather than show the page without it (fail closed). Remove that entry, or start the app from the account's own login session (`su - <account>`). |
