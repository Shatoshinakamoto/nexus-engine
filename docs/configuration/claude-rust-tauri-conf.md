# `tauri.conf.json`: claude-rust window and security settings

The Tauri 2 configuration of [claude-rust](../features/claude-desktop.md), the Rust variant of the redesigned NEXUS
Desktop app. It decides where the interface comes from, the Content-Security-Policy and response headers of the
window, which capability the window gets, and the app's name and identifier.

## Location, format and loading

| File | Used for |
|---|---|
| [`claude-rust/src-tauri/tauri.conf.json`](../../claude-rust/src-tauri/tauri.conf.json) | every platform |
| [`claude-rust/src-tauri/tauri.windows.conf.json`](../../claude-rust/src-tauri/tauri.windows.conf.json) | Windows builds only: the window's CSP with Tauri's Windows IPC origin |

- **Format:** JSON, checked against Tauri's schema (`$schema`, for editors). JSON has no comments, so every key is
  described on this page.
- **Read when the app is built, never when it runs.** `tauri-build` (in `src-tauri/build.rs`) and
  `tauri::generate_context!()` read the files and compile the values into the program. A change takes effect
  with the next `cargo build`; cargo reruns the build script when the files change. The installed app does not
  read these files, so they cannot be edited to change a built app.
- **Load order** (later wins), merged with JSON Merge Patch (RFC 7396): objects are merged key by key; strings,
  numbers, booleans and arrays replace the earlier value whole; `null` removes a key.
  1. `tauri.conf.json`.
  2. `tauri.<platform>.conf.json` for the platform being built: `tauri.linux.conf.json`, `tauri.windows.conf.json`
     or `tauri.macos.conf.json` (Tauri also reads `.json5` and `Tauri.<platform>.toml` spellings). Only the Windows
     file exists.
  3. The `TAURI_CONFIG` environment variable of the build (a JSON object; the Tauri CLI sets it for
     `tauri build --config`). Release builds must run without it: see [Security impact](#security-impact).
- **Checked by:** the unit tests in `src-tauri/src/main.rs` (`the_window_gets_the_shared_strict_csp`,
  `the_window_may_call_one_command_and_listen_for_events`, `release_builds_accept_no_dev_server`), the CSP tests in
  `core/src/csp.rs` and `core/tests/parity.rs`, and the end-to-end test
  ([`tests/e2e/tauri-smoke.mjs`](../commands/claude-rust.md#end-to-end-test)), which reads the headers the running
  app actually sends and probes what the page can reach.
- **Secrets:** none. No key here holds or may hold a secret: the files are committed and compiled into the
  program. API keys live in the OS key store (Settings › Keys).

## Keys of `tauri.conf.json`

"Tauri default" is what Tauri 2.12.7 uses when the key is left out.

### Top level

| Key | Type | Value | Tauri default | Allowed | Required | Description |
|---|---|---|---|---|---|---|
| `$schema` | string | `https://schema.tauri.app/config/2` | none | a URL | no | Editor validation only; no effect on the build. |
| `productName` | string | `NEXUS Desktop` | the crate name | | no | The app's name in package metadata, the macOS menu and, later, installers (plan PR 5). The window title is set in code (`PRODUCT_NAME` in `core/src/paths.rs`). |
| `identifier` | string | `dev.nexusengine.nexus-desktop` | none | reverse-DNS: letters, digits, `-` and `.` | yes | Names the data folder (`dev.nexusengine.nexus-desktop` under `$XDG_DATA_HOME` or `~/.local/share` on Linux, `~/Library/Application Support` on macOS, `%APPDATA%` on Windows), the OS key store entries, the single-instance lock and the macOS bundle id. Must equal `BUNDLE_ID` in `core/src/paths.rs` (unit test). Changing it moves the data folder and the keys: settings, vault and activity log are no longer found. It was changed once, on 2026-11-24, from `dev.nexusengine.claude-rust` (unreleased preview) to the final `dev.nexusengine.nexus-desktop` (owner's decision, plan section 11.2 step N2); the first-run wizard imports the preview's settings file. |
| `mainBinaryName` | string | `nexus-desktop` | the crate name (`claude-rust`) | letters, digits and `-` | no | The program name inside installers: `/usr/bin/nexus-desktop` from the deb and rpm, `nexus-desktop.exe` on Windows. `cargo build` still writes `target/<profile>/claude-rust`. Set on 2026-11-24 with the final name (plan section 11.2, step N2). |
| `version` | | not set | the crate version | | no | Taken from `claude-rust/Cargo.toml` (`0.1.0`). |

### `build`

| Key | Type | Value | Tauri default | Allowed | Required | Description |
|---|---|---|---|---|---|---|
| `build.frontendDist` | string | `../../claude-ui/dist` | none | a folder (Tauri also accepts a URL: never use one) | yes | The shared interface, embedded into the program at compile time by the `custom-protocol` feature (on by default). Run `npm run build` in `claude-ui/` first. |
| `build.devUrl` | string | `http://127.0.0.1:5173` | none | a loopback URL | no | Loaded instead of the embedded files only by development builds (`--no-default-features`). Must match `DEV_ORIGIN` in `src-tauri/src/main.rs`, the one extra origin the bridge, navigation and download rules accept, and only in those builds. Release builds ignore it. |
| `build.beforeDevCommand`, `build.beforeBuildCommand` | string | not set | none | | no | Left out on purpose: the Tauri CLI would run them through a shell. The interface is built as its own step, so no hidden command runs during a build. |

### `app`

| Key | Type | Value | Tauri default | Allowed | Required | Description |
|---|---|---|---|---|---|---|
| `app.windows` | array | `[]` | `[]` | must stay `[]` | no | The window is created in code (`src-tauri/src/window.rs`) with its navigation, new-window, download and permission guards. A window listed here would be created by Tauri without them (unit test). |
| `app.withGlobalTauri` | boolean | `false` | `false` | | no | No `window.__TAURI__` object: the interface imports the two functions it uses (`invoke`, `listen`) from its own bundle, so Tauri's API is not on the page's global scope (end-to-end check). |
| `app.macOSPrivateApi` | boolean | `false` | `false` | | no | No effect from Tauri 2.12.1 on (Tauri now always enables the transparent-background API it controlled). Kept `false` so an older Tauri would not turn it on. |

### `app.security`

| Key | Type | Value | Tauri default | Allowed | Required | Description |
|---|---|---|---|---|---|---|
| `csp` | string | the policy in [The window's CSP](#the-windows-csp) | none (no policy) | | yes | Sent as the `Content-Security-Policy` header with every response of the app's own protocol (`tauri://localhost`; `http://tauri.localhost` on Windows). Tauri adds `'sha256-…'` sources for the scripts it injects itself. |
| `devCsp` | string | the same policy | none | | no | The policy of development builds; kept identical, so the dev server runs under the same rules. |
| `freezePrototype` | boolean | `true` | `false` | | no | Runs `Object.freeze(Object.prototype)` before any page script in every web view, so injected code cannot add to or replace shared prototypes, including those Tauri's IPC uses (CWE-1321). |
| `dangerousDisableAssetCspModification` | boolean or list of directives | `false` | `false` | keep `false` | no | With `false`, Tauri hashes the page's own scripts and styles into the policy at build time. `true` (or a list) removes that, so a later change would only work by loosening the policy. |
| `assetProtocol.enable` | boolean | `false` | `false` | keep `false` | no | No `asset://` protocol, so the page cannot read files from disk (CWE-22, CWE-552). `assetProtocol.scope` is not set. |
| `pattern.use` | string | `brownfield` | `brownfield` | `brownfield`, `isolation` | no | The page calls Rust directly. The isolation pattern (a sandboxed frame that inspects every IPC message first) is not used; see [Accepted risks](#accepted-risks). |
| `capabilities` | list of capability identifiers | `["main"]` | `[]`, which enables every file in `capabilities/` | | no | Only the listed capability is active; another file placed in `capabilities/` is ignored until it is listed here (and the unit test fails). The capability itself: [claude-rust capabilities](../files/claude-rust-capabilities.md). |
| `headers` | object | four headers, below | none | Tauri's fixed list of header names | no | Extra headers on every response of the app's protocol. |

`app.security.headers`:

| Header | Value | Why |
|---|---|---|
| `Cross-Origin-Opener-Policy` | `same-origin` | No page of another origin keeps a handle to the app's window. |
| `Cross-Origin-Resource-Policy` | `same-origin` | No other origin may load the app's files. |
| `X-Content-Type-Options` | `nosniff` | Files are used only as the type they are served with (CWE-430). |
| `Permissions-Policy` | `camera=(), microphone=(self), geolocation=(), usb=(), serial=(), hid=(), bluetooth=(), payment=()` | These browser features are off for the page, except the microphone for the app page itself (dictation, DEV-29, 2026-12-06). Frames still get none. The window refuses every permission request in code (`window.rs`) except the microphone while `voice.arm` holds its 130 s window. |

Tauri accepts only a fixed set of header names here: these four, `Cross-Origin-Embedder-Policy`, the
`Access-Control-*` names, `Service-Worker-Allowed`, `Timing-Allow-Origin` and `Tauri-Custom-Header`.

### `bundle`

| Key | Type | Value | Tauri default | Allowed | Required | Description |
|---|---|---|---|---|---|---|
| `bundle.active` | boolean | `false` | `false` | | no | No installers yet (plan PR 5); `cargo build` builds the program only. |
| `bundle.icon` | list of paths | the six files in `src-tauri/icons/` | none | | no | The window icon and, on Windows, the program's icon resource (from `icon.ico`). Rendered from `icons/icon.svg` by `scripts/render-icons.mjs`, whose `--check` fails when a file differs. |
| `plugins.updater` | object | absent | absent | `pubkey` (minisign public key), `endpoints` (https only), `requireSignedVersion: true` | no | Not in the committed file. `scripts/package.mjs --update-pubkey --update-endpoint` adds it at package time, and only then is the updater plugin registered (`src-tauri/src/updates.rs` `configured`). The app also refuses it, and so has no updater, when an endpoint is not https or carries credentials, `requireSignedVersion` is off, or `dangerousInsecureTransportProtocol`, `dangerousAcceptInvalidCerts`, `dangerousAcceptInvalidHostnames` or `allowDowngrades` is set (CWE-319, CWE-295, CWE-757). Added 2026-11-24, plan section 10.4. |
| `plugins.deep-link.desktop.schemes` | list of strings | `["nexus"]` | absent (no scheme) | lowercase scheme names; keep only `nexus` | no | URL schemes the OS hands to NEXUS Desktop (`tauri-plugin-deep-link`, NTI-96, added 2026-12-12). Installers write it into the bundle (Info.plist, `.desktop` MimeType, Windows registry); at start Windows and Linux register it if missing. Only `nexus://add_mcp?...` and, since 2026-12-26, `nexus://studio/<recipe>` links are acted on (`src-tauri/src/deep_link.rs`, `mcp_link::os_link_event`). The first only opens the review card, the second only picks a [Studio recipe](../features/studio-recipes.md); neither starts or saves anything. Do not add `lmstudio` or `http`/`https`: that would take over another app's or the browser's links (CWE-352 style hijack). No `deep-link` permission is granted to the window. |

## The window's CSP

| Directive | Value | Effect |
|---|---|---|
| `default-src` | `'self'` | Anything not listed below comes only from the app's own files. |
| `script-src` | `'self'` (plus Tauri's hashes) | No inline script, no `eval`, no remote script (CWE-79, CWE-95). |
| `style-src` | `'self'` | No inline or remote styles. |
| `img-src` | `'self' data:` | The app's images and `data:` images (icons drawn by the interface). |
| `font-src` | `'self'` | Bundled fonts only. |
| `connect-src` | `'self' ipc:` (Windows: `'self' ipc: http://ipc.localhost`) | The page can talk only to Tauri's IPC; services, the internet and the model catalog are reached through the bridge in Rust (CWE-918). |
| `object-src`, `frame-src`, `worker-src` | `'none'` | No plugins, frames or workers. |
| `base-uri`, `form-action` | `'none'` | No `<base>` changes and no form posts. |
| `frame-ancestors` | `'none'` | No page can frame the app (CWE-1021); this works because Tauri sends the policy as a header. |

The text comes from one place: claude-ui `src/shared/csp.ts` (`STRICT_CSP_HEADER`, which claude-electron sends)
and its Rust copy `core/src/csp.rs` (`tauri_csp_header(windows)`); the tests fail when either file here differs.

## `tauri.windows.conf.json`

It sets only `app.security.csp` and `devCsp`: the same policy with `http://ipc.localhost` added to `connect-src`.

- **Why only on Windows:** WebView2 cannot send requests to custom URL schemes, so on Windows Tauri serves its IPC
  at `http://ipc.localhost` and answers those requests inside the app; they never reach the network. On Linux
  and macOS the IPC uses the `ipc:` scheme, and an `http://ipc.localhost` source would only let the page send
  requests to whatever listens on port 80 of the loopback address, where the system resolves `*.localhost` names
  there. So it is left out on those platforms (CWE-918; found and fixed on 2026-11-23, see the
  [security log](../SECURITY-LOG.md)).
- **Why the whole policy is repeated:** a merge patch replaces strings whole, so the file must hold the full
  policy. The unit test checks that it equals `tauri_csp_header(true)` and that the file changes nothing else.

## Security impact

| Setting | Secure value | What goes wrong otherwise | Reference |
|---|---|---|---|
| `build.frontendDist` | a local folder | A URL would load a remote page into a window that can call the bridge. | CWE-494, CWE-829, NIST SI-7 |
| `build.devUrl` | a loopback URL | Development builds would load a page from another machine. Release builds never use it. | CWE-829 |
| `app.windows` | `[]` | A window from the configuration has no navigation, download or permission guards. | CWE-601, OWASP ASVS V14.5 |
| `app.withGlobalTauri` | `false` | Tauri's API on the global scope is easier for injected code to reach. | NIST CM-7 |
| `app.security.csp`, `devCsp` | the strict policy | Any loosening (inline script, `eval`, remote origins) lets an injected script run and call the bridge. | CWE-79, OWASP ASVS V14.4.3, NIST SC-18 |
| `freezePrototype` | `true` | Prototype pollution can change how Tauri's IPC or the interface behaves. | CWE-1321 |
| `dangerousDisableAssetCspModification` | `false` | Tauri's script hashes are dropped; the policy has to be loosened to keep working. | CWE-79 |
| `assetProtocol.enable` | `false` | The page can read files on disk through `asset://`. | CWE-22, CWE-552 |
| `pattern.use` | `brownfield` (accepted) or `isolation` | See [Accepted risks](#accepted-risks). | NIST SC-39 |
| `capabilities` | `["main"]` | Another capability file would be enabled just by being added to the folder. | NIST AC-6, CM-7 |
| `headers` | as listed | Other windows could keep a handle to the app or embed its files; type sniffing. | CWE-1021, CWE-430 |
| `TAURI_CONFIG` (build environment) | unset | Any key above, the CSP included, can be replaced at build time without a change to the files. | NIST CM-5, SSDF PS.1 |

## Annotated example

The committed file, with comments added for reading. JSON allows no comments, so this copy is not a valid
configuration file; the real file is the same without the comments.

```jsonc
{
  "$schema": "https://schema.tauri.app/config/2",        // editors only
  "productName": "NEXUS Desktop",
  "identifier": "dev.nexusengine.nexus-desktop",          // data folder, key store, single-instance lock
  "mainBinaryName": "nexus-desktop",                      // installed program name (/usr/bin/nexus-desktop)
  "build": {
    "frontendDist": "../../claude-ui/dist",               // embedded at compile time; never a URL
    "devUrl": "http://127.0.0.1:5173"                     // development builds only; loopback only
  },
  "app": {
    "windows": [],                                        // the window is made in code, with its guards
    "withGlobalTauri": false,                             // no window.__TAURI__
    "macOSPrivateApi": false,                             // no effect from Tauri 2.12.1 on
    "security": {
      "csp": "default-src 'self'; script-src 'self'; ...; connect-src 'self' ipc:; ...; frame-ancestors 'none'",
      "devCsp": "(the same policy)",
      "freezePrototype": true,                            // Object.prototype frozen before page scripts
      "dangerousDisableAssetCspModification": false,      // keep Tauri's script hashes
      "assetProtocol": { "enable": false },               // the page cannot read files
      "pattern": { "use": "brownfield" },                 // no isolation frame (accepted risk)
      "capabilities": ["main"],                           // only capabilities/main.json
      "headers": {
        "Cross-Origin-Opener-Policy": "same-origin",
        "Cross-Origin-Resource-Policy": "same-origin",
        "X-Content-Type-Options": "nosniff",
        "Permissions-Policy": "camera=(), microphone=(self), geolocation=(), usb=(), serial=(), hid=(), bluetooth=(), payment=()"
      }
    }
  },
  "bundle": {
    "active": false,                                      // no installers yet (plan PR 5)
    "icon": ["icons/icon.png", "icons/32x32.png", "icons/128x128.png",
             "icons/128x128@2x.png", "icons/icon.icns", "icons/icon.ico"]
  }
}
```

## How to change a setting

1. For the CSP, change claude-ui `src/shared/csp.ts` and `core/src/csp.rs` first, then copy the header text into
   `csp` and `devCsp` of both files. For any other key, edit `tauri.conf.json` (or the Windows file for a
   Windows-only change).
2. Run `cargo test -p claude-rust` in `claude-rust/` (the configuration tests) and `cargo build -p claude-rust`.
3. Run the end-to-end test on Linux; it reads the headers the app sends.
4. Update this page, the [changelog](../CHANGELOG.md) and, for any key in the security tables, the
   [security log](../SECURITY-LOG.md).
5. The project owner approves in a reviewed pull request. A change that loosens the CSP, adds a header source,
   turns on the asset protocol or adds a capability needs a written reason in the pull request.

## Accepted risks

- **No isolation pattern.** Tauri's isolation pattern runs a separate script in a sandboxed frame that can inspect
  and refuse every IPC message before it reaches Rust; it defends against a compromised script inside the page.
  It is not used because every script of the page comes from claude-ui's locked, reviewed bundle, the policy
  allows no other script, and the one command (`bridge_call`) already refuses unknown methods and checks every
  payload in Rust (deny by default), so an isolation script would repeat those checks in JavaScript. Revisit if
  the page ever loads third-party or remote code.
- **`TAURI_CONFIG` at build time.** The build environment can replace any key. Mitigation: build releases with the
  variable unset (`env -u TAURI_CONFIG cargo build -p claude-rust --release`); the end-to-end test checks the
  headers the built app sends on Linux. `TODO(security):` the packaging step (plan PR 5) refuses to build when it
  is set.
- **`http://ipc.localhost` on Windows.** Needed by WebView2 for Tauri's IPC. The requests are answered inside the
  app; the page still cannot reach the network or other loopback services (the CSP has no other source).
- **`data:` images.** Allowed for icons the interface draws. Images cannot run script.

## Troubleshooting

| Problem | Cause and fix |
|---|---|
| Build stops with "failed to resolve the capabilities" | A permission name in `capabilities/main.json` is wrong; tauri-build names the closest match. |
| Build stops because `frontendDist` is missing, or the window is blank | Build the interface first: `npm ci && npm run build` in `claude-ui/`. |
| A blank window or refused IPC on Windows only | `tauri.windows.conf.json` is missing or its policy lacks `http://ipc.localhost`; the unit test names the difference. |
| The built app sends a different policy than the files | `TAURI_CONFIG` was set during the build. Unset it and build again (the build script reruns when it changes). |
| A page error about the policy in a development build | Something in the interface needs a source the policy does not allow. Change the interface; loosening the policy needs the review in step 5. |

## Test evidence

The configuration tests and the end-to-end header checks are archived in
[`HistoryTest/`](../../HistoryTest/README.md); the runs are listed on the
[feature page](../features/claude-desktop.md#8-test-evidence). The configuration tests read both files on every
platform; at 6845144 they pass on Linux
([`2026-11-23_192911Z_claude-rust_6845144`](../../HistoryTest/runs/2026-11-23_192911Z_claude-rust_6845144/RUN.md)) and on Windows
([`2026-11-23_193003Z_claude-rust_6845144-2`](../../HistoryTest/runs/2026-11-23_193003Z_claude-rust_6845144-2/RUN.md)), and the
end-to-end test checks the headers the built app sends on Linux
([`2026-11-23_193243Z_claude-rust_6845144`](../../HistoryTest/runs/2026-11-23_193243Z_claude-rust_6845144/RUN.md)).
