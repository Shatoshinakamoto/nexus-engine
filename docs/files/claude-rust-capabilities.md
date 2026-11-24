# claude-rust window capability (`capabilities/main.json`)

**What this is.** The one Tauri 2 capability of [claude-rust](../features/claude-desktop.md): the list of
commands the app window may call. It lives at
[`claude-rust/src-tauri/capabilities/main.json`](../../claude-rust/src-tauri/capabilities/main.json).
`tauri-build` reads it when the app is built (`src-tauri/build.rs`), checks every permission name, and compiles
the result into the program; Tauri's runtime authority then checks every call from the page against it before
any Rust code runs. The installed app never reads the file. It is active because
[`tauri.conf.json`](../configuration/claude-rust-tauri-conf.md) lists it in `app.security.capabilities`; any
other file put in `capabilities/` stays inactive until it is listed there too.

**Format.** JSON in Tauri's capability schema (`$schema` points at the schema tauri-build writes to
`src-tauri/gen/schemas/`, which is generated on every build and not committed).

| Key | Value | Meaning |
|---|---|---|
| `identifier` | `main` | The name `app.security.capabilities` refers to. |
| `description` | one sentence | For reviewers; no effect. |
| `windows` | `["main"]` | Applies only to the window labelled `main` (the app creates no other window). |
| `local` | `true` | Applies only to the app's own pages: `tauri://localhost` (Linux, macOS), `http://tauri.localhost` (Windows), and the Vite dev server in development builds. A remote page shown in the window would get no permission at all. |
| `permissions` | three entries, below | Everything not listed is denied. |
| `remote`, `webviews`, `platforms` | not set | No remote origin may call the app; no per-web-view or per-platform exceptions. |

## Entries

| Permission | Added | Requested by | Why it is there |
|---|---|---|---|
| `allow-bridge-call` | 2026-11-23 | NEXUS Desktop redesign plan, section 9.4 (the bridge), and claude-ui `src/bridge/transport.ts` | Lets the page call the app's one command, `bridge_call(method, payload)`. tauri-build generates this permission because `build.rs` declares the command (`AppManifest::commands(&["bridge_call"])`); without that declaration Tauri would let every window call every app command. |
| `core:event:allow-listen` | 2026-11-23 | the same transport (`listen("nexus://event")`) | Lets the page receive the app's `nexus://event` events: service status, chat streams, model pulls and approvals. |
| `core:event:allow-unlisten` | 2026-11-23 | the same transport | Lets a view stop listening when it closes, so listeners do not pile up. |

`bridge_call` then checks every call again in Rust: the caller must be the `main` window showing the app's own
origin (`claude_rust_core::bridge::sender_allowed`, CWE-346), the method name must be on the bridge's
allow-list, and each method validates its payload and size (deny by default; CWE-749, CWE-20). The methods are
listed in [the allow-lists page](claude-desktop-allowlists.md#7-bridge-methods).

## What is not granted

Everything else, including:

- `core:default` and every other `core:*` set: no window, web view, app, path, menu, tray, image or resource
  commands from the page, so it cannot retitle, move, open or close windows or resolve folder paths.
- `core:event:allow-emit` and `allow-emit-to`: the page cannot send events, so it cannot fake an app event to
  itself or to another listener.
- Every plugin permission: no file system, shell, opener, HTTP, dialog, clipboard, notification, process,
  updater or global-shortcut command. The global shortcut (Quick Ask) is registered from Rust only, and native
  dialogs are shown by Rust only. The updater plugin (registered only in a build with an update feed, 2026-11-24)
  is reached from Rust only, through the `updates.check` and `updates.install` bridge methods; the unit test
  `updates::tests::the_window_has_no_updater_permission` fails if an updater permission is added here.

The end-to-end test calls such commands from the page (`plugin:event|emit`, `plugin:event|emit_to`,
`plugin:window|set_title`, `plugin:webview|create_webview_window`, `plugin:app|version`,
`plugin:path|resolve_directory`, `plugin:resources|close`, `plugin:global-shortcut|register`,
`plugin:menu|new`) and fails if any is allowed or if a window or web view appears.

## How to change it

1. Prefer a new bridge method, checked in Rust (`core/src/bridge.rs`), over a new Tauri or plugin permission:
   the bridge validates payloads, rate-limits and audits; a plugin permission hands the page the plugin's whole
   command.
2. If a permission is really needed, add the narrowest one (an `allow-<command>` permission, never a plugin's
   `default` set), with a row in the table above: the date, who asked for it and why.
3. Update the unit test `the_window_may_call_one_command_and_listen_for_events` in `src-tauri/src/main.rs`
   (it fails on any change, on purpose), the end-to-end test's list of refused commands, this page, the
   [changelog](../CHANGELOG.md) and the [security log](../SECURITY-LOG.md).
4. Run `cargo test -p claude-rust`, `cargo build -p claude-rust` (tauri-build rejects unknown permission names)
   and the end-to-end test.
5. The project owner approves in a reviewed pull request.

## Risks of getting it wrong

| Change | Risk |
|---|---|
| Adding `remote` URLs | Any page from those origins shown in the window could call the bridge: settings, keys, services. Never add one. |
| `local: false` or dropping `windows` | The permissions would apply to pages and windows they were not meant for. |
| Adding `core:default` | Window, web view and path commands for the page: it could open web views or learn folder paths. |
| A plugin's `default` set (for example `fs:default`, `shell:default`) | Injected script could read or write files or start programs (CWE-250, CWE-78). |
| `core:event:allow-emit` | The page could fake app events (a forged approval prompt or status). |
| A second capability file listed in `app.security.capabilities` | Its permissions add up with this one's. |

## Verify

```sh
# From claude-rust/. Unit tests that pin the capability and the configuration:
cargo test -p claude-rust
# End-to-end (Linux, ordinary account): includes "commands outside the app's capability are refused".
xvfb-run -a -s "-screen 0 1440x900x24" dbus-run-session -- node tests/e2e/tauri-smoke.mjs --app target/debug/claude-rust
```

The archived runs are listed on the [feature page](../features/claude-desktop.md#8-test-evidence). At 6845144 the unit test passes on Linux and on Windows
([`2026-11-23_192911Z_claude-rust_6845144`](../../HistoryTest/runs/2026-11-23_192911Z_claude-rust_6845144/RUN.md),
[`2026-11-23_193003Z_claude-rust_6845144-2`](../../HistoryTest/runs/2026-11-23_193003Z_claude-rust_6845144-2/RUN.md)), and the end-to-end check of refused commands passes for the
debug and the release build on Linux ([`2026-11-23_192923Z_claude-rust_6845144`](../../HistoryTest/runs/2026-11-23_192923Z_claude-rust_6845144/RUN.md),
[`2026-11-23_193243Z_claude-rust_6845144`](../../HistoryTest/runs/2026-11-23_193243Z_claude-rust_6845144/RUN.md)).
