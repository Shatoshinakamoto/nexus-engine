# NEXUS Desktop (redesign): the data folder

> **2026-11-24:** the Electron shell (`claude-electron/`) was removed in plan section 11.2 step N5. Its rows below
> are kept because its data folder may still exist on test machines and NEXUS Desktop imports its settings file;
> the app in use is the Tauri one.

**What this is.** The one folder where the redesigned NEXUS Desktop keeps everything it stores: settings, the activity
log, encrypted keys and app data, service databases and logs, support bundles and the web view's own profile. Written
by the Electron main process (`claude-electron/src/main/paths.ts` and the stores next to it), by the Tauri variant's
core crate (`claude-rust/core/src/paths.rs` and the stores next to it; differences in
[The Tauri variant](#the-tauri-variant-claude-rust)) and by the services they start; the page in the window never
names a path. Plan: §4.2 and §4.7 of
[`docs/architecture/claude-desktop-redesign-plan.md`](../architecture/claude-desktop-redesign-plan.md).
Feature page: [`docs/features/claude-desktop.md`](../features/claude-desktop.md).

## Where it is

| System | Folder |
|---|---|
| Linux | `~/.config/dev.nexusengine.claude-electron/` (or `$XDG_CONFIG_HOME/...`) |
| macOS | `~/Library/Application Support/dev.nexusengine.claude-electron/` |
| Windows | `%APPDATA%\dev.nexusengine.claude-electron\` |
| Any, with `--nexus-data-dir=<absolute path>` | that folder (portable use, tests) |

The folder is named after the app's bundle id. The old desktop app uses `nexus-desktop`, and the universal NEXUS
Desktop (the Tauri app) uses `dev.nexusengine.nexus-desktop` (before 2026-11-24 its preview used
`dev.nexusengine.claude-rust`), so two apps never write the same files or append to one hash-chained activity log.

## Permissions

- The folder and every sub-folder are created with mode `0700`; an existing folder with wider rights is tightened to
  `0700`, and a symbolic link in its place is refused (`ensurePrivateDir` in `fsutil.ts`).
- Files the app writes get mode `0600`. On Linux and macOS the app also sets `umask 077` before anything starts, so
  files the services and Chromium create are owner-only too (the proxy's `nexus_state.db` was `0644` before this was
  added; see the security log, 2026-11-23).
- On Windows the folder sits in the person's own profile, whose access list already limits it to that account.
- Every store writes through a temporary file `.<16 hex characters>.tmp` in the same folder (created with `O_EXCL`,
  flushed, then renamed over the target), so a crash never leaves a half-written file. A leftover `.tmp` file after a
  crash is safe to delete while the app is closed.

The headless smoke test checks these modes on every run (`HistoryTest/runs/2026-11-23_151346Z_claude-electron_e5cadeb`).

## What is inside

| Path | Format | Written by | Contents and rules |
|---|---|---|---|
| `claude-desktop.json` | JSON, at most 64 KiB | the app | Settings. Validated on every load and save; unknown keys dropped; no secrets. Every key: [`docs/configuration/claude-desktop-json.md`](../configuration/claude-desktop-json.md). |
| `claude-desktop.invalid-<ms>.json` | as found | the app | A damaged settings file, moved aside (not deleted) when it could not be read; the app starts with defaults. |
| `config-history/<time>.json` | JSON | the app | The settings file as it was before each save; the newest 10 are kept (plan idea 35). |
| `audit.jsonl` | one JSON object per line | the app | The activity log: who asked for what, the decision (`allowed`, `declined`, `expired`, `auto`, `failed`) and when. Each line holds the SHA-256 of the line before it, so a change or a removed line is detected by Activity › Check the log. Opened append-only without following symbolic links. |
| `audit.1.jsonl` ... `audit.5.jsonl` | same | the app | Older parts of the log, rotated at 5 MiB; 5 are kept. The first line of a new file links to the last line of the old one. |
| `secrets.json` | JSON `{v: 1, items: {name: {setAt, ct}}}` | the app | Keys added in Settings › Keys, each encrypted by the operating system's key store (macOS Keychain, Windows DPAPI, Linux Secret Service or KWallet through Electron `safeStorage`). At most 256 names, 16 KiB per value. No bridge method returns a value. |
| `vault-key.bin` | bytes | the app | The vault's 256-bit AES key from the CSPRNG, stored only wrapped by the operating system's key store. Without the same keyring it cannot be unwrapped. |
| `vault/<slot>.enc` | JSON `{v: 1, alg: "A256GCM", iv, ct}` | the app | Encrypted app data: `conversations`, `ledger`, `workflows`, `prompts`. AES-256-GCM with a fresh 96-bit IV per write; the slot name is bound as additional authenticated data, so a file copied into another slot does not open. At most 8 MiB each. Chat history is written only while Settings › Chat › Keep chat history is on. |
| `services/nexus_state.db` | SQLite | `nexus-proxy` (`--db-path`) | The proxy's memory, failure records and state. Schema: [`docs/files/sqlite-schema.md`](sqlite-schema.md). |
| `services/gateway_state.db` | SQLite (WAL journal, so `-wal` and `-shm` files sit beside it while the gateway runs) | the MCP gateway (`NEXUS_DB_PATH`) | The gateway's own state, when the gateway runs. Owner-only like every file here (the gateway inherits the app's umask 077); the smoke tests of both shells check its mode. |
| `services/pids.json` | JSON `{v: 1, services: {...}}` | the app | Process id, program path and start time of each service the app started, so the next launch can tell its own leftover processes from someone else's (plan §4.8). Emptied on a clean quit. |
| `models/` | model files | `nexus-runtime` (`--models-dir`) | Used only when no folder is listed in Settings › Models › Model folders (the first listed folder is the runtime's models folder otherwise). |
| `logs/<service>.log` | text, one line per entry | the app | Service output, cleaned of control characters and redacted (tokens, keys, passwords, emails, home folder names, private addresses) before it is written. Rotated at 5 MiB to `<service>.1.log` ... `<service>.3.log`; files older than 7 days are removed at start. |
| `diagnostics/nexus-diagnostics-<time>.json` | JSON, at most 2 MiB | the app (Help › About › Save diagnostics) | Versions, service states, the last 500 log lines per service, settings with MCP environment values replaced by their names, the activity log check. No prompts, chats, memories, keys or tool output. Redacted. |
| `Partitions/nexus-ui/` and other Chromium files (`Local State`, `Preferences`, caches, `Singleton*` on Linux) | Chromium's own formats | Electron | The window's browser profile. The page keeps only one convenience in web storage (whether the sidebar is collapsed); app data goes to the vault. `Partitions/` and the caches can be deleted while the app is closed. Keep `Local State`: on Windows it holds the DPAPI-protected key that `safeStorage` uses for `secrets.json` and `vault-key.bin`. |

## The Tauri variant (`claude-rust`)

The same layout and rules, with these differences:

| | Tauri app (universal NEXUS Desktop) |
|---|---|
| Linux | `~/.local/share/dev.nexusengine.nexus-desktop/` (or `$XDG_DATA_HOME/...`) |
| macOS | `~/Library/Application Support/dev.nexusengine.nexus-desktop/` |
| Windows | `%APPDATA%\dev.nexusengine.nexus-desktop\` |
| Earlier preview | `dev.nexusengine.claude-rust` in the same places. The new app never writes there; its first-run wizard offers to import that folder's `claude-desktop.json` (else the Electron version's). Keys and vault data are not carried over (see below). |
| Any | `--nexus-data-dir=<absolute path>`, as for Electron |
| `secrets.json` | JSON `{v: 1, items: {name: {setAt, iv, ct}}}`: each value sealed by the app with AES-256-GCM under a key kept in the operating system's key store, with `nexus-secret/v1/<name>` as additional authenticated data, so a value moved to another name does not open. |
| `vault-key.bin` | Not used. Both data keys, one for `secrets.json` and one for the vault, live only in the operating system's key store (macOS Keychain, Windows Credential Manager, Linux Secret Service) under the service name `dev.nexusengine.nexus-desktop` and the accounts `secrets-key/v1` and `vault-key/v1`. With no key store, keys and vault data are refused, never written in plain text. |
| `vault/<slot>.enc` | The same format `{v: 1, alg: "A256GCM", iv, ct}`, with `nexus-vault/v1/<slot>` as additional authenticated data. |
| `webview/` | Instead of Chromium's files: the web storage and cache of WebKitGTK (Linux) or WebView2 (Windows). WKWebView on macOS cannot be given a folder, so there WebKit keeps the app's store in the account's Library folder. The page keeps only the sidebar state in web storage. Safe to delete while the app is closed. |
| Permissions | `umask 077` before anything starts (Linux, macOS), so WebKit's files and the services' files are owner-only too; the end-to-end test checks the modes of every file on each run. |
| `share-keys/` | Only in a folder chosen with `--nexus-data-dir` (added 2026-12-22, PC finding CSH-PC-3b): the community hub's publisher keys of that copy (`share-ed25519.pk8`, PKCS#8, and the ML-DSA-65 key file beside it once a hybrid signature was made), written by `nexus-runtime`, which the app points there with `NEXUS_SHARE_KEY_DIR`. Created owner-only on first signing and refused when others can read it (CWE-732). The usual data folder has no such folder: there the keys stay in `~/.nexus/share-keys`, shared with `nexus-share` and the IDE. Why: a test or portable copy must not sign as you or write into your key folder. Deleting it gives that copy a new publisher identity; packages it already signed stay valid. See [`docs/features/community-sharing-hub.md`](../features/community-sharing-hub.md), section 4e. |
| `peer-swarm/` | Only in a folder chosen with `--nexus-data-dir` (added 2026-12-22, plan row `SWM-20`): the peer swarm of that copy. `swarm.json` holds its settings and consent ([`configuration/swarm-json.md`](../configuration/swarm-json.md)); `swarm/` holds the node key `identity.pk8` (PKCS#8), the model manifests, and in `share/` the packages it shares or downloaded, the search list and the hub settings with a saved hub key ([`files/share-hub-files.md`](share-hub-files.md)). Written by `nexus-runtime`, which the app points there with `NEXUS_SWARM_SETTINGS`. The runtime makes the folder readable by its owner only before it writes anything into it (0700; on Windows an owner-only access list that everything inside inherits, CWE-732), and the node key and hub settings are owner-only files as well. The usual data folder has no such folder: there the swarm stays in `~/.config/nexus` (Windows `%APPDATA%\nexus`). Why: a test or portable copy must not join the network as your computer. Deleting it, with the app closed, puts that copy's swarm back to a fresh install: off, with a new identity. It may be a link to the usual folder if you want the copy to keep using that one: see [`commands/claude-rust.md`](../commands/claude-rust.md#a-copy-with-its-own-data-folder). |

To start fresh, quit the app, delete the folder and remove the two key-store entries named
`dev.nexusengine.nexus-desktop` (and, for the earlier preview, `dev.nexusengine.claude-rust`) with the system's key manager (Keychain Access, Credential Manager, Seahorse or
KWalletManager). Without those entries, a copied `secrets.json` or vault cannot be opened.

Moving from the preview (`dev.nexusengine.claude-rust`, 2026-11-24): only the settings file is imported. Stored keys and
vault slots stay sealed under the preview's key-store entries, which the new app does not read (each app's keys are its
own; NIST SP 800-57 key separation), so enter those keys again. Nothing of the preview was released, so no user is
affected; delete the old folder and its two key-store entries once the new app works.

## Backing up, moving and removing

- **Back up**: copy the whole folder while the app is closed. `secrets.json` and `vault-key.bin` only open with the
  same operating system account and keyring; on another computer, keys must be added again and the vault starts
  empty.
- **Move to another computer**: Settings › Backup › Export settings, then import the file there. Keys are never
  exported.
- **Start fresh**: quit the app and delete the folder. Outside the folder, only the encryption key Electron keeps
  for `safeStorage` remains: a macOS Keychain or Linux keyring item named after the app, which you can remove with
  the system's key manager. On Windows that key is inside the folder (`Local State`).
- **Never** edit `audit.jsonl` by hand: the chain check will report the change, by design.

## Risks of misconfiguring it

- A data folder on a shared or network drive, or one other accounts can write, lets someone else change the
  settings the app starts services with. Keep it on a local disk under your own account.
- Copying the folder into a place with wider permissions (for example an unencrypted backup readable by others)
  exposes the activity log, service databases and logs; keys and vault data stay encrypted.
- Chromium's `--password-store=basic` (Linux) makes keys unprotected; the app then refuses to store keys and vault
  data instead of writing them that way.
