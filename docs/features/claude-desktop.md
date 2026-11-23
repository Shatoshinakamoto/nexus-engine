# NEXUS Desktop (redesign): shared interface and Electron shell

Status: in development on branch `claude/project-thread-4nhwej`. The shared interface (`claude-ui/`) and the Electron
shell (`claude-electron/`) are built and tested. The Tauri shell (`claude-rust/`), installers and signed packages
come next (plan PRs 3 to 5). The current desktop apps in `desktop/electron`, `desktop/rust` and
`packages/nexus-desktop` are unchanged and keep working side by side.

Plan: [`docs/architecture/claude-desktop-redesign-plan.md`](../architecture/claude-desktop-redesign-plan.md).
Settings file: [`docs/configuration/claude-desktop-json.md`](../configuration/claude-desktop-json.md).
Commands: [`docs/commands/claude-electron.md`](../commands/claude-electron.md), [`docs/commands/claude-ui.md`](../commands/claude-ui.md).
Allow-lists and stored files: [`docs/files/claude-desktop-allowlists.md`](../files/claude-desktop-allowlists.md),
[`docs/files/claude-desktop-data-folder.md`](../files/claude-desktop-data-folder.md).

## 1. Overview

NEXUS Desktop is a desktop app for running and using the NEXUS engine on your own computer: it starts the local
services (nexus-proxy, nexus-runtime, the MCP gateway), lets you chat through the proxy with a receipt of what the
engine did to each prompt, find and download models, manage tools and workflows, look at memory and logs, and
change settings with a review step. One React interface (`claude-ui/`) is shared by two shells:

| Folder | What it is | State |
|---|---|---|
| `claude-ui/` | The interface: views, the typed bridge, shared logic (settings validation, endpoint table, launch plans, CSP, redaction, audit chain, catalog rules) | Built, 88 unit tests, browser smoke test |
| `claude-electron/` | Electron 45 shell: serves the interface from `app://nexus/`, runs the services, asks for confirmations, keeps the stores | Built, 100 unit tests, 19-check headless smoke test |
| `claude-rust/` | Tauri 2 shell with the same bridge | Next (plan PR 3) |

## 2. How it works

```mermaid
flowchart LR
  subgraph Renderer["App window (sandboxed renderer, app://nexus/)"]
    UI["claude-ui views"] --> T["bridge/transport.ts"]
  end
  T -- "window.nexusTransport.call(method, payload)" --> P["preload.cjs (isolated world)"]
  P -- "ipcRenderer.invoke('nexus:call')" --> D["ipc.ts IpcDispatcher\nsender check, allow-list, caps"]
  D --> H["bridge.ts handlers"]
  H --> A["approvals.ts\nnative dialog, digest"]
  A --> L["audit-log.ts\nhash chain"]
  H --> S["supervisor.ts"]
  S -- "spawn, no shell, 127.0.0.1" --> PX["nexus-proxy"]
  S --> RT["nexus-runtime"]
  S -- "utilityProcess" --> GW["MCP gateway"]
  H -- "http.ts, loopback only" --> PX
  H --> C["chat.ts streams"] --> PX
  H --> K["keychain.ts (OS key store)"]
  H --> V["vault.ts (AES-256-GCM)"]
  H --> CF["config-store.ts"]
  H -- "net.fetch, https only" --> HF["huggingface.co (catalog search, opt-in)"]
  H -. "events: nexus:event" .-> P
```

1. The window loads `app://nexus/index.html`. The `app` scheme is handled by the shell itself from the bundled
   `build/ui/` folder; there is no `file://` and no web server.
2. The interface calls `window.nexusTransport.call(method, payload)`. The preload checks the method name against
   the 27 names in `claude-ui/src/bridge/methods.ts`, re-encodes the payload as JSON and sends it on the one IPC
   channel `nexus:call`.
3. The main process (`ipc.ts`) checks that the call came from the top frame of the app's own window showing
   `app://nexus/`, checks the method again, caps the payload per method, turns it into plain JSON and runs the
   handler. Every result comes back as `{ ok, value }` or `{ ok: false, code, error }` with a plain-English message.
4. Handlers that change or delete something (pruning the store, deleting memories, running a tool or workflow,
   changing live tuning, safeguards, the governor, sweep peers, downloading a model, saving sensitive settings,
   importing or resetting settings, removing a key) first show a native confirmation. The decision is bound to the
   SHA-256 digest of the exact request that will run and written to the audit chain, with "failed" when the action
   failed after it was allowed.
5. The supervisor starts each enabled service with its launch plan (`claude-ui/src/shared/launch.ts`): bound to
   127.0.0.1, its own port, its own database in the data folder. It watches health, restarts with back-off (1, 2,
   4, 8, 16 s), stops after 6 crashes in a row, and stops everything it started when the app quits.
6. Chat streams go through the proxy's `/api/chat`; the shell decodes the stream and sends `meta` (only
   `x-nexus-*` receipt headers), `delta`, `done` or `error` events to the window.
7. Events (service status, log lines, audit entries, chat, download progress) reach the window on `nexus:event`.

## 3. How it is secure

Threat model: the renderer shows model output and text from services and catalogs, so it is treated as possibly
compromised. It must not be able to run programs, read files, reach the network, weaken guards, or change sensitive
state without the person seeing a native confirmation. Local services are trusted programs, but their replies are
still bounded and cleaned. Other local users must not read the app's data.

| Control | Where | Standard |
|---|---|---|
| Renderer sandbox, context isolation, no Node.js, no `<webview>`, DevTools only in unpackaged dev builds with `NEXUS_DESKTOP_DEV=1` | `main.ts` `createWindow`, `app.enableSandbox()` | CWE-94, OWASP ASVS V14.2, plan 9.3 |
| One IPC channel; sender must be the app window's top frame on `app://nexus/`; method allow-list (also against prototype keys); per-method payload caps; plain-JSON re-encoding; 64 calls in flight | `ipc.ts`, `preload.ts`, `limits.ts` | CWE-346, CWE-749, CWE-1321, CWE-20, CWE-400 |
| Strict CSP as a header on every `app://` response (`script-src 'self'`, no eval, `object-src`/`frame-src`/`worker-src 'none'`, `frame-ancestors 'none'`), `nosniff`, `no-referrer` | `ui-files.ts`, `claude-ui/src/shared/csp.ts` | CWE-79, ASVS V14.4 |
| Deny by default: only clipboard writes from the app page are allowed; navigation, redirects, new windows, frames to other sites and webviews are refused; links open in the system browser only for allow-listed https hosts, at most 5 a minute, audited | `main.ts` `hardenContents`, `hardenSession`, `claude-ui/src/shared/links.ts` | CWE-601, CWE-1021, CWE-250, NIST AC-6 |
| Request filter: the window may load only `app://nexus/`, `blob:app://nexus/` and `data:image/`; the shell's own session only https to the catalog hosts | `ui-files.ts` `rendererRequestAllowed`, `shellRequestAllowed` | CWE-918, NIST SC-7 |
| No network on its own: catalog search is the only internet request and only when you search (switch in Settings › Privacy); Chromium's spell-check dictionary download is disabled at session start | `catalog-search.ts`, `main.ts` `quietSpellChecker` | CWE-359, NIST SC-7 |
| Native confirmations: Cancel is the default and the Esc answer, closes as cancelled after 120 s, at most 5 waiting, bidi and control characters in quoted values are escaped, decisions bound to the request digest | `approvals.ts`, `describe.ts`, `electron-adapters.ts` | CWE-451, CWE-862, NIST AC-3 |
| Hash-chained, append-only audit log with rotation and verification | `audit-log.ts`, `claude-ui/src/shared/audit.ts` | NIST AU-2, AU-9, AU-10 |
| Services: started without a shell from absolute paths (bare names only from absolute `PATH` entries), bound to 127.0.0.1 with reserved flags the person cannot override, no inherited `NODE_OPTIONS`, `ELECTRON_*` or `NEXUS_*`, loopback always on `NO_PROXY` | `spawn.ts`, `supervisor.ts`, `claude-ui/src/shared/launch.ts` | CWE-78, CWE-427, CWE-15, CWE-668 |
| Orphan check: a recorded process is adopted or stopped only when its executable and start time still match | `spawn.ts` `procIdentity`, `supervisor.ts` | CWE-283 |
| HTTP to services: fixed host 127.0.0.1, checked request paths, no connection pooling or proxy (`agent: false`), size caps and timeouts, error text cleaned and redacted | `http.ts`, `errors.ts` | CWE-918, CWE-113, CWE-668, CWE-400, CWE-209 |
| Keys in the OS key store (Linux: refused when Chromium falls back to `basic_text`), write-only from the interface | `keychain.ts`, `electron-adapters.ts` | CWE-312, CWE-522, NIST IA-5 |
| Vault (conversations, ledger, workflows, prompts): AES-256-GCM with a random key kept in the OS key store, names as associated data, one key creation at a time | `vault.ts` | NIST SC-28, CWE-311, CWE-362 |
| Owner-only data: folders 0700, files 0600 written atomically with `O_EXCL` temporary files, umask 077 for the app and its services | `fsutil.ts`, `main.ts` | CWE-276, CWE-367, CWE-59 |
| Logs and diagnostics redacted (tokens, keys, emails, home folder names, private addresses), terminal escapes removed, bounded | `service-logs.ts`, `diagnostics.ts`, `claude-ui/src/shared/redact.ts` | CWE-532, CWE-117, CWE-150, NIST AU-9 |

Standards applied: NIST SP 800-218 PW.1, PW.5, PW.7, PW.8; NIST SP 800-53 AC-3, AC-6, AU-2, AU-9, AU-10, CM-7, IA-5,
SC-7, SC-28, SI-10; OWASP ASVS 4.0.3 V1.14, V5.1, V12, V14; CWE Top 25 items above. Following these does not by itself
make the app certified against any of them; that needs a formal assessment.

## 4. How to use it

Requirements: Node.js 22.5 or newer, npm, and the NEXUS services built from this repository
(`cargo build --release -p nexus-proxy -p nexus-runtime`). Linux needs a running keyring (GNOME Keyring or KWallet)
for keys and the vault.

```bash
# 1. Build the shared interface.
cd claude-ui && npm ci && npm run build

# 2. Build and start the Electron app.
cd ../claude-electron && npm ci && npm run build
npm start                                  # uses <app data>/dev.nexusengine.claude-electron

# Portable or throw-away data folder:
npx electron . --nexus-data-dir="$HOME/nexus-desktop-test"
```

On first start the app writes `claude-desktop.json` with defaults: the proxy starts automatically in mock-upstream
mode (no model needed), the runtime and gateway are off. Switch `mockUpstream` off in Settings › Services once
Ollama runs. Unpackaged builds look for `nexus-proxy` and `nexus-runtime` in `target/release/` first, then `PATH`.

Development: `cd claude-ui && npm run dev` runs the interface in a browser with the demo bridge (a "Demo data"
banner shows). `NEXUS_DESKTOP_DEV=1 npm start` enables reload and DevTools in an unpackaged build only.

## 5. Dependencies

| Package | Version | Purpose | CVE check |
|---|---|---|---|
| electron | 45.4.1 (Chromium 156, Node.js 24.22.3) | shell | `npm audit` and `osv-scanner` 2026-11-23: none |
| esbuild | 0.28.2 | bundles main process and preload | same: none |
| typescript | 7.0.2 | type check | same: none |
| tsx | 4.23.15 | runs the TypeScript unit tests | same: none |
| @types/node | 24.19.2 | Node.js typings | same: none |
| react / react-dom | 19.3.1 | interface (claude-ui) | `npm audit` and `osv-scanner` 2026-11-23: none |
| vite | 8.3.8 | interface build (claude-ui) | same: none |
| playwright | 1.63.0 (preinstalled on the test machine, not a dependency) | smoke tests | not shipped |

All versions are exact and locked with integrity hashes in each `package-lock.json`. In the build environment
GitHub downloads are blocked, so the Electron binary zip was fetched from the npmmirror.com mirror; it was accepted
because its SHA-256 (`e1d077c7…60b875` for `electron-v45.4.1-linux-x64.zip`) matches `checksums.json` inside the
`electron` npm package, which comes from registry.npmjs.org and is pinned by the lockfile's integrity hash. The
mirror therefore cannot substitute a different binary; see the security log.

## 6. Limitations and known risks

- Not packaged or signed yet: fuses (no RunAsNode, no `NODE_OPTIONS`, no inspect flags, asar integrity), installers
  and code signing land in plan PR 5. Until then an unpackaged build accepts Electron's debugging flags.
- The MCP gateway bundle is not built yet; the gateway shows "Unavailable" until PR 4.
- Windows and macOS are not tested yet in this environment (Linux under Xvfb only). Permission modes are POSIX; on
  Windows the per-user profile ACL protects the data folder.
- Linux without a keyring: keys and the vault are refused (by design) and the interface says so.
- The Tauri shell does not exist yet; both shells will share the same settings format but separate data folders.

## 7. Troubleshooting

| Message | Cause | Fix |
|---|---|---|
| "Port N is used by another program" | Something else listens on the service's port | Choose another port in Settings › Services or close that program |
| Service shows "External" | A compatible service already answers on that port; the app uses it but will not stop it | Stop the other copy, or keep using it |
| Service shows "Unavailable" | Program not found in `target/release/`, the packaged `bin/` folder or `PATH` | Build it (`cargo build --release -p nexus-proxy`) or set an absolute path in Settings |
| "No keyring is running (basic_text)" | Linux session without GNOME Keyring or KWallet | Start a keyring, then restart the app |
| "Cancelled. Nothing was done." | The confirmation was cancelled or timed out (120 s) | Run the action again and choose the action button |
| "Settings were saved by a newer NEXUS Desktop" | `claude-desktop.json` has a newer format version | Update the app; the file is left untouched and saving is refused until then |

## 8. Test evidence

| What | Run |
|---|---|
| Electron unit tests, 96 of 96 | [`HistoryTest/runs/2026-11-23_150638Z_claude-electron_7071daf`](../../HistoryTest/runs/2026-11-23_150638Z_claude-electron_7071daf/RUN.md), again after the docs change: [`2026-11-23_153450Z_claude-electron_d0a5f67`](../../HistoryTest/runs/2026-11-23_153450Z_claude-electron_d0a5f67/RUN.md) |
| Electron unit tests after the fixes found by the Rust port, 100 of 100, and type check | [`2026-11-23_172401Z_claude-electron_3e7f10c`](../../HistoryTest/runs/2026-11-23_172401Z_claude-electron_3e7f10c/RUN.md), [`2026-11-23_172408Z_claude-electron_3e7f10c`](../../HistoryTest/runs/2026-11-23_172408Z_claude-electron_3e7f10c/RUN.md) |
| Electron build | [`2026-11-23_150702Z_claude-electron_7071daf`](../../HistoryTest/runs/2026-11-23_150702Z_claude-electron_7071daf/RUN.md), [`2026-11-23_151345Z_claude-electron_e5cadeb`](../../HistoryTest/runs/2026-11-23_151345Z_claude-electron_e5cadeb/RUN.md) |
| Headless Electron smoke test, 19 of 19 | [`2026-11-23_151346Z_claude-electron_e5cadeb`](../../HistoryTest/runs/2026-11-23_151346Z_claude-electron_e5cadeb/RUN.md) |
| Shared interface unit tests, 88 of 88, and build | [`2026-11-23_150659Z_claude-ui_7071daf`](../../HistoryTest/runs/2026-11-23_150659Z_claude-ui_7071daf/RUN.md), [`2026-11-23_150701Z_claude-ui_7071daf`](../../HistoryTest/runs/2026-11-23_150701Z_claude-ui_7071daf/RUN.md); unit tests again after the guide corrections: [`2026-11-23_153503Z_claude-ui_d0a5f67`](../../HistoryTest/runs/2026-11-23_153503Z_claude-ui_d0a5f67/RUN.md) |
| Shared interface browser smoke test (57 checks, axe-core) | [`2026-11-23_135410Z_claude-ui_5900045-2`](../../HistoryTest/runs/2026-11-23_135410Z_claude-ui_5900045-2/RUN.md) |
| npm audit, osv-scanner, gitleaks | [`2026-11-23_151502Z_security-scan_e5cadeb`](../../HistoryTest/runs/2026-11-23_151502Z_security-scan_e5cadeb/RUN.md), [`-2`](../../HistoryTest/runs/2026-11-23_151502Z_security-scan_e5cadeb-2/RUN.md), [`2026-11-23_151516Z_security-scan_e5cadeb`](../../HistoryTest/runs/2026-11-23_151516Z_security-scan_e5cadeb/RUN.md), [`2026-11-23_151517Z_security-scan_e5cadeb`](../../HistoryTest/runs/2026-11-23_151517Z_security-scan_e5cadeb/RUN.md) |
| Spell-check dictionary finding (net log, kept as invalid: uncommitted code) | [`2026-11-23_144000Z_claude-electron_f244495`](../../HistoryTest/runs/2026-11-23_144000Z_claude-electron_f244495/RUN.md) |
| Hidden Unicode scan and gitleaks after the docs change | [`2026-11-23_153520Z_security-scan_d0a5f67`](../../HistoryTest/runs/2026-11-23_153520Z_security-scan_d0a5f67/RUN.md), [`2026-11-23_153529Z_security-scan_d0a5f67`](../../HistoryTest/runs/2026-11-23_153529Z_security-scan_d0a5f67/RUN.md) |
| Development checks not archived when they ran (proxy probe, early smoke attempts; kept as invalid) | [`2026-11-23_153552Z_claude-electron_7071daf`](../../HistoryTest/runs/2026-11-23_153552Z_claude-electron_7071daf/RUN.md) |
