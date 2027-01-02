# NEXUS Desktop (redesign): the Tauri app and its interface

Status: in development on branch `claude/project-thread-4nhwej`. NEXUS Desktop is one app: the Tauri shell and
Rust core in `claude-rust/` with the React interface in `claude-ui/`. It has the MCP gateway (PR 4a, since step N1
as a single executable with its own Node.js), the first-run wizard with the NEXUS Studio import (PR 4b), the approvals
inbox (PR 4c), unsigned installers (PR 5) with signing support waiting for the owner's certificate (step N4), and its
final name and bundle id `dev.nexusengine.nexus-desktop` (step N2). The Electron shell (`claude-electron/`) that was
built beside it until PR 5 was removed on 2026-11-24 (plan section 11.2 step N5); every feature it had is in the Tauri
app, and its source stays in git history (last at commit `4f9662b`).

**NEXUS Desktop is the default desktop app since 2026-11-24.** On that date, at the owner's request, the older
desktop apps moved into the `deprecated/` folder: the Electron Command Center (`desktop/electron` is now
`deprecated/desktop-electron`), its Tauri port (`desktop/rust` is now `deprecated/desktop-rust`) and NEXUS Studio
(`packages/nexus-desktop` is now `deprecated/nexus-desktop`). They get no new features and are not shipped, but they
still build and their tests still run in CI. [`deprecated/README.md`](../../deprecated/README.md) has the full
old-path to new-path table, and [`desktop-app.md`](desktop-app.md) describes those apps. The default commands
`npm run desktop:test`, `make desktop-test` and `make desktop` now run NEXUS Desktop.

Plan: [`docs/architecture/claude-desktop-redesign-plan.md`](../architecture/claude-desktop-redesign-plan.md).
Settings file: [`docs/configuration/claude-desktop-json.md`](../configuration/claude-desktop-json.md); the Tauri
shell's build-time configuration: [`docs/configuration/claude-rust-tauri-conf.md`](../configuration/claude-rust-tauri-conf.md).
Commands: [`docs/commands/claude-rust.md`](../commands/claude-rust.md), [`docs/commands/claude-rust-package.md`](../commands/claude-rust-package.md),
[`docs/commands/claude-ui.md`](../commands/claude-ui.md).
Allow-lists and stored files: [`docs/files/claude-desktop-allowlists.md`](../files/claude-desktop-allowlists.md),
[`docs/files/claude-desktop-data-folder.md`](../files/claude-desktop-data-folder.md),
[`docs/files/claude-rust-capabilities.md`](../files/claude-rust-capabilities.md).

## 1. Overview

> **2026-11-24:** the Tauri shell (`claude-rust/`) is the universal app; the Electron shell was removed in step N5
> (plan section 11.2). Mentions of "both shells" or of Electron files below describe how a control was built and
> tested before that date; the Rust file named beside them is the one in use.

NEXUS Desktop is a desktop app for running and using the NEXUS engine on your own computer: it starts the local
services (nexus-proxy, nexus-runtime, the MCP gateway), lets you chat through the proxy with a receipt of what the
engine did to each prompt, find and download models, manage tools and workflows, look at memory and logs, and
change settings with a review step. It is made of two folders:

| Folder | What it is | State |
|---|---|---|
| `claude-ui/` | The interface: views, the typed bridge, shared logic (settings validation, endpoint table, launch plans, CSP, redaction, audit chain, catalog rules, plus ported Studio/Command Center panels `UIP-01`..`UIP-12`) | Built, `165/165` unit tests, `check:i18n` (`74` keys), `contrast` WCAG 2.2 AA, live Chromium verification at `1312×816` across all views + ported controls (`0` console/CSP errors) |
| `claude-rust/` | Tauri 2 shell: serves the interface from Tauri's own origin; `45` runtime actions (`15` confirmed sensitive), supervisor and stores, ported to Rust (`core/`) and checked against the TypeScript rules; native confirmations; WebKit's page sandbox on Linux; the MCP gateway bundle run with the system Node.js 22.13+ | Built: `147` core, `13` parity, and `12` app unit tests (`172/172` total) + Windows release binary (`cargo build --release`) verified on 2026-11-28 |

### Live Screenshots (`1440×900` Tauri 2 window)

Captured from the live compiled `claude-rust` Tauri 2 desktop binary running against real local `nexus-proxy` (`127.0.0.1:11435`) and `nexus-runtime` (`127.0.0.1:11436`) processes with `mockUpstream: false`:

| View | Screenshot |
|---|---|
| Home (Service Cards, Savings & Getting Started) | ![NEXUS Desktop Home](../screenshots/nexus_desktop_01_home.png) |
| Chat (Live Streamed Turn & Composer) | ![NEXUS Desktop Chat](../screenshots/nexus_desktop_02_chat.png) |
| Models (Installed, Linked & Convert Panel) | ![NEXUS Desktop Models](../screenshots/nexus_desktop_03_models.png) |
| Tools & Approvals Inbox | ![NEXUS Desktop Tools](../screenshots/nexus_desktop_04_tools.png) |
| Runtime (`.nexus` / `.nxm` Controls & Arbiter) | ![NEXUS Desktop Runtime](../screenshots/nexus_desktop_05_runtime.png) |
| Settings (Appearance, Draft Diff & Management Token) | ![NEXUS Desktop Settings](../screenshots/nexus_desktop_06_settings.png) |
| API Playground | ![NEXUS Desktop API Playground](../screenshots/nexus_desktop_07_api.png) |
| Swarm & Graph | ![NEXUS Desktop Swarm and Graph](../screenshots/nexus_desktop_08_swarm_graph.png) |
| Activity (Hash-Chained Audit Log) | ![NEXUS Desktop Activity](../screenshots/nexus_desktop_09_activity.png) |
| First-Run Setup Wizard (`/?first-run`) | ![NEXUS Desktop First-Run Wizard](../screenshots/nexus_desktop_10_first_run.png) |

The pictures were taken by 20 December 2026. The Runtime page has changed since: the line "GPU offload 50 %" under "Current
settings" is gone, because no code used that number.

## 2. How it works

### Electron shell (removed)

Until 2026-11-24 an Electron 45 shell in `claude-electron/` ran the same interface with the same 34 bridge methods,
and the parity fixtures kept its rules and the Rust core's identical. It was removed in step N5; its answers to the
parity cases are kept in `claude-rust/parity/frozen-electron.json`, so the Rust core is still checked against them.

### Tauri shell (`claude-rust/`)

```mermaid
flowchart LR
  subgraph Window["App window (WebKitGTK, WKWebView or WebView2), tauri://localhost"]
    UI2["claude-ui views"] --> T2["bridge/transport.ts"]
  end
  T2 -- "invoke('bridge_call', {method, payload})" --> ACL["Tauri capability check\nwindow main, local pages"]
  ACL --> BC["src-tauri main.rs bridge_call\nsender check"]
  BC --> BR["core bridge.rs\nallow-list, caps, validation"]
  BR --> AP["approvals.rs + dialog.rs\nnative dialog, digest"]
  AP --> AL["audit_log.rs\nhash chain"]
  BR --> SV["supervisor.rs"]
  SV -- "spawn.rs: no shell, 127.0.0.1" --> PX2["nexus-proxy"]
  SV --> RT2["nexus-runtime"]
  SV -- "Node.js" --> GW2["MCP gateway"]
  BR -- "http.rs (hyper), loopback only" --> PX2
  BR --> CH["chat.rs streams"] --> PX2
  BR --> KS["keystore.rs (OS key store)"]
  BR --> VA["vault.rs, secrets.rs (AES-256-GCM)"]
  BR --> CS["config_store.rs"]
  BR -- "reqwest, https only" --> HF2["huggingface.co (catalog search, opt-in)"]
  BR -. "events: nexus://event" .-> T2
```

1. The window loads the interface that was embedded into the program at build time, from `tauri://localhost`
   (`http://tauri.localhost` on Windows). Tauri sends the strict CSP and the security headers with every response
   ([configuration](../configuration/claude-rust-tauri-conf.md)). On Linux the page runs inside WebKit's
   bubblewrap and seccomp sandbox.
2. The interface calls `invoke("bridge_call", { method, payload })`. Tauri first checks the window's capability
   ([`capabilities/main.json`](../files/claude-rust-capabilities.md): the one command and event listening, for the
   `main` window's own pages only) and refuses every other Tauri or plugin command.
3. `bridge_call` checks again that the caller is the `main` window showing the app's own origin, then the core's
   bridge (`core/src/bridge.rs`) checks the method against the same 49 names, caps the payload per method and
   validates it, as the Electron main process does. Results and errors have the same shape.
4. Sensitive actions ask through a native dialog (GTK 3 on Linux, NSAlert on macOS, TaskDialog on Windows) whose
   keyboard default is Cancel; the decision is bound to the SHA-256 digest of the request and written to the
   hash-chained activity log.
5. The supervisor, chat streams, model scan and pulls, catalog search, settings, keys, vault and diagnostics are
   Rust ports of the Electron modules (`core/src/`). The MCP gateway is the same bundle, found as
   `gateway/gateway.js` in the app's resource folder (beside the binary for a build without an installer) and run
   with the system Node.js: at every start of the gateway the supervisor asks `node --version` and starts it only
   on Node.js 22.13+, 23.4+ or 24+, where `node:sqlite` needs no flag; an older, unreadable or missing Node.js
   leaves the gateway Unavailable with the next step. `core/tests/parity.rs` checks them against the TypeScript
   rules with 2,000+ generated and hostile inputs (allow-lists, settings validation and change lists, endpoints,
   approval texts and digests, launch plans, redaction, text cleaning, streams, catalog rules, child environments
   under both POSIX and Windows rules, the activity-log chain).
6. Events reach the window as Tauri events named `nexus://event`.
7. In-app updates (plan section 10.4; only in a build made with `--update-pubkey` and `--update-endpoint`): with
   Settings › Privacy › Check for updates on, Settings › Privacy › Check now calls `updates.check`; the shell's
   updater (`src-tauri/src/updates.rs`, tauri-plugin-updater) asks the https feed once. Install calls
   `updates.install`: the core accepts only the version that check offered, asks through a native dialog that names
   both versions, and the updater downloads the package, checks its minisign signature and the version inside it
   against the key built into the app, and installs it. On Windows the app first runs its quit sequence, because
   the installer ends the process; macOS and AppImage copies install in place. The app never restarts by itself.
   Linux .deb and .rpm copies are updated through the package manager (the in-app install is refused there).
   Since 2026-12-26 (LTX-X6): an install waits while a chat reply, a download or a job of the runtime this app started
   is going, and says which. It is checked before the question and again after the answer; work that starts during the
   download itself is not seen. A runtime that does not name its jobs counts as busy. **Look once a day** (Settings › Privacy,
   off until turned on, kept in the window's own storage) asks the feed at most every 24 hours while the window is open and
   only tells the person that there is a new version (`claude-ui/src/lib/updateWatch.ts`). Like "Check now" it follows the
   update switch and not Offline Mode.
8. Quitting (Cmd+Q on macOS, closing the window on Linux and Windows, SIGTERM, SIGINT) runs one sequence: cancel
   chats and downloads, stop the services the app started (at most 9 s), flush the logs, exit. On macOS closing the
   window only hides it.

### API playground and chat Workspace (desktop phase 7, 2026-11-24)

**API** (sidebar, plan P30, `claude-ui/src/views/Api.tsx`, helpers in `src/shared/playground.ts`) lists every
proxy and runtime action the app may call, with the method and path the shell's own endpoint table gives it, marks the
ones that ask first, and lets the person edit a JSON body (an object, at most 64 KiB), run it through
`proxy.call` / `runtime.call`, and copy the same request as a curl command. The command always targets
`http://127.0.0.1:<port>` from Settings and shell-quotes the body, so pasting it cannot run anything else. Running a
sensitive action still shows the shell's native dialog and is written to Activity.

**Workspace** (Chat toolbar › folder button, plan P22/P51, `claude-ui/src/components/WorkspacePanel.tsx`, shell side
in `claude-rust/core/src/workspace.rs` and the eight `workspace.*` bridge methods):

```mermaid
sequenceDiagram
  participant P as Person
  participant W as Chat › Workspace
  participant S as Shell (claude-rust-core)
  participant D as Native dialog
  P->>W: types a folder path
  W->>S: workspace.attach(path)
  S->>S: canonicalise, refuse drive, home, secret stores
  S->>D: "Let the chat read files in this folder?"
  D-->>S: Attach / Cancel (recorded in Activity)
  W->>S: workspace.files / read / search (confined, capped)
  P->>W: pastes new text, "Show change"
  W->>S: workspace.diff -> diff + current SHA-256
  P->>W: "Save…"
  W->>S: workspace.apply(text, reviewed SHA-256)
  S->>S: refuse if the file changed since the review
  S->>D: "Save changes to <file>?" with the changed lines
  D-->>S: Save / Cancel
  S->>S: temp file in the same folder, flush, rename, then an Activity entry
```

Folders are kept in memory for this run only (at most 8). "Add to message" puts the file into the composer inside
a code fence longer than any backtick run in the file. The proxy's own per-session folder (`proxy.sessionRootSet`,
backend idea 58) is reachable from the API view; it asks first, and it only matters for the proxy's built-in file
tools, which run in mock-tool mode.

### Connections and the P2P-AI node helper (desktop phase 8, 2026-11-24)

**Connections** (sidebar, plan P26, `claude-ui/src/views/Connections.tsx`, shell side in
`claude-rust/core/src/connections.rs` and the five `connections.*` bridge methods) holds up to 16 P2P-AI gateways
and OpenAI-compatible providers. Each has a name, a kind, an https address and, optionally, the name of a key from
Settings › Keys. The list is kept by the shell in an encrypted vault slot the window cannot read or write
(`connections`, crate::vault `SHELL_SLOTS`). Rules:

- The address must be https, without a user name, password, `?` or `#` part, and must not point at this computer
  (`localhost`, loopback, unspecified) or a link-local address such as a cloud metadata service.
- Adding a connection, or changing its address or key, asks in a native dialog that names the host and the key;
  renaming does not ask. Removing does not ask and is recorded.
- Nothing is contacted until the Connections switch is on, and switching it on asks. A test asks
  `<address>/v1/models` (or `<address>/models` when the address ends in `/v1`) once, with the key as a bearer
  token, no redirects, certificate checks on, 10 seconds and 1 MiB at most; only plain model ids come back, and
  Activity records the host, the outcome and the key's name.

Using a connection as a chat model is not built yet; this phase covers saving and testing.

**P2P-AI node helper** (plan P27, the last card on the same page) shows three commands to copy: make a token file
with `umask 077`, run `nexus-proxy --profile p2p-ai --p2p-token-file <file>`, and check the handshake. "Check this
app's proxy" calls `GET /nexus/p2p/profile` through the bridge and says whether the app's own proxy runs the profile
(by default it does not). The app never changes how its own proxy listens; see
[`p2p-ai-profile.md`](p2p-ai-profile.md) for the profile itself.

### Missions, read-only runs and tool sharing (desktop phases 9 and 10, 2026-11-24)

**Missions** (Workflows › Missions, plan P24, `claude-ui/src/shared/missions.ts`) give a saved workflow a goal in
plain words and acceptance checks that decide, from the run's results, whether the goal was met. A check is one of:
the run finished without pausing; every step succeeded; step *n* succeeded; the output of step *n* (or of any step)
contains, or does not contain, a text. Texts are compared as plain, case-insensitive text, never as a pattern. Run
runs the workflow as the Workflows tab does (`workflowsExecute`, which the shell confirms first), asking for the
sandbox when that switch is on (next paragraph), then records the result of every check and whether the mission
passed. A mission passes only when it has at least one check and every check passes; a check on a step that does
not exist fails, and so does a run that asked for the sandbox without the proxy confirming it. Up to 50 missions with
12 checks each are kept with the workflows in the encrypted `workflows` vault slot and re-checked when they are read
back.

**Read-only runs** (roadmap row PRC-67, 2026-12-16; named "Sandboxed runs" until 2026-12-26) are a card
on the same tab with the switch "Run missions with read-only tools only", kept as `sandboxedRuns` in the same vault slot. The
switch starts off and can be used. While it is on, every mission run sends `sandboxed: true` with
`POST /nexus/workflows/execute`, and the proxy (`crates/nexus-proxy/src/workflows.rs` and `routes/workflows.rs`)
then runs read-only steps only: it pauses the run at the first step whose tool it rates as write or destructive,
whatever write grants it was started with and also at the built-in `virtual:task.update`, names its "read-only run policy"
in the note, and answers `sandboxed: true`.

What the page says about a run's confinement is that answer, never the switch alone (`executeWorkflow`, `sandboxOf`
and `sandboxCardState` in `claude-ui/src/views/Workflows.tsx`, `evaluateChecks` in
`claude-ui/src/shared/missions.ts`):

| The proxy's answer to a run that asked for the sandbox | The run in History | The card's badge | The mission |
|---|---|---|---|
| `sandboxed: true` | "Read-only" | On | Decided by its checks |
| Anything else (a proxy built before PRC-67 ignores the request field and confines nothing) | "Not read-only" and a warning | "Not confirmed" and a warning, until a later run is confirmed or the switch is turned off | Not passed, with the failed line "The proxy confirmed read-only tools for this run"; a message says so at once |

The evidence record copied from History has a matching `Read-only run:` line. Until the first run after the switch was
turned on, "On" means only that runs will ask for the sandbox. This is a rule in the proxy, not an isolated
environment: the sandbox adapter of plan P23 does not exist, read-only steps still run on this computer with the
proxy's rights, and the rule covers mission runs only (see section 6). The browser preview's demo bridge follows the
same rule; `?old-proxy` in its address makes it answer like a proxy built before PRC-67.

Changes to workflows, missions, macros, the switch and the history are made on the newest copy, one after the other. Until
2026-12-26 a mission that ended wrote back the copy from its start, so a switch or a mission that was changed during the
run was lost.

**Tool sharing** (Tools › Share (planned), plan P28) previews what a P2P-AI peer could reach: read-only tools would
be offered, write and destructive tools would be held for the owner's approval. The switch "Share tools with P2P-AI
peers" is off and disabled with a Planned badge until the P2P-AI gateway side exists; nothing is shared or sent.

### Model Workshop intake and real chat pictures (2026-11-30)

Convert, Merge and Fuse take models dropped on the window (files and folders, folders searched recursively) or chosen
with **Browse files…** / **Browse folder…**; Ollama blobs are found and named; Convert runs a queue and can write
`.nexus` for the native runtime; chat pictures are sent as PNG instead of only their names. See
[`desktop-model-intake.md`](desktop-model-intake.md).

### First-run setup and import (both shells, plan sections 5.5 and 5.6)

```mermaid
flowchart LR
  W["Welcome"] --> I["Import\n(only when found)"] --> F["Find NEXUS"] --> O["Ollama"] --> M["Models"] --> P["Privacy"] --> D["Done"]
  F -- "setup.find" --> SH["shell: bundled bin/, target/release of a named checkout, absolute PATH entries"]
  F -- "setup.checkProgram\n(native confirmation)" --> V["path --version\n(no shell, 3 s, 4 KiB)"]
  I -- "setup.importPreview" --> R["~/.nexus-studio/studio-settings.json\nor the other variant's settings\n(read once, never written)"]
  O -- "setup.ollama" --> OL["Ollama on the saved loopback port"]
  D -- "config.set (draft + setupDone)" --> CS["validator, change list, confirmation, atomic write"]
```

1. While the saved settings say `setupDone: false`, the app shows the wizard (`claude-ui/src/views/Setup.tsx`)
   instead of its frame, and **neither shell starts a service by itself**: each one logs "Not started automatically:
   the first-run setup is not finished yet." (`supervisor.ts` `init`, `core/src/supervisor.rs`).
2. Every choice goes into a draft. Nothing is saved until **Finish setup**, which sends the draft with
   `setupDone: true` through `config.set`: the same validator, change list (`claude-ui/src/shared/config-diff.ts`)
   and native confirmation as Settings. Then the services that start with the app start, a running one whose launch
   settings changed restarts, and a first chat opens with the chosen model.
3. **Import** (`setup.importPreview`): the shell reads NEXUS Studio's `studio-settings.json` or the other variant's
   `claude-desktop.json` from a fixed path it builds itself, maps them with `claude-ui/src/shared/studio-import.ts`
   (Rust: `core/src/studio_import.rs`), and returns the settings they would give plus every key that is left out and
   why. Security-relevant Studio keys (`allowWriteTools`, `fsRoot`, `mockTools`) are never imported. Studio's
   engine state file is offered separately ("Keep using your existing engine state", off by default) and only after
   the file checks in section 3.
4. **Find NEXUS** (`setup.find`, `setup.checkProgram`): the shell lists `nexus-proxy` and `nexus-runtime` in the
   bundled `bin/` folder (packaged builds), the `target/release` folder of a checkout the person names, and the
   absolute entries of `PATH`. "Check and use" runs `<path> --version` only after a native confirmation that names
   the exact path, and keeps the path only when the answer names that program. An app that a person built themselves
   suggests the checkout it was built in when an engine was built there too (PRC-77). That folder is searched only after
   "Look there" is pressed, and an installed app never suggests one. "Choose folder…" opens the system's folder dialog.
5. **Ollama and Models** (`setup.ollama`, `models.pull`): the shell asks the person's Ollama on the saved loopback
   port; the wizard picks a default model and offers to pull `llama3.2:1b` through the usual confirmed download.
6. **Skip setup** (first run) saves only `setupDone: true` and then starts what starts with the app. The wizard can
   be opened again from Home and Settings › Advanced ("Run setup again"); **Close setup** there saves nothing and asks
   first when something was changed.

### Join file helper, Help classify, Offline Mode surfacing & string catalog (2026-11-26)

- **Join file helper (Connections view)**: pasting a `.p2pjoin` document into `claude-ui/src/views/Connections.tsx`
  (`JoinFileHelper`, rules in `claude-ui/src/shared/p2p-join.ts`) reads it entirely locally: the attach address is
  validated, never visited, and no bridge call is made. The acceptance and refusal rules mirror the node's own
  parser in `crates/nexus-p2p-profile/src/node_core.rs` — the same 26 cases in `claude-rust/parity/fixtures.json`
  are replayed against the Rust mirror `claude-rust/core/src/p2p_join.rs` — so a document the interface accepts is a
  document the node accepts. The display shows the gateway id, attach address, CA-pin presence, expiry and the
  token's **shape** ("N characters, letters/digits/._- only"); the token value itself is never shown or stored.
- **Help classify (`DR-03`, Models view)**: when the TagRecord could not derive task tags (`record.unknowns`
  contains `"tasks"`, from `GET /nexus/models/explain`), the model card shows an **Unknown** badge and a
  **Help classify** action; the explainer and the local note field go through the existing approval-gated
  `modelLabelSet` write path, so a person's answer stays a machine-local "You said" label and never becomes a
  derived tag or a "Verified" mark (`UNX-SR-09`).
- **Offline Mode surfacing (`DR-28`)**: the shell topbar (next to the service pills) always shows an Offline pill
  whose state comes from `offlineGet`; Settings › Privacy gains the runtime Offline Mode switch (native-confirmed
  `offlineSet` in a real shell); Help › About states the no-telemetry sentence. A real shell asks for a one-time
  exception before a model download or a browser agent run on public sites and refuses outside agents (A2A) while
  Offline Mode is on; catalog search and update checks follow their own switches. The browser preview is stricter: its
  mock bridge refuses `models.pull`, `catalog.search` and `updates.check` while Offline Mode is on, and each refusal
  is audited and counted in `blocked_outbound_attempts` (`claude-ui/src/bridge/mock.ts`). Strict Offline Mode under
  Runtime › Safeguards keeps the switch on; see
  [the safeguards page](../track2/fourth-mode-safeguards-architecture.md).
- **Assisted generation (`AG-04`)**: when detection recognises a Medusa-style draft head (registry feature `draft-head`, structural rule on `medusa*` tensor names), the Models card shows a **Draft head** badge and explains how to pair it with its base model; every card also states that the runtime's model-free prompt-lookup drafter (`AG-01`, `POST /v1/nexus/speculative/preview`) needs no companion at all.
- **Research view (`CG-01`)**: a Cogentic-style proof-discovery driver (Engine group) that creates bounded prove/verify sessions, plans rounds with briefings, records prover attempts and adversarial verdicts, and closes rounds so isolated-verified fragments are promoted into the receipted verified ledger; orchestration only, no model calls, offline-safe (see [`nexus-cogentic.md`](./nexus-cogentic.md)).
- **String catalog (`P36`)**: user-visible text for these features lives in `claude-ui/src/strings/en.ts` and is
  rendered through `t(key)`; `npm run check:i18n` (`claude-ui/scripts/check-i18n.mjs`, wired into the `desktop` CI
  job) fails on missing or unused keys and refuses markup-carrying values.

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
| MCP gateway bundle (both shells): only gateway source and packages installed at the versions the root `package-lock.json` records (whose integrity hashes `npm ci` checked), compiled only by the locked esbuild (`ESBUILD_BINARY_PATH` refused), only `node:` built-ins left external, no source maps; the bundled packages, their licences and integrity hashes ship beside it | `scripts/build-gateway-bundle.mjs`, `claude-electron/scripts/build.mjs` | SLSA build integrity, NIST SI-7, SP 800-161, CWE-114, CWE-1357 |
| The gateway's PID is recorded only once its utility process exists, and a gateway that ended during that wait stays a crash (with its restart) instead of showing as Starting | `supervisor.ts`, `electron-adapters.ts`, `spawn.ts` | CWE-283, NIST SI-17 |
| First run (both shells): no service starts by itself before the setup wizard is finished or skipped, because a fresh install's settings can name a program on `PATH` the person has not seen | `supervisor.ts` `init`, `core/src/supervisor.rs` | CWE-427, CWE-829 |
| First run: `--version` of a found program runs only after a native confirmation naming the exact path (a copy bundled inside a packaged release build excepted); the path may have at most 200 characters, the length the dialog shows on one line and the Activity log records without cutting, so the person never allows a path they could read only in part; it runs without a shell, with only `PATH` (and `SystemRoot` on Windows) in its environment, killed with SIGKILL after 3 s, at most 4 KiB of output, and its answer must name the program | `bridge.ts` `setup.checkProgram`, `spawn.ts` `versionOutput`, `claude-ui/src/shared/setup.ts` `checkProgramPath` | CWE-78, CWE-200, CWE-345, CWE-400, CWE-451, CWE-829 |
| First run: program search skips relative, empty and repeated `PATH` entries, and on Windows network (UNC) paths, and says how many | `claude-ui/src/shared/setup.ts` `searchPathEntries` | CWE-427 |
| Import: fixed source paths built by the shell, size caps, read once and never written back; an allow-list of mapped keys with ranges, security-relevant Studio keys never imported | `setup.ts` `importPreview`, `claude-ui/src/shared/studio-import.ts` | CWE-20, CWE-22, CWE-73, NIST CM-6 |
| Engine state file (`engineStatePath`): checked when offered, before the save dialog and before every proxy start: a SQLite file (header checked), not a symbolic link, opened without following links and compared with what was checked; on Linux and macOS given by its real path (no symbolic link on the way), owned by the person and not writable by others, with every folder from its own up to `/` owned by the person or root and not writable by others unless it is sticky, as OpenSSH's StrictModes requires for `authorized_keys`; on Windows inside the person's own user folder. Choosing one asks first | `setup.ts` `engineStateProblem` and `posixFolderProblem`, `config-store.ts`, `supervisor.ts`, `claude-ui/src/shared/config-diff.ts` | CWE-59, CWE-367, CWE-73, CWE-732, NIST CM-5 |
| `pids.json` is written one save at a time, each with the newest records, and a stop or quit returns only after it is up to date; a process whose exit never came keeps its record, so the next launch's orphan check can take it over | `supervisor.ts` `writePids`, `pidWritesDone`; `core/src/supervisor.rs` | CWE-362, CWE-459 |
| Private defaults: catalog search and update checks start off | `claude-ui/src/shared/config.ts` `defaultConfig` | CWE-359, CISA Secure by Design |
| Read-only mission runs: a run is called read-only only when the proxy's answer says `sandboxed: true`; a run that asked for the sandbox without that answer is recorded and shown as not read-only, its mission does not pass, and the card says "Not confirmed" instead of "On"; a damaged stored value never reads as sandboxed | `claude-ui/src/views/Workflows.tsx` `executeWorkflow`, `sandboxOf`, `sandboxCardState`; `claude-ui/src/shared/missions.ts` `evaluateChecks` | CWE-451, CWE-636 |

The Tauri shell keeps the same threat model and the same bridge rules (ported and parity-tested). Its own controls:

| Control | Where | Standard |
|---|---|---|
| One app command (`bridge_call`) that needs the `allow-bridge-call` permission; one capability (window `main`, local pages, the command plus event listen and unlisten); a second sender check inside the command | `src-tauri/build.rs`, `capabilities/main.json`, `src/main.rs`, `core/src/bridge.rs` | CWE-346, CWE-749, NIST AC-3, AC-6 |
| Strict CSP as a header (Tauri adds hashes of its own scripts), `connect-src 'self' ipc:` (Windows adds `http://ipc.localhost`), frozen `Object.prototype`, no global Tauri object, no asset protocol, COOP and CORP same-origin, `nosniff`, a Permissions-Policy that turns off device features | `tauri.conf.json`, `tauri.windows.conf.json`, `core/src/csp.rs` | CWE-79, CWE-918, CWE-1321, ASVS V14.4 |
| Window guards: the app's own pages only; no new windows (allow-listed links go to the browser through `app.openExternal`); downloads only for the settings export, under a cleaned name in Downloads that never replaces a file; every web permission denied; no file paths on drag and drop; the inspector only in development builds | `src-tauri/src/window.rs`, `core/src/window_rules.rs` | CWE-601, CWE-22, CWE-73, CWE-250 |
| WebKitGTK page sandbox (bubblewrap, seccomp, own namespaces) turned on before WebKit starts; its state is logged | `src-tauri/src/webkit_sandbox.rs` | NIST SC-39, CWE-653 |
| Confirmations: Cancel is the keyboard default (Return and Escape decline), modal, plain text; the GTK dialog closes itself when the question expires | `src-tauri/src/dialog.rs`, `core/src/approvals.rs` | CWE-1188, CWE-451, NIST AC-3 |
| Confirmations show everything (PR 4c): wrapped lines, pages of 12 lines with the allow button on the last page only, a request needing more than 8 pages refused and audited; values and lists in change descriptions never cut | `claude-ui/src/shared/approval-pages.ts`, `claude-electron/src/main/{approvals,describe}.ts`, `core/src/{approvals,describe,config_diff}.rs` | CWE-451, NIST AC-3, AU-3 |
| Approvals inbox (Activity, "Waiting for your answer"): lists waiting confirmations without their content and can only decline, by a shell-made UUID; "Left running from last session" on Home offers Stop or Keep, Keep audited | `claude-ui/src/views/{Activity,Home}.tsx`, `claude-electron/src/main/{approvals,supervisor,bridge}.ts`, `core/src/{approvals,supervisor,bridge,app}.rs` | AC-6, CM-7, AU-2 |
| One running copy per user (a second launch's arguments are ignored), `umask 077`, one quit sequence that stops every service the app started | `src-tauri/src/main.rs` | CWE-88, CWE-276, NIST SI-17 |
| Both data keys from the OS CSPRNG and kept only in the OS key store, with no file fallback; secrets and vault slots sealed with AES-256-GCM, names bound as additional data | `core/src/keystore.rs`, `secrets.rs`, `vault.rs`, `crypto.rs` | CWE-312, CWE-321, CWE-345, NIST SC-28, SP 800-57 |
| Loopback HTTP with hyper: the request line is sent exactly as the endpoint table built it (no `.` or `..` resolution), fixed host, size caps and timeouts | `core/src/http.rs`, `endpoints.rs` | CWE-22, CWE-918, CWE-400 |
| Service environment under Windows rules: names compared without case, as in the Electron shell | `core/src/netenv.rs`, `spawn.rs` | CWE-15, CWE-454, CWE-178 |
| Exact dependency pins, committed `Cargo.lock`, overflow checks in release builds | `claude-rust/Cargo.toml` | SSDF PS.3, CWE-190 |
| The MCP gateway starts only on Node.js 22.13+, 23.4+ or 24+, asked at every start (fail closed: an unreadable version counts as too old) | `core/src/supervisor.rs` `node_runs_gateway` | NIST SI-10, CWE-1104 |

Standards applied: NIST SP 800-218 PW.1, PW.5, PW.7, PW.8; NIST SP 800-53 AC-3, AC-6, AU-2, AU-9, AU-10, CM-7, IA-5,
SC-7, SC-28, SI-10; OWASP ASVS 4.0.3 V1.14, V5.1, V12, V14; CWE Top 25 items above. Following these does not by itself
make the app certified against any of them; that needs a formal assessment.

## 4. How to use it

Requirements: Node.js 22.13 or newer (23.4+ and 24+ also work), npm, and the NEXUS services built from this repository
(`cargo build --release -p nexus-proxy -p nexus-runtime`). Linux needs a running keyring (GNOME Keyring or KWallet)
for keys and the vault. The MCP gateway bundle needs `npm ci --ignore-scripts` once in the repository root (its
packages, from the root `package-lock.json`). The Tauri shell refuses to start the gateway on an older Node.js, and
`claude-ui/package.json` asks for the same versions to build the interface.

```bash
# 1. Build the shared interface.
cd claude-ui && npm ci && npm run build

```

On first start the setup wizard opens and nothing starts until it is finished or skipped. It offers NEXUS Studio's
settings when `~/.nexus-studio/studio-settings.json` exists (and the settings of an earlier NEXUS Desktop preview),
finds `nexus-proxy` and `nexus-runtime`, connects Ollama (or demo replies, `mockUpstream`), picks a default model and
sets the privacy switches; Finish saves it all and starts the proxy. Skipping keeps the defaults: the proxy starts and
sends chats to your Ollama (demo replies are off, so without Ollama or a model a chat ends with an error), the runtime
and gateway do not start by themselves, nothing is sent off the computer. "Run setup
again" on Home or in Settings › Advanced opens the wizard later. To use MCP tools, add a server and allow its tools in
Tools › Toolkits, then turn the gateway on in Settings › Services › MCP Gateway.

Development: `cd claude-ui && npm run dev` runs the interface in a browser with the demo bridge (a "Demo data"
banner shows).

Tauri shell: Rust 1.92 or newer; on Linux the WebKitGTK 4.1, GTK 3, libsoup 3 and D-Bus development packages, a
Secret Service keyring (GNOME Keyring or KWallet) and bubblewrap for the page sandbox. Every command, option and
variable: [`docs/commands/claude-rust.md`](../commands/claude-rust.md).

```bash
cd claude-ui && npm ci && npm run build          # the interface is embedded at compile time
cd ../claude-rust && cargo build -p claude-rust --release
node ../scripts/build-gateway-bundle.mjs target/release/gateway   # the MCP gateway, beside the binary
./target/release/claude-rust                     # Linux data: ~/.local/share/dev.nexusengine.nexus-desktop
./target/release/claude-rust --nexus-data-dir="$HOME/nexus-desktop-rust-test"
```

### Making installers (plan PR 5)

```bash
cargo build --release --locked -p nexus-proxy -p nexus-runtime --features nexus-runtime/docconv        # the service programs to bundle
node claude-rust/scripts/package.mjs --out /tmp/nexus-tauri --services target/release
sudo apt-get install /tmp/nexus-tauri/nexus-desktop_*_amd64.deb
xvfb-run -a dbus-run-session -- node claude-rust/tests/e2e/tauri-smoke.mjs --app /usr/bin/nexus-desktop --resources "/usr/lib/NEXUS Desktop" --bundled-gateway
```

Each output folder holds the installers, a CycloneDX SBOM, `package-manifest.json` and `SHA256SUMS`. Details:
[`claude-rust-package`](../commands/claude-rust-package.md) (with `--sign` for signed builds),
[`desktop-sbom`](../commands/desktop-sbom.md); CI builds: [`claude-desktop-workflow`](../configuration/claude-desktop-workflow.md).

### Tests and CI

From the repository root, `npm run desktop:test` (or `make desktop-test`) runs the interface tests
(`npm --prefix claude-ui test`) and the packaging-script tests (`npm --prefix claude-rust test`). `make desktop`
builds the interface and starts the app with `cd claude-rust && cargo run --locked -p claude-rust`.

Two GitHub Actions workflows cover the app:

- The `desktop` job in `.github/workflows/ci.yml` ("NEXUS Desktop tests (claude-ui, claude-rust)") runs on every
  push and pull request on `ubuntu-24.04`. It uses SHA-pinned `actions/checkout` and `actions/setup-node`, installs
  the locked packages with `npm ci --ignore-scripts` in `claude-ui` and `claude-rust` (no install scripts run),
  then runs the `claude-ui` type check and tests, the `claude-rust` npm tests, and
  `cargo test --locked -p claude-rust-core` in `claude-rust`.
- `.github/workflows/claude-desktop.yml` builds the installers
  ([`claude-desktop-workflow`](../configuration/claude-desktop-workflow.md)).

The release check `scripts/release-check.sh` runs these tests as gate A3. The tests of the deprecated apps run in
their own CI steps and in gate A3b (see [`deprecated/README.md`](../../deprecated/README.md)).

## 5. Dependencies

| Package | Version | Purpose | CVE check |
|---|---|---|---|
| @tauri-apps/cli | 2.12.4 (dev only, `claude-rust/package.json`) | makes the Tauri installers | `npm audit` 2026-11-24: none |
| postject | 1.0.0-alpha.6 (dev only, `claude-rust/package.json`) | injects the gateway into a Node.js binary (single executable) | `npm audit` 2026-11-24: none; last release 2023 (accepted, build time only) |
| Node.js (inside `nexus-gateway`) | the release that runs the package script (22.23.5 here) | the gateway's runtime in the Tauri installer | listed in the SBOM; scanned with it |
| typescript | 7.0.2 | type check | same: none |
| tsx | 4.23.15 | runs the TypeScript unit tests | same: none |
| @types/node | 24.19.2 | Node.js typings | same: none |
| react / react-dom | 19.3.1 | interface (claude-ui) | `npm audit` and `osv-scanner` 2026-11-23: none |
| vite | 8.3.8 | interface build (claude-ui) | same: none |
| playwright | 1.63.0 (preinstalled on the test machine, not a dependency) | smoke tests | not shipped |

All npm versions are exact and locked with integrity hashes in each `package-lock.json`.

Tauri shell (`claude-rust/Cargo.toml`, every direct dependency pinned with `=`, `Cargo.lock` committed with
checksums). `osv-scanner` 2.7.1 over `Cargo.lock` (566 packages: 564 from crates.io and the two workspace crates) on
2026-11-23: one advisory and five unmaintained notices, all reviewed and accepted (security log); every other
package: none. The newest stable version of each crate was looked up on crates.io the same day: every direct
dependency is pinned to the newest stable release except gtk (0.18.2; 0.19 exists), which must match the GTK bindings
of Tauri 2.12.7, the newest stable Tauri (it also cannot use webkit2gtk 3.0 yet). Tauri 3 exists only as alpha
releases and is not used.

| Crate | Version | Purpose | Advisories (osv-scanner, 2026-11-23) |
|---|---|---|---|
| tauri | 2.12.7 (wry 0.57.3, tao 0.37.3) | window, IPC, capabilities | none |
| tauri-build | 2.7.6 | build step, command permissions | none |
| tauri-plugin-single-instance | 2.5.5 | one copy per user | none (brings zbus 5, below) |
| tauri-plugin-updater | 2.14.1 (rustls, no default features) | in-app updates, registered only in a build with an update feed (plan section 10.4) | OSV 2026-11-24: none for it or the six crates it adds (minisign-verify 0.3.0, tar 0.4.46, filetime 0.2.30, xattr 1.7.0, osakit 0.3.1, objc2-osa-kit 0.3.2) |
| tauri-plugin-global-shortcut | 2.4.1 | Quick Ask | none |
| gtk | 0.18.2 (glib 0.18.5) | Linux dialogs | glib: RUSTSEC-2024-0429, accepted risk |
| rfd | 0.18.0 | macOS and Windows dialogs | none |
| tokio | 1.54.1 | async runtime, processes, signals | none |
| hyper, hyper-util, http-body-util | 1.12.0, 0.1.21, 0.1.5 | loopback HTTP to the services | none |
| reqwest | 0.13.5 (rustls on aws-lc-rs) | catalog search | none |
| serde, serde_json | 1.0.229, 1.0.154 | JSON | none |
| regex | 1.13.2 | allow-list patterns (linear time) | none |
| sha2 | 0.11.1 | approval digests, activity-log chain | none |
| aes-gcm | 0.11.1 | vault and key-store values | none |
| base64 | 0.23.1 | file encodings | none |
| getrandom | 0.4.3 | CSPRNG | none |
| url | 2.5.9 | URL allow-lists | none |
| keyring | 4.2.0 | OS key store | none (brings zbus 5: unmaintained notices for zbus_names, zvariant, zvariant_derive, accepted) |
| libc | 0.2.191 | POSIX calls | none |

MCP gateway bundle (`gateway.js` and `re2.wasm`, made by
[`scripts/build-gateway-bundle.mjs`](../commands/build-gateway-bundle.md) from the repository root's
`package-lock.json`, where every version is exact with an integrity hash). Checked on 2026-11-23: osv-scanner 2.7.1
over the root lock file (130 packages, the 18 bundled ones among them): no advisory at all; the npm registry: none is
deprecated. The gateway's four direct dependencies are at their newest releases. Eight packages below them have newer
major releases than their parents accept (the MCP SDK asks for eventsource 3, eventsource-parser 3 and
pkce-challenge 5; ajv for fast-uri 3; cross-spawn for path-key 3 and which 2; which for isexe 2; shebang-command for
shebang-regex 3); they move when their parents do.

| Package (bundled) | Version | Licence | Purpose | Newest release (npm, 2026-11-23) |
|---|---|---|---|---|
| @modelcontextprotocol/sdk | 1.32.2 | MIT | MCP client, stdio and SSE transports | this one |
| ajv, ajv-formats | 8.20.0, 3.0.1 | MIT | tool argument validation against each tool's JSON schema | this one |
| re2-wasm | 1.0.2 (2021) | Apache-2.0 | RE2 regular expressions for schema patterns (linear time, no ReDoS) | this one |
| zod, zod-to-json-schema | 4.6.7, 3.25.2 | MIT, ISC | configuration and message schemas | this one |
| cross-spawn, which, isexe, path-key, shebang-command, shebang-regex | 7.0.6, 2.0.2, 2.0.0, 3.1.1, 2.0.0, 3.0.0 | MIT, ISC | starting stdio MCP servers (from the MCP SDK) | cross-spawn and shebang-command: this one; which 7.0.0, isexe 4.0.0, path-key 4.0.0, shebang-regex 4.0.0 |
| eventsource, eventsource-parser | 3.0.7, 3.1.1 | MIT | SSE transport (from the MCP SDK) | 5.1.5, 4.1.3 |
| pkce-challenge | 5.0.1 | MIT | OAuth helper of the MCP SDK, bundled with its SSE transport (the gateway sets up no OAuth) | 6.0.1 |
| fast-deep-equal, fast-uri, json-schema-traverse | 3.1.3, 3.1.9, 1.0.0 | MIT, BSD-3-Clause, MIT | parts of ajv | fast-uri 4.2.3; the others: this one |

Also noted: chrono 0.4.45 (unmaintained notice; listed in `Cargo.lock` but not built) and proc-macro-error 1.0.4
(unmaintained notice; build time only, through glib-macros).

## 6. Limitations and known risks

- **Updates (plan section 10.4):** the feed's `latest.json` itself is not signed, only each package is; the
  embedded `requireSignedVersion` stops a feed from offering an old signed package under a new version number, but
  a feed that is down or withheld simply shows no update. Linux .deb and .rpm copies are not updated in place. The
  owner's update-signing key must be kept secret with an offline backup; a lost key needs a manual-install release
  with a new key. Builds so far were tested with a throwaway key only.
- Installers are built but not signed (plan PR 5, 2026-11-24): code signing, notarisation and update signing need
  the owner's certificates and keys, so every `package-manifest.json` so far says `"signed": false` (the update
  feed is built, see above, but has only been tested with a throwaway key). Do not offer these installers as releases. An unsigned Windows
  installer shows a SmartScreen warning. `package.mjs --sign` (step N4) signs and verifies once the owner's
  certificate exists; signing has not been run for real yet.
- MCP gateway, Tauri shell: since 2026-11-24 the installer carries `gateway/nexus-gateway`, the gateway with its own
  Node.js inside, so the computer needs no Node.js (debug builds still use a system Node.js 22.13+). That Node.js must
  be kept current by rebuilding the installer after each Node.js security release, and it adds about 120 MB.
- `re2.wasm` holds Google's RE2 (BSD-3-Clause) as compiled by the re2-wasm project, which ships only its own
  Apache-2.0 licence; `THIRD-PARTY-NOTICES.txt` does not hold RE2's own notice yet. `TODO(licence):` add it with
  packaging (plan PR 5), from RE2's source at the version re2-wasm 1.0.2 was built from.
- Electron shell: driven end to end only on Linux under Xvfb. Its unit tests also pass on Windows (96 of 100; 4
  need POSIX file modes or symbolic links); macOS is not tested yet. Permission modes are POSIX; on Windows the
  per-user profile ACL protects the data folder.
- Linux without a keyring: keys and the vault are refused (by design) and the interface says so.
- Tauri shell: driven end to end only on Linux (WebKitGTK 2.52.6 under Xvfb). On Windows (WebView2 158) the
  release build, 112 unit and parity tests and clippy pass on a PC; 5 core tests and 3 app tests are compiled only on
  Linux or POSIX systems and run in the cloud. Its window has not been driven end to end on Windows or macOS yet.
- Tauri shell on macOS and Windows: the native dialogs cannot be closed by the app, so an expired question may stay
  on screen; its later answer is ignored, the dialog says so, and the next question waits until it is closed.
- Tauri shell on macOS: WKWebView cannot be given the data folder, so its web storage stays in WebKit's own store
  for the app in the account's Library folder (the page keeps only the sidebar state there).
- Tauri shell on Linux: where bubblewrap is missing or user namespaces are turned off, the page runs without
  WebKit's sandbox, like any Tauri app; the log and the version list say so. Where `XDG_DATA_DIRS` names a folder
  the account cannot read, WebKit's sandbox refuses to start and the app closes (fail closed; see Troubleshooting).
- Tauri shell dependencies: glib 0.18.5 has an advisory for a function nothing in the build calls, and five crates
  carry unmaintained notices; both are accepted until Tauri moves to newer GTK bindings (security log).
- Both shells share the settings format but keep separate data folders (`dev.nexusengine.claude-electron`, and
  `dev.nexusengine.nexus-desktop` for the universal Tauri app since 2026-11-24, step N2), so they never write the same
  files. The Tauri app's setup wizard imports the settings of its earlier preview (`dev.nexusengine.claude-rust`) when
  that file exists, else the Electron version's. Keys and vault data are not carried over: they are sealed under the
  old app's own key-store entries, so they are entered again (nothing was released, so no user is affected).
- First-run setup: settings files written before 2026-11-23 have no `setupDone`, so the wizard opens once (and nothing
  starts by itself until it is finished or skipped). The import reads only Studio's default settings file
  (`~/.nexus-studio/studio-settings.json`); a Studio that kept its settings elsewhere is not found. On Windows the
  engine state file must lie inside the person's user folder, because its access list cannot be judged reliably.
  On Linux and macOS the engine state check reads owners and permission bits only: an access control list that
  gives someone else write access is not seen on macOS, and a folder that is writable by a group counts as
  changeable by others even when the person is the group's only member (as on systems that create folders with
  mode 775), so `chmod g-w` may be needed. A path through a symbolic link is refused; enter the real path. On
  Windows (since 2026-11-24) only a full drive-letter path is accepted, and the path must already be the file's real
  path: a junction, a symbolic link or a substituted drive on the way, a short 8.3 name, or a user folder that is
  itself reached through a junction is refused with "The path goes through a junction or link, or is not the file's
  real path. Use the file's real path."; enter the path as Explorer shows it after opening the folder.
- First-run program search: only Windows network (UNC) paths are recognized as network folders. A network folder
  behind a drive letter or a mount point looks like a local folder, so a program there is offered like any other;
  the confirmation shows its path. Letters that look alike in different scripts are not detected in any path.
- Confirmation dialogs (since PR 4c, 2026-11-24) show every change in full: long lines are wrapped, not cut, a
  question that needs more than 12 lines continues on further pages ("Page 2 of 3", the allow button only on the
  last page, "Next page" before it), and a request that would need more than 8 pages (96 lines) is refused with
  "This request is too long to show in full in a confirmation (…), so it was not done. Make the change in smaller
  parts." and written to Activity as declined. Each page has its own full timeout. Very long service command
  lines or allow lists therefore have to be saved in smaller parts.
  The first-run version check is not affected: its program path is limited to 200 characters and shown whole.
  The wizard has been driven end to end in both shells on Linux only (skip path); its other steps are covered by the
  browser smoke test with the demo bridge and by unit tests.
- First-run checks (security log): the `--version` check discards standard error (the removed Electron shell also
  counted it toward the 4 KiB limit), and on Windows the app confirms that the opened engine state file is the
  checked one by its creation time and size, because stable Rust does not expose the file index.
- Read-only runs (Workflows › Missions; security log 2026-12-26): this is one rule in the proxy (read-only
  steps only), not an operating-system or container sandbox; the sandbox adapter of plan P23 does not exist.
  Read-only steps run on this computer with the proxy's rights, and what counts as read-only is the proxy's own
  risk label for each tool (`trusted_side_effect_level` in `crates/nexus-proxy/src/verifier.rs`), so a tool
  registered as read-only that changes something is not stopped. Only mission runs ask for the rule; "Build and
  run" and Macros do not. The app learns whether a proxy applies the rule from that proxy's answer to a run, so with
  a proxy built before 2026-12-16 the first run after the switch was turned on still runs unconfined: its write
  steps run where that proxy has a grant for them (the built-in `virtual:task.update` always has one), and the page
  says so only afterwards ("Not read-only", "Not confirmed", mission not passed). The native confirmation for a
  workflow run does not say whether the run asks for the sandbox. This was checked with the demo bridge and unit
  tests; it has not been run against a real `nexus-proxy` yet.

## 7. Troubleshooting

| Message | Cause | Fix |
|---|---|---|
| "Port N is used by another program" | Something else listens on the service's port | Choose another port in Settings › Services or close that program |
| Service shows "External" | A compatible service already answers on that port; the app uses it but will not stop it | Stop the other copy, or keep using it |
| Service shows "Unavailable" | Program not found in `target/release/`, the packaged `bin/` folder or `PATH` | Build it (`cargo build --release -p nexus-proxy`) or set an absolute path in Settings |
| "No keyring is running (basic_text)" | Linux session without GNOME Keyring or KWallet | Start a keyring, then restart the app |
| "Cancelled. Nothing was done." | The confirmation was cancelled or timed out (120 s) | Run the action again and choose the action button |
| "Settings were saved by a newer NEXUS Desktop" | `claude-desktop.json` has a newer format version | Update the app; the file is left untouched and saving is refused until then |
| Tauri shell on Linux: `bwrap: Can't find source path …: Permission denied`, then the app closes | An entry in `XDG_DATA_DIRS` names a folder this account cannot read (for example after `su` without a login shell); WebKit's sandbox binds the font folders listed there and refuses to start | Remove that entry, or start the app from the account's own session |
| Tauri shell on Linux: the log says the page sandbox is off | `/usr/bin/bwrap` is missing or user namespaces are turned off | Install bubblewrap and allow unprivileged user namespaces, or accept the unsandboxed page |
| Tauri shell: a blank window right after a build | `claude-ui/dist` was missing or old when the program was built | `npm run build` in `claude-ui/`, then build the app again |
| "Secure key storage is not available: …" | No OS key store answers (Linux without a running Secret Service) | Start GNOME Keyring or KWallet, then try again |
| MCP Gateway: "This build does not include the MCP gateway." | `gateway/gateway.js` is missing: the bundle was not built beside the Tauri binary | `node scripts/build-gateway-bundle.mjs claude-rust/target/release/gateway` |
| Tauri shell: "The MCP gateway needs Node.js 22.13 or newer (found …)" or "… and node was not found" | The `node` the app found is too old, or its version could not be read, or there is none | Install Node.js 22.13 or newer, or enter the full path of a newer `node` in Settings › Services › MCP Gateway › Node.js program |
| MCP Gateway: "Add at least one MCP server …" | The gateway was turned on without a server or an allowed tool | Add a server and allow at least one of its tools in Tools › Toolkits |
| A service log says "Not started automatically: the first-run setup is not finished yet." | The setup wizard was neither finished nor skipped (`setupDone` is `false`) | Finish or skip the setup; or start the service by hand on Home |
| Setup: "You said no, so nothing was run." | The confirmation for running `<path> --version` was declined | Choose "Check and use" again and allow it, or pick another copy |
| Setup: "That program did not answer within 3 seconds." or "… printed far more than a version …" | The path is not a NEXUS program, or it hangs | Pick the copy built from this repository (`cargo build --release -p nexus-proxy`) |
| Setup: "Only paths of up to 200 characters can be checked here …" | The program's full path is longer than the confirmation can show on one line | Move or copy the program to a shorter path |
| Engine state: "The file belongs to another user.", "Other users can change the file …" or "… is a symbolic link …" | The engine state file fails the ownership, permission or link check | `chmod go-w` the file and its folder, use the file itself rather than a link, or keep the app's own file |
| Engine state: "Other users can change the folder … above the file." or "The folder … above the file belongs to another user." (Linux, macOS) | A folder between the file and `/` is writable by its group or by everyone (and not sticky), or belongs to another account, so the folder below it could be swapped | `chmod go-w` the named folder (the check then names the next one, if any), or keep the file somewhere under your home folder that only you can write to |
| Engine state: "The path goes through a symbolic link. Use the file's real path, without links." (Linux, macOS) | A folder in the path is a link (for example `/home` on Fedora Silverblue, or a link you made to another disk) | Enter the real path, as `realpath <file>` prints it |
| Engine state: "The file is outside your user folder." (Windows) | The chosen file is not under the account's own profile folder | Move it into your user folder, or keep the app's own file |
| `build: the MCP gateway bundle could not be built` | The repository root's packages are missing or not the locked ones | `npm ci --ignore-scripts` in the repository root, then build again ([details](../commands/build-gateway-bundle.md#troubleshooting)) |
| Workflows › Missions: "This run was not limited to read-only tools", the Read-only runs card says "Not confirmed", a run in History says "Not read-only" | "Run missions with read-only tools only" was on, but the proxy's answer to the run did not say `sandboxed: true`: the proxy in use was built before 2026-12-16 (for example an older copy on `PATH`, or one shown as "External"), so it ignored the request and the run's write steps were not held back | Check what that run changed. Then use the `nexus-proxy` built from the same source as the app (Settings › Services) and run the mission again; a confirmed run turns the badge back to "On". Turning the switch off also removes the warning |

## 8. Test evidence

After the move of the older apps into `deprecated/` on 2026-11-24, the tests were run again in the cloud: the
`claude-ui` tests passed 131 of 131 and its type check was clean, the `claude-rust` script tests passed 27 of 27, and
the `claude-rust-core` cargo tests passed (155 and 12 tests in its two test groups). The archived runs are listed in the first row of the table below.

| What | Run |
|---|---|
| NEXUS Desktop as the default, old apps in `deprecated/`: `npm run desktop:test` (claude-ui 131 of 131, claude-rust scripts 27 of 27), claude-ui type check, claude-rust-core 167 tests, root workspaces build and 155 tests (incl. deprecated/nexus-desktop 34), deprecated Electron 84 of 84, deprecated Rust crates 14 tests, coverage audit, workflow YAML, shell syntax and link check, archive check; all pass | [`2026-11-24_204459Z_desktop-default_e7db958`](../../HistoryTest/runs/2026-11-24_204459Z_desktop-default_e7db958/RUN.md), [`2026-11-24_204501Z_desktop-default_e7db958`](../../HistoryTest/runs/2026-11-24_204501Z_desktop-default_e7db958/RUN.md), [`2026-11-24_204502Z_desktop-default_e7db958`](../../HistoryTest/runs/2026-11-24_204502Z_desktop-default_e7db958/RUN.md), [`2026-11-24_204510Z_desktop-default_e7db958`](../../HistoryTest/runs/2026-11-24_204510Z_desktop-default_e7db958/RUN.md), [`2026-11-24_204535Z_desktop-default_e7db958`](../../HistoryTest/runs/2026-11-24_204535Z_desktop-default_e7db958/RUN.md), [`2026-11-24_204537Z_desktop-default_e7db958`](../../HistoryTest/runs/2026-11-24_204537Z_desktop-default_e7db958/RUN.md), [`2026-11-24_204537Z_desktop-default_e7db958-2`](../../HistoryTest/runs/2026-11-24_204537Z_desktop-default_e7db958-2/RUN.md), [`2026-11-24_204544Z_history-test_e7db958`](../../HistoryTest/runs/2026-11-24_204544Z_history-test_e7db958/RUN.md) |
| SignPath signing: packaging-script tests with the new checker 27 of 27 in the cloud, version-resource tests 3 of 3; on the owner's PC the service programs carry product name NEXUS Desktop 0.1.0, an unsigned MSI was built and inspected (paths `PFiles/NEXUS Desktop/...`, summary subject and author read), one test expected POSIX paths (partial; fixed, then 27 of 27); OSV has no advisory for the SignPath action; hidden characters, gitleaks, ignore list and archive check pass | [`2026-11-24_192646Z_claude-rust_1dcb0b2`](../../HistoryTest/runs/2026-11-24_192646Z_claude-rust_1dcb0b2/RUN.md), [`2026-11-24_192646Z_proxy_1dcb0b2`](../../HistoryTest/runs/2026-11-24_192646Z_proxy_1dcb0b2/RUN.md), [`2026-11-24_192824Z_claude-rust_1dcb0b2`](../../HistoryTest/runs/2026-11-24_192824Z_claude-rust_1dcb0b2/RUN.md), [`2026-11-24_193846Z_claude-rust_5ed70c8`](../../HistoryTest/runs/2026-11-24_193846Z_claude-rust_5ed70c8/RUN.md), [`2026-11-24_192745Z_security-scan_1dcb0b2`](../../HistoryTest/runs/2026-11-24_192745Z_security-scan_1dcb0b2/RUN.md), [`2026-11-24_192715Z_security-scan_1dcb0b2`](../../HistoryTest/runs/2026-11-24_192715Z_security-scan_1dcb0b2/RUN.md), [`2026-11-24_192715Z_security-scan_1dcb0b2-2`](../../HistoryTest/runs/2026-11-24_192715Z_security-scan_1dcb0b2-2/RUN.md), [`2026-11-24_192716Z_security-scan_1dcb0b2`](../../HistoryTest/runs/2026-11-24_192716Z_security-scan_1dcb0b2/RUN.md), [`2026-11-24_192731Z_history-test_1dcb0b2`](../../HistoryTest/runs/2026-11-24_192731Z_history-test_1dcb0b2/RUN.md) |
| FIDO-locked signing key: unit tests with a fake authenticator (11 of 11, including the PSModulePath test) and packaging-script tests (14 of 14) in the cloud; on the owner's PC enroll and check passed (enrolled with Windows Hello, so tied to that PC), signing attempt 1 failed on an inherited PSModulePath (fixed in e2fc5c1) and attempt 2 passed (key non-exportable during the run and gone from every store after; tampered copy gives HashMismatch); the wrong-authenticator check was not run, so the PC verdict is partial | [`2026-11-24_110500Z_claude-rust_a48444b`](../../HistoryTest/runs/2026-11-24_110500Z_claude-rust_a48444b/RUN.md), [`2026-11-24_112104Z_claude-rust_f2ed766`](../../HistoryTest/runs/2026-11-24_112104Z_claude-rust_f2ed766/RUN.md), [`2026-11-24_112111Z_claude-rust_f2ed766`](../../HistoryTest/runs/2026-11-24_112111Z_claude-rust_f2ed766/RUN.md) |
| Self-signed signing: on the owner's PC, copies of the 23df4fc installers signed with a throwaway self-signed certificate (UnknownError, untrusted root, intact; a flipped byte gives HashMismatch; certificate removed from every store); packaging-script tests with the new rule | [`2026-11-24_105700Z_claude-rust_23df4fc`](../../HistoryTest/runs/2026-11-24_105700Z_claude-rust_23df4fc/RUN.md), [`2026-11-24_110101Z_claude-rust_0d446f9`](../../HistoryTest/runs/2026-11-24_110101Z_claude-rust_0d446f9/RUN.md) |
| Scans of the Windows-run fixes at 62a8d82: hidden characters, OSV on the installer SBOM (no new findings), gitleaks over the new commits (no leaks), the ignore-list check (one run marked invalid because the range after the merge held no reviewed finding; rerun over c301dea..HEAD, 8 findings without the list, all reviewed, none with it), archive check | [`2026-11-24_104859Z_security-scan_62a8d82`](../../HistoryTest/runs/2026-11-24_104859Z_security-scan_62a8d82/RUN.md), [`2026-11-24_104904Z_security-scan_62a8d82`](../../HistoryTest/runs/2026-11-24_104904Z_security-scan_62a8d82/RUN.md), [`2026-11-24_104906Z_security-scan_62a8d82`](../../HistoryTest/runs/2026-11-24_104906Z_security-scan_62a8d82/RUN.md), [`2026-11-24_104908Z_security-scan_62a8d82`](../../HistoryTest/runs/2026-11-24_104908Z_security-scan_62a8d82/RUN.md), [`2026-11-24_105002Z_security-scan_62a8d82`](../../HistoryTest/runs/2026-11-24_105002Z_security-scan_62a8d82/RUN.md), [`2026-11-24_104915Z_history-test_62a8d82`](../../HistoryTest/runs/2026-11-24_104915Z_history-test_62a8d82/RUN.md) |
| Fixes from the Windows run, in the cloud: interface 131 of 131 with the portable quoting tests; nexus-proxy and nexus-p2p-profile tests first 50 of 51 (the new slot helper had a fault, see the security log), then 54 of 54 after the fix | [`2026-11-24_104737Z_claude-ui_c7978d3`](../../HistoryTest/runs/2026-11-24_104737Z_claude-ui_c7978d3/RUN.md), [`2026-11-24_104741Z_proxy_c7978d3`](../../HistoryTest/runs/2026-11-24_104741Z_proxy_c7978d3/RUN.md), [`2026-11-24_104827Z_proxy_8e1ef6b`](../../HistoryTest/runs/2026-11-24_104827Z_proxy_8e1ef6b/RUN.md) |
| Windows 11 on the owner's PC at 23df4fc (main after PR #19, phases 7 to 10): interface 129 of 131 (two quoting tests needed `/bin/sh`, fixed afterwards); parity fixtures check; rustfmt, clippy `-D warnings` and Rust tests 166 of 166; service tests 145 passed, 3 ignored, and release build; nexus-proxy answers `/health` and exits with code 0 on Ctrl-C; NSIS and MSI with the services and gateway from a clean tree, hashes and contents checked with 7-Zip, not signed (first packaging attempt stopped because the claude-rust tools were not installed) | [`2026-11-24_102730Z_claude-ui_23df4fc`](../../HistoryTest/runs/2026-11-24_102730Z_claude-ui_23df4fc/RUN.md), [`2026-11-24_102730Z_claude-rust_23df4fc`](../../HistoryTest/runs/2026-11-24_102730Z_claude-rust_23df4fc/RUN.md), [`2026-11-24_102730Z_claude-rust_23df4fc-2`](../../HistoryTest/runs/2026-11-24_102730Z_claude-rust_23df4fc-2/RUN.md), [`2026-11-24_102730Z_proxy_23df4fc`](../../HistoryTest/runs/2026-11-24_102730Z_proxy_23df4fc/RUN.md), [`2026-11-24_102730Z_proxy_23df4fc-2`](../../HistoryTest/runs/2026-11-24_102730Z_proxy_23df4fc-2/RUN.md), [`2026-11-24_102730Z_claude-rust_23df4fc-3`](../../HistoryTest/runs/2026-11-24_102730Z_claude-rust_23df4fc-3/RUN.md), [`2026-11-24_102730Z_claude-rust_23df4fc-4`](../../HistoryTest/runs/2026-11-24_102730Z_claude-rust_23df4fc-4/RUN.md) |
| Scans after desktop phases 7 to 10 at bde91b5: hidden characters with controls (none apart from the archived scanner copies); live OSV lookup of the new installer SBOM and the packaging lock file (7 accepted advisories, no open or new ones; no dependency changed in phases 7 to 10); gitleaks over the branch's 83 commits (no leaks); the ignore list hides only the reviewed finding; archive check failed once on a recorder working folder committed by accident (see its notes and the security log) | [`2026-11-24_102015Z_security-scan_bde91b5`](../../HistoryTest/runs/2026-11-24_102015Z_security-scan_bde91b5/RUN.md), [`2026-11-24_102017Z_security-scan_bde91b5`](../../HistoryTest/runs/2026-11-24_102017Z_security-scan_bde91b5/RUN.md), [`2026-11-24_102021Z_security-scan_bde91b5`](../../HistoryTest/runs/2026-11-24_102021Z_security-scan_bde91b5/RUN.md), [`2026-11-24_102035Z_security-scan_bde91b5`](../../HistoryTest/runs/2026-11-24_102035Z_security-scan_bde91b5/RUN.md), [`2026-11-24_102058Z_history-test_bde91b5`](../../HistoryTest/runs/2026-11-24_102058Z_history-test_bde91b5/RUN.md) |
| After desktop phases 7 to 10: release build of nexus-proxy and nexus-runtime with PR 6; deb with those services and the bundled gateway from a clean tree, `sha256sum -c` passes; installed `/usr/bin/nexus-desktop` in a real window, first 28 of 30 (two checks expected the old stop line, see the run's notes), after the test fix 30 of 30 | [`2026-11-24_101230Z_claude-rust_520397d`](../../HistoryTest/runs/2026-11-24_101230Z_claude-rust_520397d/RUN.md), [`2026-11-24_101324Z_claude-rust_520397d`](../../HistoryTest/runs/2026-11-24_101324Z_claude-rust_520397d/RUN.md), [`2026-11-24_101709Z_claude-rust_b181ead`](../../HistoryTest/runs/2026-11-24_101709Z_claude-rust_b181ead/RUN.md), [`2026-11-24_101912Z_claude-rust_b181ead`](../../HistoryTest/runs/2026-11-24_101912Z_claude-rust_b181ead/RUN.md) |
| Desktop phases 9 and 10 at `520397d` (Missions, sandboxed runs off, planned tool sharing): UI type check, 131 of 131 unit tests and build; browser smoke of every view in light and dark with the Missions and Share flows, 203 of 203 checks, no axe, CSP or console findings; parity fixtures check; rustfmt, clippy and Rust tests 182 of 182 | [`2026-11-24_100926Z_claude-ui_520397d`](../../HistoryTest/runs/2026-11-24_100926Z_claude-ui_520397d/RUN.md), [`2026-11-24_100931Z_claude-ui_520397d`](../../HistoryTest/runs/2026-11-24_100931Z_claude-ui_520397d/RUN.md), [`2026-11-24_101046Z_claude-rust_520397d`](../../HistoryTest/runs/2026-11-24_101046Z_claude-rust_520397d/RUN.md), [`2026-11-24_101046Z_claude-rust_520397d-2`](../../HistoryTest/runs/2026-11-24_101046Z_claude-rust_520397d-2/RUN.md) |
| Desktop phase 8 at `d2c04e2` (Connections, node helper): UI type check, 128 of 128 unit tests and build; browser smoke of every view in light and dark with the Connections flow, 193 of 193 checks, no axe, CSP or console findings; parity fixtures check; rustfmt, clippy and Rust tests 182 of 182 | [`2026-11-24_100133Z_claude-ui_d2c04e2`](../../HistoryTest/runs/2026-11-24_100133Z_claude-ui_d2c04e2/RUN.md), [`2026-11-24_100138Z_claude-ui_d2c04e2`](../../HistoryTest/runs/2026-11-24_100138Z_claude-ui_d2c04e2/RUN.md), [`2026-11-24_100245Z_claude-rust_d2c04e2`](../../HistoryTest/runs/2026-11-24_100245Z_claude-rust_d2c04e2/RUN.md), [`2026-11-24_100245Z_claude-rust_d2c04e2-2`](../../HistoryTest/runs/2026-11-24_100245Z_claude-rust_d2c04e2-2/RUN.md) |
| Desktop phase 7 at `cde528c` (API playground, chat Workspace): UI type check, 127 of 127 unit tests and build; browser smoke of every view in light and dark with the Workspace and API flows, 183 of 183 checks, no axe, CSP or console findings; parity fixtures check; rustfmt, clippy and Rust tests 177 of 177 | [`2026-11-24_095112Z_claude-ui_cde528c`](../../HistoryTest/runs/2026-11-24_095112Z_claude-ui_cde528c/RUN.md), [`2026-11-24_095117Z_claude-ui_cde528c`](../../HistoryTest/runs/2026-11-24_095117Z_claude-ui_cde528c/RUN.md), [`2026-11-24_095220Z_claude-rust_cde528c`](../../HistoryTest/runs/2026-11-24_095220Z_claude-rust_cde528c/RUN.md), [`2026-11-24_095220Z_claude-rust_cde528c-2`](../../HistoryTest/runs/2026-11-24_095220Z_claude-rust_cde528c-2/RUN.md) |
| Step N1, single-executable gateway: rustfmt, clippy, core and parity tests 147 of 147; deb and rpm from a clean tree; installed deb with no Node.js on the app's PATH, 30 of 30 | [`2026-11-24_064852Z_claude-rust_fddca9a`](../../HistoryTest/runs/2026-11-24_064852Z_claude-rust_fddca9a/RUN.md), [`2026-11-24_064857Z_claude-rust_fddca9a`](../../HistoryTest/runs/2026-11-24_064857Z_claude-rust_fddca9a/RUN.md), [`2026-11-24_065202Z_claude-rust_fddca9a`](../../HistoryTest/runs/2026-11-24_065202Z_claude-rust_fddca9a/RUN.md) |
| Step N2, final bundle id `dev.nexusengine.nexus-desktop`: rustfmt, clippy, core, parity and app tests 159 of 159; deb named `nexus-desktop_0.1.0_amd64.deb` from a clean tree; installed `/usr/bin/nexus-desktop` in a real window with the bundled gateway, 30 of 30; scans (one OSV run marked invalid and rerun) | [`2026-11-24_071256Z_claude-rust_0ab305a`](../../HistoryTest/runs/2026-11-24_071256Z_claude-rust_0ab305a/RUN.md), [`2026-11-24_071311Z_claude-rust_0ab305a`](../../HistoryTest/runs/2026-11-24_071311Z_claude-rust_0ab305a/RUN.md), [`2026-11-24_071621Z_claude-rust_0ab305a`](../../HistoryTest/runs/2026-11-24_071621Z_claude-rust_0ab305a/RUN.md), [`2026-11-24_071810Z_security-scan_0ab305a`](../../HistoryTest/runs/2026-11-24_071810Z_security-scan_0ab305a/RUN.md), [`2026-11-24_071853Z_history-test_0de11a8`](../../HistoryTest/runs/2026-11-24_071853Z_history-test_0de11a8/RUN.md) |
| Step N3, Windows (owner's PC) at fe2b6a8: clippy, core 123, parity 12, app 8; NSIS and MSI from a clean tree, contents and hashes checked, gateway starts and fails closed, NotSigned | [`2026-11-24_075427Z_claude-rust_fe2b6a8`](../../HistoryTest/runs/2026-11-24_075427Z_claude-rust_fe2b6a8/RUN.md) |
| Step N4 signing rules (6 of 6) and refusal paths; step N5 at d5ef7d4: UI 122 of 122 and build, fixtures check with the frozen Electron answers, Rust 159 of 159, clean deb and rpm, installed deb 30 of 30 | [`2026-11-24_075828Z_claude-rust_4f9662b`](../../HistoryTest/runs/2026-11-24_075828Z_claude-rust_4f9662b/RUN.md), [`2026-11-24_080320Z_claude-ui_d5ef7d4`](../../HistoryTest/runs/2026-11-24_080320Z_claude-ui_d5ef7d4/RUN.md), [`2026-11-24_080325Z_claude-rust_d5ef7d4`](../../HistoryTest/runs/2026-11-24_080325Z_claude-rust_d5ef7d4/RUN.md), [`2026-11-24_080325Z_claude-rust_d5ef7d4-2`](../../HistoryTest/runs/2026-11-24_080325Z_claude-rust_d5ef7d4-2/RUN.md), [`2026-11-24_080346Z_claude-rust_d5ef7d4`](../../HistoryTest/runs/2026-11-24_080346Z_claude-rust_d5ef7d4/RUN.md), [`2026-11-24_080700Z_claude-rust_d5ef7d4`](../../HistoryTest/runs/2026-11-24_080700Z_claude-rust_d5ef7d4/RUN.md) |
| SQLite 3.54.1 (rusqlite 0.43.0): workspace check, nexus-store, airlock, packer and proxy tests 73 of 73, services release build; OSV on the Tauri SBOM with no new or open findings | [`2026-11-24_065520Z_store_b8a7b95`](../../HistoryTest/runs/2026-11-24_065520Z_store_b8a7b95/RUN.md), [`2026-11-24_065521Z_store_b8a7b95`](../../HistoryTest/runs/2026-11-24_065521Z_store_b8a7b95/RUN.md), [`2026-11-24_065522Z_proxy_b8a7b95`](../../HistoryTest/runs/2026-11-24_065522Z_proxy_b8a7b95/RUN.md) and the security-scan runs at b8a7b95 |
| PR 5: Tauri deb and rpm from a clean tree with the gateway and services; installed deb in a real window, 30 of 30; service build and nexus-proxy tests (33 of 33) after url 2.5.9; Electron unit tests 132 of 133 (1 skipped) | [`2026-11-24_062926Z_claude-rust_36c8a98`](../../HistoryTest/runs/2026-11-24_062926Z_claude-rust_36c8a98/RUN.md), [`2026-11-24_063434Z_claude-rust_36c8a98`](../../HistoryTest/runs/2026-11-24_063434Z_claude-rust_36c8a98/RUN.md), [`2026-11-24_062841Z_proxy_36c8a98`](../../HistoryTest/runs/2026-11-24_062841Z_proxy_36c8a98/RUN.md), [`2026-11-24_062841Z_proxy_36c8a98-2`](../../HistoryTest/runs/2026-11-24_062841Z_proxy_36c8a98-2/RUN.md), [`2026-11-24_062920Z_claude-electron_36c8a98`](../../HistoryTest/runs/2026-11-24_062920Z_claude-electron_36c8a98/RUN.md) |
| PR 5, failed on test setup and not repeated (Electron frozen): Electron package and package-check runs; the first installed-deb run | [`2026-11-24_063230Z_claude-electron_36c8a98`](../../HistoryTest/runs/2026-11-24_063230Z_claude-electron_36c8a98/RUN.md), [`2026-11-24_063400Z_claude-electron_36c8a98`](../../HistoryTest/runs/2026-11-24_063400Z_claude-electron_36c8a98/RUN.md), [`2026-11-24_063501Z_claude-electron_36c8a98`](../../HistoryTest/runs/2026-11-24_063501Z_claude-electron_36c8a98/RUN.md), [`2026-11-24_063227Z_claude-rust_36c8a98`](../../HistoryTest/runs/2026-11-24_063227Z_claude-rust_36c8a98/RUN.md) |
| Electron unit tests, 96 of 96 | [`HistoryTest/runs/2026-11-23_150638Z_claude-electron_7071daf`](../../HistoryTest/runs/2026-11-23_150638Z_claude-electron_7071daf/RUN.md), again after the docs change: [`2026-11-23_153450Z_claude-electron_d0a5f67`](../../HistoryTest/runs/2026-11-23_153450Z_claude-electron_d0a5f67/RUN.md) |
| Electron unit tests after the fixes found by the Rust port, 100 of 100, and type check | [`2026-11-23_172401Z_claude-electron_3e7f10c`](../../HistoryTest/runs/2026-11-23_172401Z_claude-electron_3e7f10c/RUN.md), [`2026-11-23_172408Z_claude-electron_3e7f10c`](../../HistoryTest/runs/2026-11-23_172408Z_claude-electron_3e7f10c/RUN.md) |
| Electron build | [`2026-11-23_150702Z_claude-electron_7071daf`](../../HistoryTest/runs/2026-11-23_150702Z_claude-electron_7071daf/RUN.md), [`2026-11-23_151345Z_claude-electron_e5cadeb`](../../HistoryTest/runs/2026-11-23_151345Z_claude-electron_e5cadeb/RUN.md) |
| Headless Electron smoke test, 19 of 19 | [`2026-11-23_151346Z_claude-electron_e5cadeb`](../../HistoryTest/runs/2026-11-23_151346Z_claude-electron_e5cadeb/RUN.md) |
| Shared interface unit tests, 88 of 88, and build | [`2026-11-23_150659Z_claude-ui_7071daf`](../../HistoryTest/runs/2026-11-23_150659Z_claude-ui_7071daf/RUN.md), [`2026-11-23_150701Z_claude-ui_7071daf`](../../HistoryTest/runs/2026-11-23_150701Z_claude-ui_7071daf/RUN.md); unit tests again after the guide corrections: [`2026-11-23_153503Z_claude-ui_d0a5f67`](../../HistoryTest/runs/2026-11-23_153503Z_claude-ui_d0a5f67/RUN.md) |
| Shared interface browser smoke test (57 checks, axe-core) | [`2026-11-23_135410Z_claude-ui_5900045-2`](../../HistoryTest/runs/2026-11-23_135410Z_claude-ui_5900045-2/RUN.md) |
| npm audit, osv-scanner, gitleaks | [`2026-11-23_151502Z_security-scan_e5cadeb`](../../HistoryTest/runs/2026-11-23_151502Z_security-scan_e5cadeb/RUN.md), [`-2`](../../HistoryTest/runs/2026-11-23_151502Z_security-scan_e5cadeb-2/RUN.md), [`2026-11-23_151516Z_security-scan_e5cadeb`](../../HistoryTest/runs/2026-11-23_151516Z_security-scan_e5cadeb/RUN.md), [`2026-11-23_151517Z_security-scan_e5cadeb`](../../HistoryTest/runs/2026-11-23_151517Z_security-scan_e5cadeb/RUN.md) |
| Spell-check dictionary finding (net log, kept as invalid: uncommitted code) | [`2026-11-23_144000Z_claude-electron_f244495`](../../HistoryTest/runs/2026-11-23_144000Z_claude-electron_f244495/RUN.md) |
| Hidden Unicode scan and gitleaks after the docs change | [`2026-11-23_153520Z_security-scan_d0a5f67`](../../HistoryTest/runs/2026-11-23_153520Z_security-scan_d0a5f67/RUN.md), [`2026-11-23_153529Z_security-scan_d0a5f67`](../../HistoryTest/runs/2026-11-23_153529Z_security-scan_d0a5f67/RUN.md) |
| Tauri shell: core crate unit tests (91 at e5b8dde, 98 at 4eeb097, 99 at 6845144) | [`2026-11-23_172906Z_claude-rust_e5b8dde`](../../HistoryTest/runs/2026-11-23_172906Z_claude-rust_e5b8dde/RUN.md), [`2026-11-23_191255Z_claude-rust_4eeb097`](../../HistoryTest/runs/2026-11-23_191255Z_claude-rust_4eeb097/RUN.md), [`2026-11-23_192909Z_claude-rust_6845144`](../../HistoryTest/runs/2026-11-23_192909Z_claude-rust_6845144/RUN.md) |
| Tauri shell: parity tests against the TypeScript rules, 10 of 10 (2,000+ cases) | [`2026-11-23_172916Z_claude-rust_e5b8dde`](../../HistoryTest/runs/2026-11-23_172916Z_claude-rust_e5b8dde/RUN.md), [`2026-11-23_191256Z_claude-rust_4eeb097`](../../HistoryTest/runs/2026-11-23_191256Z_claude-rust_4eeb097/RUN.md), [`2026-11-23_192910Z_claude-rust_6845144`](../../HistoryTest/runs/2026-11-23_192910Z_claude-rust_6845144/RUN.md) |
| Tauri shell: app unit tests, 11 of 11 (configuration, capability, dialog, sandbox rules) | [`2026-11-23_191257Z_claude-rust_4eeb097`](../../HistoryTest/runs/2026-11-23_191257Z_claude-rust_4eeb097/RUN.md), [`2026-11-23_192911Z_claude-rust_6845144`](../../HistoryTest/runs/2026-11-23_192911Z_claude-rust_6845144/RUN.md) |
| Tauri shell: clippy with warnings as errors, rustfmt, parity fixtures up to date | e5b8dde: [`2026-11-23_172924Z_claude-rust_e5b8dde`](../../HistoryTest/runs/2026-11-23_172924Z_claude-rust_e5b8dde/RUN.md), [`2026-11-23_172929Z_claude-rust_e5b8dde`](../../HistoryTest/runs/2026-11-23_172929Z_claude-rust_e5b8dde/RUN.md), [`2026-11-23_172929Z_claude-rust_e5b8dde-2`](../../HistoryTest/runs/2026-11-23_172929Z_claude-rust_e5b8dde-2/RUN.md); 4eeb097: [`2026-11-23_191307Z_claude-rust_4eeb097`](../../HistoryTest/runs/2026-11-23_191307Z_claude-rust_4eeb097/RUN.md), [`2026-11-23_191310Z_claude-rust_4eeb097`](../../HistoryTest/runs/2026-11-23_191310Z_claude-rust_4eeb097/RUN.md), [`2026-11-23_191311Z_claude-rust_4eeb097`](../../HistoryTest/runs/2026-11-23_191311Z_claude-rust_4eeb097/RUN.md); 6845144: [`2026-11-23_192913Z_claude-rust_6845144`](../../HistoryTest/runs/2026-11-23_192913Z_claude-rust_6845144/RUN.md), [`2026-11-23_192914Z_claude-rust_6845144`](../../HistoryTest/runs/2026-11-23_192914Z_claude-rust_6845144/RUN.md), [`2026-11-23_192915Z_claude-rust_6845144`](../../HistoryTest/runs/2026-11-23_192915Z_claude-rust_6845144/RUN.md) |
| Tauri shell: icons match their SVG source | [`2026-11-23_191311Z_claude-rust_4eeb097-2`](../../HistoryTest/runs/2026-11-23_191311Z_claude-rust_4eeb097-2/RUN.md) |
| Tauri shell: debug and release builds (Linux) | 4eeb097: [`2026-11-23_191313Z_claude-rust_4eeb097`](../../HistoryTest/runs/2026-11-23_191313Z_claude-rust_4eeb097/RUN.md), [`2026-11-23_191523Z_claude-rust_4eeb097`](../../HistoryTest/runs/2026-11-23_191523Z_claude-rust_4eeb097/RUN.md); 6845144: [`2026-11-23_192915Z_claude-rust_6845144-2`](../../HistoryTest/runs/2026-11-23_192915Z_claude-rust_6845144-2/RUN.md), [`2026-11-23_192941Z_claude-rust_6845144`](../../HistoryTest/runs/2026-11-23_192941Z_claude-rust_6845144/RUN.md) |
| Tauri shell: end-to-end test of the real window as an ordinary account, 26 of 26 (debug and release builds) | [`2026-11-23_192923Z_claude-rust_6845144`](../../HistoryTest/runs/2026-11-23_192923Z_claude-rust_6845144/RUN.md), [`2026-11-23_193243Z_claude-rust_6845144`](../../HistoryTest/runs/2026-11-23_193243Z_claude-rust_6845144/RUN.md) |
| Tauri shell: end-to-end runs that could not start because the test passed on the caller's environment (kept as fail, with a note) | [`2026-11-23_191323Z_claude-rust_4eeb097`](../../HistoryTest/runs/2026-11-23_191323Z_claude-rust_4eeb097/RUN.md), [`2026-11-23_192033Z_claude-rust_4eeb097`](../../HistoryTest/runs/2026-11-23_192033Z_claude-rust_4eeb097/RUN.md) |
| Windows PC at 4eeb097: shared interface 88 of 88 and Electron shell 96 passed, 4 skipped (written report); Tauri shell rustfmt and release build pass, 1 test, clippy and the fixtures check fail (portability faults, fixed in 6845144) | [`2026-11-23_190617Z_claude-ui_4eeb097`](../../HistoryTest/runs/2026-11-23_190617Z_claude-ui_4eeb097/RUN.md), [`2026-11-23_190617Z_claude-electron_4eeb097`](../../HistoryTest/runs/2026-11-23_190617Z_claude-electron_4eeb097/RUN.md), [`2026-11-23_190617Z_claude-rust_4eeb097`](../../HistoryTest/runs/2026-11-23_190617Z_claude-rust_4eeb097/RUN.md), [`2026-11-23_190617Z_claude-rust_4eeb097-2`](../../HistoryTest/runs/2026-11-23_190617Z_claude-rust_4eeb097-2/RUN.md), [`2026-11-23_190617Z_claude-rust_4eeb097-3`](../../HistoryTest/runs/2026-11-23_190617Z_claude-rust_4eeb097-3/RUN.md), [`2026-11-23_190617Z_claude-rust_4eeb097-4`](../../HistoryTest/runs/2026-11-23_190617Z_claude-rust_4eeb097-4/RUN.md), [`2026-11-23_190617Z_claude-rust_4eeb097-5`](../../HistoryTest/runs/2026-11-23_190617Z_claude-rust_4eeb097-5/RUN.md), [`2026-11-23_190617Z_claude-rust_4eeb097-6`](../../HistoryTest/runs/2026-11-23_190617Z_claude-rust_4eeb097-6/RUN.md) |
| Windows PC at 6845144: Tauri shell 112 of 112 unit and parity tests, clippy, rustfmt, release build, fixtures kept at LF and up to date, test archive intact (34 runs) | [`2026-11-23_193003Z_claude-ui_6845144`](../../HistoryTest/runs/2026-11-23_193003Z_claude-ui_6845144/RUN.md), [`2026-11-23_193003Z_claude-rust_6845144`](../../HistoryTest/runs/2026-11-23_193003Z_claude-rust_6845144/RUN.md), [`2026-11-23_193003Z_claude-rust_6845144-2`](../../HistoryTest/runs/2026-11-23_193003Z_claude-rust_6845144-2/RUN.md), [`2026-11-23_193003Z_claude-rust_6845144-3`](../../HistoryTest/runs/2026-11-23_193003Z_claude-rust_6845144-3/RUN.md), [`2026-11-23_193003Z_claude-rust_6845144-4`](../../HistoryTest/runs/2026-11-23_193003Z_claude-rust_6845144-4/RUN.md), [`2026-11-23_193003Z_claude-rust_6845144-5`](../../HistoryTest/runs/2026-11-23_193003Z_claude-rust_6845144-5/RUN.md), [`2026-11-23_193003Z_history-test_6845144`](../../HistoryTest/runs/2026-11-23_193003Z_history-test_6845144/RUN.md) |
| Tauri shell: osv-scanner on `Cargo.lock` (partial: 6 accepted advisories), gitleaks over the branch, hidden Unicode scan (folders only: it skipped six files named one by one, see its note) | [`2026-11-23_192234Z_security-scan_4eeb097`](../../HistoryTest/runs/2026-11-23_192234Z_security-scan_4eeb097/RUN.md), [`2026-11-23_192235Z_security-scan_4eeb097`](../../HistoryTest/runs/2026-11-23_192235Z_security-scan_4eeb097/RUN.md), [`2026-11-23_192239Z_security-scan_4eeb097`](../../HistoryTest/runs/2026-11-23_192239Z_security-scan_4eeb097/RUN.md) |
| Final scans at 0a5d877 before the push: osv-scanner over the three desktop lock files (only the 6 accepted advisories), gitleaks over the branch's 20 commits (no leaks), the ignore list in the commits and in the parity folder (it hides only the reviewed finding), hidden characters in 826 text files (none apart from four archived scanner copies), test archive intact | [`2026-11-23_200013Z_security-scan_0a5d877`](../../HistoryTest/runs/2026-11-23_200013Z_security-scan_0a5d877/RUN.md), [`2026-11-23_200014Z_security-scan_0a5d877`](../../HistoryTest/runs/2026-11-23_200014Z_security-scan_0a5d877/RUN.md), [`2026-11-23_201231Z_security-scan_0a5d877`](../../HistoryTest/runs/2026-11-23_201231Z_security-scan_0a5d877/RUN.md), [`2026-11-23_200151Z_security-scan_0a5d877-2`](../../HistoryTest/runs/2026-11-23_200151Z_security-scan_0a5d877-2/RUN.md), [`2026-11-23_200152Z_security-scan_0a5d877`](../../HistoryTest/runs/2026-11-23_200152Z_security-scan_0a5d877/RUN.md), [`2026-11-23_200818Z_security-scan_0a5d877`](../../HistoryTest/runs/2026-11-23_200818Z_security-scan_0a5d877/RUN.md), [`2026-11-23_200023Z_history-test_0a5d877`](../../HistoryTest/runs/2026-11-23_200023Z_history-test_0a5d877/RUN.md) |
| Final-scan checks that failed through faults of their own (kept as fail, with notes): the ignore list was not turned off in the scan of commits; scanner copies held the characters they look for | [`2026-11-23_200018Z_security-scan_0a5d877`](../../HistoryTest/runs/2026-11-23_200018Z_security-scan_0a5d877/RUN.md), [`2026-11-23_200022Z_security-scan_0a5d877`](../../HistoryTest/runs/2026-11-23_200022Z_security-scan_0a5d877/RUN.md), [`2026-11-23_200151Z_security-scan_0a5d877`](../../HistoryTest/runs/2026-11-23_200151Z_security-scan_0a5d877/RUN.md) |
| Development checks not archived when they ran (proxy probe, early smoke attempts; kept as invalid) | [`2026-11-23_153552Z_claude-electron_7071daf`](../../HistoryTest/runs/2026-11-23_153552Z_claude-electron_7071daf/RUN.md) |
| MCP gateway at 1a29e77: the bundle build (18 locked packages; `gateway.js` SHA-256 `9d127de1…` in both builds) | [`2026-11-23_204357Z_claude-rust_1a29e77`](../../HistoryTest/runs/2026-11-23_204357Z_claude-rust_1a29e77/RUN.md); inside the Electron build: [`2026-11-23_204801Z_claude-electron_1a29e77`](../../HistoryTest/runs/2026-11-23_204801Z_claude-electron_1a29e77/RUN.md) |
| MCP gateway at 1a29e77: osv-scanner over the root lock file and the desktop lock files (no advisory on a bundled package; only the 6 accepted Rust advisories), and the npm registry lookup (none deprecated) | [`2026-11-23_204358Z_security-scan_1a29e77`](../../HistoryTest/runs/2026-11-23_204358Z_security-scan_1a29e77/RUN.md), [`2026-11-23_205302Z_security-scan_1a29e77`](../../HistoryTest/runs/2026-11-23_205302Z_security-scan_1a29e77/RUN.md); the first lookup attempt crashed and is kept as invalid: [`2026-11-23_205220Z_security-scan_1a29e77`](../../HistoryTest/runs/2026-11-23_205220Z_security-scan_1a29e77/RUN.md) |
| MCP gateway at 1a29e77, Tauri shell: rustfmt, clippy, core unit tests 101 of 101 (with the Node.js gate), parity 10 of 10, app 11 of 11, release build, end-to-end test 27 of 27 with the gateway | [`2026-11-23_204359Z_claude-rust_1a29e77`](../../HistoryTest/runs/2026-11-23_204359Z_claude-rust_1a29e77/RUN.md), [`2026-11-23_204400Z_claude-rust_1a29e77`](../../HistoryTest/runs/2026-11-23_204400Z_claude-rust_1a29e77/RUN.md), [`2026-11-23_204403Z_claude-rust_1a29e77`](../../HistoryTest/runs/2026-11-23_204403Z_claude-rust_1a29e77/RUN.md), [`2026-11-23_204404Z_claude-rust_1a29e77`](../../HistoryTest/runs/2026-11-23_204404Z_claude-rust_1a29e77/RUN.md), [`2026-11-23_204409Z_claude-rust_1a29e77`](../../HistoryTest/runs/2026-11-23_204409Z_claude-rust_1a29e77/RUN.md), [`2026-11-23_204417Z_claude-rust_1a29e77`](../../HistoryTest/runs/2026-11-23_204417Z_claude-rust_1a29e77/RUN.md), [`2026-11-23_204738Z_claude-rust_1a29e77`](../../HistoryTest/runs/2026-11-23_204738Z_claude-rust_1a29e77/RUN.md) |
| MCP gateway at 1a29e77, Electron shell: type check, unit tests 102 of 102, build, smoke test 20 of 20 with the gateway | [`2026-11-23_204758Z_claude-electron_1a29e77`](../../HistoryTest/runs/2026-11-23_204758Z_claude-electron_1a29e77/RUN.md), [`2026-11-23_204759Z_claude-electron_1a29e77`](../../HistoryTest/runs/2026-11-23_204759Z_claude-electron_1a29e77/RUN.md), [`2026-11-23_204801Z_claude-electron_1a29e77`](../../HistoryTest/runs/2026-11-23_204801Z_claude-electron_1a29e77/RUN.md), [`2026-11-23_204801Z_claude-electron_1a29e77-2`](../../HistoryTest/runs/2026-11-23_204801Z_claude-electron_1a29e77-2/RUN.md) |
| MCP gateway at ec6d3e1 (hardened build scripts): bundle script tests 9 of 9, Electron type check, unit tests 104 of 104, build (same 26 file digests as the build the smoke test ran, see its note) | [`2026-11-23_205847Z_gateway-bundle_ec6d3e1`](../../HistoryTest/runs/2026-11-23_205847Z_gateway-bundle_ec6d3e1/RUN.md), [`2026-11-23_205859Z_claude-electron_ec6d3e1`](../../HistoryTest/runs/2026-11-23_205859Z_claude-electron_ec6d3e1/RUN.md), [`2026-11-23_205900Z_claude-electron_ec6d3e1`](../../HistoryTest/runs/2026-11-23_205900Z_claude-electron_ec6d3e1/RUN.md), [`2026-11-23_205902Z_claude-electron_ec6d3e1`](../../HistoryTest/runs/2026-11-23_205902Z_claude-electron_ec6d3e1/RUN.md) |
| Scans at ec6d3e1 before the push: hidden characters in 1,064 text files (none apart from the four archived scanner copies), gitleaks over the branch's 24 commits (no leaks), the ignore list hides only the reviewed finding, test archive intact (116 runs) | [`2026-11-23_205903Z_security-scan_ec6d3e1`](../../HistoryTest/runs/2026-11-23_205903Z_security-scan_ec6d3e1/RUN.md), [`2026-11-23_205903Z_security-scan_ec6d3e1-2`](../../HistoryTest/runs/2026-11-23_205903Z_security-scan_ec6d3e1-2/RUN.md), [`2026-11-23_205908Z_security-scan_ec6d3e1`](../../HistoryTest/runs/2026-11-23_205908Z_security-scan_ec6d3e1/RUN.md), [`2026-11-23_205920Z_history-test_ec6d3e1`](../../HistoryTest/runs/2026-11-23_205920Z_history-test_ec6d3e1/RUN.md) |
| MCP gateway development runs before the commits (uncommitted changes): Electron smoke 19 of 20 (gateway PID missing, fixed), then 20 of 20; supervisor tests 18 of 18; bundle script tests 9 of 9; build script tests 2 of 2; checks whose output was not kept (invalid) | [`2026-11-23_203100Z_claude-electron_a3e23c3`](../../HistoryTest/runs/2026-11-23_203100Z_claude-electron_a3e23c3/RUN.md), [`2026-11-23_203256Z_claude-electron_a3e23c3`](../../HistoryTest/runs/2026-11-23_203256Z_claude-electron_a3e23c3/RUN.md), [`2026-11-23_204054Z_claude-electron_a3e23c3`](../../HistoryTest/runs/2026-11-23_204054Z_claude-electron_a3e23c3/RUN.md), [`2026-11-23_205120Z_gateway-bundle_1a29e77`](../../HistoryTest/runs/2026-11-23_205120Z_gateway-bundle_1a29e77/RUN.md), [`2026-11-23_205138Z_claude-electron_1a29e77`](../../HistoryTest/runs/2026-11-23_205138Z_claude-electron_1a29e77/RUN.md), [`2026-11-23_200000Z_gateway-bundle_1a29e77`](../../HistoryTest/runs/2026-11-23_200000Z_gateway-bundle_1a29e77/RUN.md) |
| First-run setup at 7ceaacf: UI unit 117 of 117, build, contrast, UI smoke 149 of 149; Electron type check, unit 125 of 125, build, smoke 23 of 23; Rust rustfmt, clippy, core 129 of 129, parity 12 of 12, fixtures, app 11 of 11, release build | [`2026-11-23_231053Z_claude-ui_7ceaacf`](../../HistoryTest/runs/2026-11-23_231053Z_claude-ui_7ceaacf/RUN.md), [`2026-11-23_231056Z_claude-ui_7ceaacf`](../../HistoryTest/runs/2026-11-23_231056Z_claude-ui_7ceaacf/RUN.md), [`2026-11-23_231057Z_claude-ui_7ceaacf`](../../HistoryTest/runs/2026-11-23_231057Z_claude-ui_7ceaacf/RUN.md), [`2026-11-23_231058Z_claude-ui_7ceaacf`](../../HistoryTest/runs/2026-11-23_231058Z_claude-ui_7ceaacf/RUN.md), [`2026-11-23_231152Z_claude-electron_7ceaacf`](../../HistoryTest/runs/2026-11-23_231152Z_claude-electron_7ceaacf/RUN.md), [`2026-11-23_231153Z_claude-electron_7ceaacf`](../../HistoryTest/runs/2026-11-23_231153Z_claude-electron_7ceaacf/RUN.md), [`2026-11-23_231158Z_claude-electron_7ceaacf`](../../HistoryTest/runs/2026-11-23_231158Z_claude-electron_7ceaacf/RUN.md), [`2026-11-23_231158Z_claude-electron_7ceaacf-2`](../../HistoryTest/runs/2026-11-23_231158Z_claude-electron_7ceaacf-2/RUN.md), [`2026-11-23_231207Z_claude-rust_7ceaacf`](../../HistoryTest/runs/2026-11-23_231207Z_claude-rust_7ceaacf/RUN.md), [`2026-11-23_231207Z_claude-rust_7ceaacf-2`](../../HistoryTest/runs/2026-11-23_231207Z_claude-rust_7ceaacf-2/RUN.md), [`2026-11-23_231211Z_claude-rust_7ceaacf`](../../HistoryTest/runs/2026-11-23_231211Z_claude-rust_7ceaacf/RUN.md), [`2026-11-23_231214Z_claude-rust_7ceaacf`](../../HistoryTest/runs/2026-11-23_231214Z_claude-rust_7ceaacf/RUN.md), [`2026-11-23_231215Z_claude-rust_7ceaacf`](../../HistoryTest/runs/2026-11-23_231215Z_claude-rust_7ceaacf/RUN.md), [`2026-11-23_231215Z_claude-rust_7ceaacf-2`](../../HistoryTest/runs/2026-11-23_231215Z_claude-rust_7ceaacf-2/RUN.md), [`2026-11-23_231218Z_claude-rust_7ceaacf`](../../HistoryTest/runs/2026-11-23_231218Z_claude-rust_7ceaacf/RUN.md) |
| First-run setup at 7ceaacf: Tauri end-to-end test, failed 27 of 30 through the test's port choice (kept as fail, with a note naming the reruns) | [`2026-11-23_231524Z_claude-rust_7ceaacf`](../../HistoryTest/runs/2026-11-23_231524Z_claude-rust_7ceaacf/RUN.md) |
| Scans at 7ceaacf: hidden characters, osv-scanner (only the 6 accepted advisories, none on a bundled gateway package), gitleaks over the branch, the ignore-list check, archive check | [`2026-11-23_232224Z_security-scan_7ceaacf`](../../HistoryTest/runs/2026-11-23_232224Z_security-scan_7ceaacf/RUN.md), [`2026-11-23_232225Z_security-scan_7ceaacf`](../../HistoryTest/runs/2026-11-23_232225Z_security-scan_7ceaacf/RUN.md), [`2026-11-23_232226Z_security-scan_7ceaacf`](../../HistoryTest/runs/2026-11-23_232226Z_security-scan_7ceaacf/RUN.md), [`2026-11-23_232231Z_security-scan_7ceaacf`](../../HistoryTest/runs/2026-11-23_232231Z_security-scan_7ceaacf/RUN.md), [`2026-11-23_232244Z_history-test_7ceaacf`](../../HistoryTest/runs/2026-11-23_232244Z_history-test_7ceaacf/RUN.md) |
| Review fixes at 14fc234: UI unit 118 of 118, build, contrast, UI smoke 149 of 149; Electron type check, unit 126 of 126, build, smoke 23 of 23; Rust rustfmt, clippy, parity 12 of 12, fixtures, app 11 of 11, release build; Tauri end-to-end 30 of 30 twice | [`2026-11-24_033548Z_claude-ui_14fc234`](../../HistoryTest/runs/2026-11-24_033548Z_claude-ui_14fc234/RUN.md), [`2026-11-24_033551Z_claude-ui_14fc234`](../../HistoryTest/runs/2026-11-24_033551Z_claude-ui_14fc234/RUN.md), [`2026-11-24_033552Z_claude-ui_14fc234`](../../HistoryTest/runs/2026-11-24_033552Z_claude-ui_14fc234/RUN.md), [`2026-11-24_033552Z_claude-ui_14fc234-2`](../../HistoryTest/runs/2026-11-24_033552Z_claude-ui_14fc234-2/RUN.md), [`2026-11-24_033644Z_claude-electron_14fc234`](../../HistoryTest/runs/2026-11-24_033644Z_claude-electron_14fc234/RUN.md), [`2026-11-24_033644Z_claude-electron_14fc234-2`](../../HistoryTest/runs/2026-11-24_033644Z_claude-electron_14fc234-2/RUN.md), [`2026-11-24_033650Z_claude-electron_14fc234`](../../HistoryTest/runs/2026-11-24_033650Z_claude-electron_14fc234/RUN.md), [`2026-11-24_033650Z_claude-electron_14fc234-2`](../../HistoryTest/runs/2026-11-24_033650Z_claude-electron_14fc234-2/RUN.md), [`2026-11-24_033658Z_claude-rust_14fc234`](../../HistoryTest/runs/2026-11-24_033658Z_claude-rust_14fc234/RUN.md), [`2026-11-24_033659Z_claude-rust_14fc234`](../../HistoryTest/runs/2026-11-24_033659Z_claude-rust_14fc234/RUN.md), [`2026-11-24_033701Z_claude-rust_14fc234`](../../HistoryTest/runs/2026-11-24_033701Z_claude-rust_14fc234/RUN.md), [`2026-11-24_033702Z_claude-rust_14fc234`](../../HistoryTest/runs/2026-11-24_033702Z_claude-rust_14fc234/RUN.md), [`2026-11-24_033702Z_claude-rust_14fc234-2`](../../HistoryTest/runs/2026-11-24_033702Z_claude-rust_14fc234-2/RUN.md), [`2026-11-24_033704Z_claude-rust_14fc234`](../../HistoryTest/runs/2026-11-24_033704Z_claude-rust_14fc234/RUN.md), [`2026-11-24_033935Z_claude-rust_14fc234`](../../HistoryTest/runs/2026-11-24_033935Z_claude-rust_14fc234/RUN.md), [`2026-11-24_033958Z_claude-rust_14fc234`](../../HistoryTest/runs/2026-11-24_033958Z_claude-rust_14fc234/RUN.md) |
| PR 4c at 2257ac1 (full confirmations, approvals inbox, left-running offer): UI unit 122 of 122, build, contrast, UI smoke 167 of 167; Electron type check, unit 132 of 132, build, smoke 23 of 23; Rust rustfmt, clippy, core 134 of 134, parity 12 of 12, fixtures, app 11 of 11, release build; Tauri end-to-end 30 of 30 twice. Development runs: UI smoke 165 of 167 (test fault in the allow-button check, fixed), then 167 of 167; unlogged runs kept as invalid | [`2026-11-24_041521Z_claude-ui_2257ac1`](../../HistoryTest/runs/2026-11-24_041521Z_claude-ui_2257ac1/RUN.md), [`2026-11-24_041523Z_claude-ui_2257ac1`](../../HistoryTest/runs/2026-11-24_041523Z_claude-ui_2257ac1/RUN.md), [`2026-11-24_041524Z_claude-ui_2257ac1`](../../HistoryTest/runs/2026-11-24_041524Z_claude-ui_2257ac1/RUN.md), [`2026-11-24_041524Z_claude-ui_2257ac1-2`](../../HistoryTest/runs/2026-11-24_041524Z_claude-ui_2257ac1-2/RUN.md), [`2026-11-24_041619Z_claude-electron_2257ac1`](../../HistoryTest/runs/2026-11-24_041619Z_claude-electron_2257ac1/RUN.md), [`2026-11-24_041620Z_claude-electron_2257ac1`](../../HistoryTest/runs/2026-11-24_041620Z_claude-electron_2257ac1/RUN.md), [`2026-11-24_041625Z_claude-electron_2257ac1`](../../HistoryTest/runs/2026-11-24_041625Z_claude-electron_2257ac1/RUN.md), [`2026-11-24_041625Z_claude-electron_2257ac1-2`](../../HistoryTest/runs/2026-11-24_041625Z_claude-electron_2257ac1-2/RUN.md), [`2026-11-24_041634Z_claude-rust_2257ac1`](../../HistoryTest/runs/2026-11-24_041634Z_claude-rust_2257ac1/RUN.md), [`2026-11-24_041634Z_claude-rust_2257ac1-2`](../../HistoryTest/runs/2026-11-24_041634Z_claude-rust_2257ac1-2/RUN.md), [`2026-11-24_041635Z_claude-rust_2257ac1`](../../HistoryTest/runs/2026-11-24_041635Z_claude-rust_2257ac1/RUN.md), [`2026-11-24_041639Z_claude-rust_2257ac1`](../../HistoryTest/runs/2026-11-24_041639Z_claude-rust_2257ac1/RUN.md), [`2026-11-24_041639Z_claude-rust_2257ac1-2`](../../HistoryTest/runs/2026-11-24_041639Z_claude-rust_2257ac1-2/RUN.md), [`2026-11-24_041640Z_claude-rust_2257ac1`](../../HistoryTest/runs/2026-11-24_041640Z_claude-rust_2257ac1/RUN.md), [`2026-11-24_041642Z_claude-rust_2257ac1`](../../HistoryTest/runs/2026-11-24_041642Z_claude-rust_2257ac1/RUN.md), [`2026-11-24_041927Z_claude-rust_2257ac1`](../../HistoryTest/runs/2026-11-24_041927Z_claude-rust_2257ac1/RUN.md), [`2026-11-24_041950Z_claude-rust_2257ac1`](../../HistoryTest/runs/2026-11-24_041950Z_claude-rust_2257ac1/RUN.md), [`2026-11-24_040500Z_claude-rust_7e0b559`](../../HistoryTest/runs/2026-11-24_040500Z_claude-rust_7e0b559/RUN.md), [`2026-11-24_040900Z_claude-ui_7e0b559`](../../HistoryTest/runs/2026-11-24_040900Z_claude-ui_7e0b559/RUN.md), [`2026-11-24_041030Z_claude-ui_7e0b559`](../../HistoryTest/runs/2026-11-24_041030Z_claude-ui_7e0b559/RUN.md) |
| Windows checks of PR 4 on the owner's PC (Windows 11, `--machine pc`): at 0974e6a UI 121 of 122 (1 order skip), Electron 127 of 132 (1 test fault), Rust 2 test faults and clippy dead code, builds, fixtures and verify pass; at 6daaa21 (Windows engine state rule) UI 122 of 122, Electron 129 of 133 (4 POSIX-only skips, junction test passes), Rust 140 of 141 (1 test fault), clippy clean, release build; at 2678caa Rust 141 of 141 and clippy clean. Cloud runs at 6daaa21 and 2678caa pass | [`2026-11-24_051600Z_claude-electron_0974e6a`](../../HistoryTest/runs/2026-11-24_051600Z_claude-electron_0974e6a/RUN.md), [`2026-11-24_051600Z_claude-rust_0974e6a`](../../HistoryTest/runs/2026-11-24_051600Z_claude-rust_0974e6a/RUN.md), [`2026-11-24_051600Z_claude-ui_0974e6a`](../../HistoryTest/runs/2026-11-24_051600Z_claude-ui_0974e6a/RUN.md), [`2026-11-24_051600Z_history-test_0974e6a`](../../HistoryTest/runs/2026-11-24_051600Z_history-test_0974e6a/RUN.md), [`2026-11-24_053352Z_claude-electron_6daaa21`](../../HistoryTest/runs/2026-11-24_053352Z_claude-electron_6daaa21/RUN.md), [`2026-11-24_053357Z_claude-electron_6daaa21`](../../HistoryTest/runs/2026-11-24_053357Z_claude-electron_6daaa21/RUN.md), [`2026-11-24_053358Z_claude-rust_6daaa21`](../../HistoryTest/runs/2026-11-24_053358Z_claude-rust_6daaa21/RUN.md), [`2026-11-24_053359Z_claude-rust_6daaa21`](../../HistoryTest/runs/2026-11-24_053359Z_claude-rust_6daaa21/RUN.md), [`2026-11-24_053402Z_claude-rust_6daaa21`](../../HistoryTest/runs/2026-11-24_053402Z_claude-rust_6daaa21/RUN.md), [`2026-11-24_053600Z_claude-electron_6daaa21`](../../HistoryTest/runs/2026-11-24_053600Z_claude-electron_6daaa21/RUN.md), [`2026-11-24_053600Z_claude-rust_6daaa21`](../../HistoryTest/runs/2026-11-24_053600Z_claude-rust_6daaa21/RUN.md), [`2026-11-24_053600Z_claude-ui_6daaa21`](../../HistoryTest/runs/2026-11-24_053600Z_claude-ui_6daaa21/RUN.md), [`2026-11-24_053600Z_history-test_6daaa21`](../../HistoryTest/runs/2026-11-24_053600Z_history-test_6daaa21/RUN.md), [`2026-11-24_054400Z_claude-rust_2678caa`](../../HistoryTest/runs/2026-11-24_054400Z_claude-rust_2678caa/RUN.md), [`2026-11-24_054420Z_claude-rust_2678caa`](../../HistoryTest/runs/2026-11-24_054420Z_claude-rust_2678caa/RUN.md) |
| Review fixes at 14fc234: Rust core unit tests failed 129 of 130 through a race between two tests (kept as fail, with a note) | [`2026-11-24_033700Z_claude-rust_14fc234`](../../HistoryTest/runs/2026-11-24_033700Z_claude-rust_14fc234/RUN.md) |
| Race fix at 582c3d0 (test code only): rustfmt, clippy, core 130 of 130 three times, parity 12 of 12, app 11 of 11, core suite 40 runs in a row | [`2026-11-24_034619Z_claude-rust_582c3d0`](../../HistoryTest/runs/2026-11-24_034619Z_claude-rust_582c3d0/RUN.md), [`2026-11-24_034620Z_claude-rust_582c3d0`](../../HistoryTest/runs/2026-11-24_034620Z_claude-rust_582c3d0/RUN.md), [`2026-11-24_034620Z_claude-rust_582c3d0-2`](../../HistoryTest/runs/2026-11-24_034620Z_claude-rust_582c3d0-2/RUN.md), [`2026-11-24_034624Z_claude-rust_582c3d0`](../../HistoryTest/runs/2026-11-24_034624Z_claude-rust_582c3d0/RUN.md), [`2026-11-24_034627Z_claude-rust_582c3d0`](../../HistoryTest/runs/2026-11-24_034627Z_claude-rust_582c3d0/RUN.md), [`2026-11-24_034631Z_claude-rust_582c3d0`](../../HistoryTest/runs/2026-11-24_034631Z_claude-rust_582c3d0/RUN.md), [`2026-11-24_034633Z_claude-rust_582c3d0`](../../HistoryTest/runs/2026-11-24_034633Z_claude-rust_582c3d0/RUN.md), [`2026-11-24_034654Z_claude-rust_582c3d0`](../../HistoryTest/runs/2026-11-24_034654Z_claude-rust_582c3d0/RUN.md) |
| First-run setup development runs on uncommitted code (failures kept as fail; runs without kept output as invalid) | [`2026-11-23_221416Z_claude-electron_9e3fbe2`](../../HistoryTest/runs/2026-11-23_221416Z_claude-electron_9e3fbe2/RUN.md), [`2026-11-23_222125Z_claude-electron_9e3fbe2`](../../HistoryTest/runs/2026-11-23_222125Z_claude-electron_9e3fbe2/RUN.md), [`2026-11-23_224406Z_claude-ui_9e3fbe2`](../../HistoryTest/runs/2026-11-23_224406Z_claude-ui_9e3fbe2/RUN.md), [`2026-11-23_224608Z_claude-ui_9e3fbe2`](../../HistoryTest/runs/2026-11-23_224608Z_claude-ui_9e3fbe2/RUN.md), [`2026-11-23_225003Z_claude-electron_9e3fbe2`](../../HistoryTest/runs/2026-11-23_225003Z_claude-electron_9e3fbe2/RUN.md), [`2026-11-23_225520Z_claude-rust_9e3fbe2`](../../HistoryTest/runs/2026-11-23_225520Z_claude-rust_9e3fbe2/RUN.md), [`2026-11-23_225654Z_claude-rust_9e3fbe2`](../../HistoryTest/runs/2026-11-23_225654Z_claude-rust_9e3fbe2/RUN.md), [`2026-11-24_030500Z_claude-rust_7ceaacf`](../../HistoryTest/runs/2026-11-24_030500Z_claude-rust_7ceaacf/RUN.md), [`2026-11-24_032130Z_claude-rust_7ceaacf`](../../HistoryTest/runs/2026-11-24_032130Z_claude-rust_7ceaacf/RUN.md), [`2026-11-24_032603Z_claude-rust_7ceaacf`](../../HistoryTest/runs/2026-11-24_032603Z_claude-rust_7ceaacf/RUN.md), [`2026-11-24_032846Z_claude-rust_7ceaacf`](../../HistoryTest/runs/2026-11-24_032846Z_claude-rust_7ceaacf/RUN.md), [`2026-11-24_034132Z_claude-rust_14fc234`](../../HistoryTest/runs/2026-11-24_034132Z_claude-rust_14fc234/RUN.md), [`2026-11-24_034235Z_claude-rust_14fc234`](../../HistoryTest/runs/2026-11-24_034235Z_claude-rust_14fc234/RUN.md) |
| Scans at the records commit before the push: hidden characters, gitleaks over the branch, the ignore-list check, archive check | the four security-scan and history-test runs named after the records commit of PR 4b in [`HistoryTest/INDEX.csv`](../../HistoryTest/INDEX.csv) |

## Screenshots

All ten desktop views (`site/screenshots/nexus_desktop_01_home.png` … `nexus_desktop_10_first_run.png`, mirrored under `docs/screenshots/`) are real `1440×900` captures of the live `claude-rust` Tauri 2 window running against supervised `nexus-proxy` and `nexus-runtime` services on loopback with `mockUpstream: false`. Legacy Studio and Electron captures remain in `docs/features/desktop-app.md`.
