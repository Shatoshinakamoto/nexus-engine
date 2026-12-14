# NEXUS Desktop redesign plan: `claude-electron/` and `claude-rust/`

**Status:** proposal for review, fourth pass (2026-11-23). The second pass (sections 2.3, 5.1–5.3, 7 rows P15–P36,
8 ideas 16–34, 9.1, 11.1 and 13), the third pass (sections 2.4, 4.2–4.5, 5.4, 7 rows P37–P44, 8 ideas 35–44,
9.2, 10.1–10.2 and 12.1) and the fourth pass (sections 2.5, 4.6–4.9, 5.5–5.7, 7 rows P45–P52, 8 ideas 45–60,
9.3–9.5, 10.3–10.6, and corrections to 4.2, 11 and 12.1) were added at the owner's request to go deeper before
building. Section 11.2 (one universal app once the current work is finished) was added at the owner's request on
2026-11-23, while PR 4 was being built. Nothing in `desktop/`, `packages/nexus-desktop/` or the crates is changed by this plan; the new apps live in
new top-level folders and talk to the existing services over their HTTP APIs.

**Current state (2026-11-24):** NEXUS Desktop (`claude-ui/` and `claude-rust/`) is now the default desktop app. At the
owner's request the older apps named in this plan moved into `deprecated/` on 2026-11-24: `desktop/electron/` is now
`deprecated/desktop-electron/`, `desktop/rust/` is now `deprecated/desktop-rust/`, `desktop/README.md` is now
`deprecated/desktop-shells-README.md`, and `packages/nexus-desktop/` is now `deprecated/nexus-desktop/`. They get no
new features and are not shipped, but their tests still run in CI. The plan text below keeps the old paths as they
were when it was written; see [`deprecated/README.md`](../../deprecated/README.md) for the table and
[`docs/features/claude-desktop.md`](../features/claude-desktop.md) for the current app.

**Requested by:** the project owner, in the NexusEngine project thread "Rebuild desktop apps as claude-electron and
claude-rust".

---

## 1. Summary

Two new desktop apps, built from scratch beside the current ones:

| Folder | Shell | Backend | Why it exists |
|---|---|---|---|
| `claude-electron/` | Electron (latest stable) | Node main process | Ships everywhere today, no OS webview dependency |
| `claude-rust/` | Tauri 2 | Rust core (supervisor, scanner, config, keychain) | ~10x smaller download, Rust backend that can link the NEXUS crates directly later |

Both apps show the **same redesigned interface**, built once in React + TypeScript, and differ only in the thin
"bridge" layer that reaches the operating system. The redesign replaces the current tab-per-feature layout (one
2,800-line `app.js`, one 1,900-line `App.tsx`, three shells drifting apart) with a task-centred sidebar, a command
palette, a real streaming chat, an approvals inbox, and a single place that starts and watches every NEXUS service.

The two variants are a starting point, not the end state: once PRs 1–5 and the pull request are finished, they are
planned to become **one universal NEXUS Desktop** on the Tauri shell and the Rust core, with the Electron build kept
only where a system fails the checks in section 11.2.

---

## 2. What I studied and what I found

### 2.1 Current NEXUS desktop surfaces (kept as they are)

> Since 2026-11-24 these surfaces are in `deprecated/` (`deprecated/desktop-electron`, `deprecated/desktop-rust`,
> `deprecated/nexus-desktop`). The table below describes them as they were when the plan was written.

| Surface | Stack | Strengths worth keeping | Problems the redesign fixes |
|---|---|---|---|
| `desktop/electron` | Electron 33, vanilla JS, 84 node tests | Sandboxed renderer, allow-listed IPC (`ipc-guard.js`), loopback-only proxy client, bounded payloads, supervisor with restart backoff, model scanner, catalog with egress allow-list, swarm graph with cycle rejection | Electron 33 is end of life; 2,831-line single `app.js`; no build step, no types; Simple/Advanced split duplicates every card; Chat is not streamed; no keychain; no update path |
| `desktop/rust` | Tauri 2, React 18, 12 Rust tests | Same contract in Rust (`ProxyProcess`, `graph.rs`, `catalog.rs`), strict CSP | Frontend never built in CI (no lockfile), one 1,930-line `App.tsx`, only the proxy is supervised |
| `packages/nexus-desktop` | Node HTTP server + static UI on `:11438` | Hardware detection, MCP registry, quorums, governor, sweep peers, format verifier, wiki | It is a web server, not a desktop shell; a third, separate UI and API |

The services the apps drive:

- `nexus-proxy` on `127.0.0.1:11435`: Ollama + OpenAI compatible chat with ToolCard routing, Airlock, packer,
  memories, failures, artifacts, workflows, config (`/nexus/*`, `/api/*`, `/v1/*`). Responses carry
  `x-nexus-original-tokens`, `x-nexus-packed-tokens`, `x-nexus-tokens-saved`, `x-nexus-prefix-hash`,
  `x-nexus-execution-mode`.
- `nexus-runtime` on `127.0.0.1:11436`: `.nexus`/`.nxm` runtime, governor, safeguards, quorums, sweeps, state
  commits/fork/merge, tune-for-device (`/v1/nexus/*`).
- `packages/mcp-gateway`: MCP host pool, ToolCard compiler, write/destructive tool gates.
- Ollama on `127.0.0.1:11434` (detected, never managed unless the person asks).

### 2.2 The other repositories (read only)

| Repo | What is there | What to bring in |
|---|---|---|
| **TandemForge** (Tauri 2 + React + Rust crates) | Command palette, Approvals page, Inbox/notification bell, Getting Started, shortcuts dialog, help dialog, appearance panel and generated theme tokens with WCAG AA contrast audit, error boundary, debug log that leaves out code, settings export/import, model scorecards that check real tool-use support, Auto Pilot missions with acceptance checks, diff-first patches with undo, per-project isolation, i18n check script, `axe-core` a11y tests | Command palette, unified Approvals inbox, notification bell, onboarding, shortcuts, redacted diagnostics, settings transfer, model scorecards, theme token generator + contrast audit, a11y test in CI, error boundary |
| **P2P-AI-IDE** (Tauri 2 + React + Monaco + Rust core) | Agent that only *proposes* edits, side-by-side diff review, run-approval cards, sandboxed runs (OS sandbox / Docker / Podman), gateway keys in the OS keychain, signed public gateway list, source control, `HistoryTest/` recorder | Approval cards for every tool that writes or runs, keychain storage for API keys and gateway tokens, signed-list verification for registries, diff review for any file a tool wants to write, `HistoryTest` recorder |
| **P2P-AI** (desktop app, gateways, nodes, web) | Node / Gateway / Both roles, join files, key and certificate generation, Activity page (everything a remote asked of this machine), Connectivity, Containers, Security, hover hints on every setting, light/dark/system theme | Activity feed, hover hint on every setting, light/dark/system theme, P2P peers view that reuses the runtime's sweep-peer API, connectivity check page |
| **P2P-AI-Private** (master gateway, registry) | Signed registry, key custody notes | Only the idea: registry entries the app trusts must be signed; no code is copied from a private repo |

No code is copied verbatim from the other repos; patterns are re-implemented here so licences and history stay clean.

### 2.3 Second pass: what else the other repos and NEXUS's own docs teach

| Source | Finding | What the new apps do about it |
|---|---|---|
| TandemForge `docs/ui-redesign-plan.md` | "Distinguish implemented, unavailable, degraded, simulated, and planned functionality"; removed fake metrics and "All systems operational"; every async page needs loading, empty, error, retry and stale states | Every feature carries an honest **capability state** badge; no number without a live source; a shared `AsyncView` wrapper gives every page the five states |
| TandemForge trust invariants | "Approval must bind to an immutable action digest and expire"; "the UI is not the policy enforcement boundary" | Approvals are created **in the shell**, keyed by the SHA-256 of the canonical request, valid once, for 120 s; the renderer can only answer an approval the shell created |
| TandemForge local API exposure | Host/Origin checks against DNS rebinding | The new apps open **no local HTTP server** at all (unlike Studio on `:11438`); everything goes through IPC, which removes that attack surface |
| P2P-AI desktop R2 pages | Live log **Follow** masked in the backend, newest 4,000 lines, stops after 30 min; "Why this node?" dry-run explainer; "Check a change" validates settings with the service's own rules before saving; every setting from one `options.json` | Log follow with backend masking and caps; **"Why these tools?"** route explainer; **dry-run validation** before any settings save; a **settings registry** so a new option appears in the UI without UI code |
| P2P-AI `docs/features/nexus-engine-integration-design.md` (ADR-033, accepted 2026-11-23) | P2P-AI nodes will offer NEXUS models with backend `nexus-proxy` / `nexus-runtime`; mcp-gateway's default port `11436` clashes with the runtime; the runtime failed 77 of 156 real-mode checks on 2026-11-21 and is "not ready for strangers' work"; a tool-share connector is planned for desktop apps | The desktop moves the gateway to `11437` itself; labels the runtime **Experimental** with a link to the latest validation report; adds a **P2P-AI** page that shows how to point a P2P-AI node at this machine's proxy, and reserves a slot for the tool-share connector once the gateway side exists |
| P2P-AI-IDE agent tools (I3) and runs (I5) | Agent reads and searches, only *proposes* edits; changes wait under "Changes to review" with side-by-side diff; runs need an Allow card and a sandbox | Chat gets an optional **Workspace** (a folder you attach): read/search tools on by default, edits always proposals with diff review, runs off until a sandbox exists |
| P2P-AI-IDE gateways | Gateway keys in the OS keychain, signed public gateway list | **Connections** page: add a P2P-AI gateway or another OpenAI-compatible endpoint as an extra model provider, key in the keychain, signed list for public gateways |
| NEXUS `docs/track2/desktop-studio-nextgen-capabilities-brainstorm.md` | Wanted: packer X-ray, SQLite diagnostics and prune, presets, hardware preflight, secret-scrubbed reports, policy and redactor tester, offline wiki with simple and in-depth views, API playground, first-run checklist, accessible toasts | All of these are in section 7 below, scoped to what the services actually expose today |
| NEXUS `Brainstormed.md` evidence labels | *existing / prototype / proposed / research target*; "a toy result or a static plan alone is never a full-model result" | The same four labels appear in the UI next to runtime features, so the desktop never presents a research target as a working feature |

### 2.4 Third pass: facts in this repo that change the design

| Fact (checked in source) | Consequence |
|---|---|
| `nexus-proxy` keeps its SQLite file at `--db-path ./nexus_state.db`, relative to the working directory | The supervisor always passes `--db-path <app data>/nexus_state.db` and starts services with the app data folder as working directory, so state never lands in a random folder |
| `nexus-runtime serve` reads models from `--models-dir ./models` | The supervisor passes the models folder chosen in Settings |
| `/health` on the proxy returns only `{status, service}`; the runtime adds `models_loaded`, `models_available`, `simd`; both binaries accept `--version` | Versions come from running `<binary> --version` once per start (no shell); backend idea 12 removes the extra call later |
| The proxy does not forward `/api/pull` | Model downloads go to local Ollama's `/api/pull` on loopback, behind an approval, with streamed progress |
| `registry/mcp-toolkits.json` lists 20 toolkits with `command`, `args`, `env_keys`, `default_side_effect_level` and per-tool levels | **One-click "Add toolkit"** writes a gateway server entry, its allowed tools and their risk levels; `env_keys` become keychain references; `npx -y` / `uvx` entries get a warning that they download code at run time, with a pinned-version suggestion |
| `nexus-ollama` has `list`, `inspect`, `compile`, `synth`; the runtime exposes `/nexus/models/{list,inspect,convert}` | Conversion is a supervised **job** with progress and a cancel button, never a blocking call |
| `benchmarks/baseline-runner` measures token savings on fixed workloads | A **Benchmarks** tab under Tools runs it (approval, bounded time) and keeps results next to the live savings, so claims are reproducible |
| `docker-compose.yml` publishes the proxy on `127.0.0.1:11435` | A proxy started by Docker shows as **External** (running, not managed); Start is disabled rather than failing on a busy port |
| `desktop/electron` keeps a swarm graph in `swarm-graph.json` that no service reads | Not ported (section 13); the Runtime view shows the runtime's real distributed endpoints instead |

### 2.5 Fourth pass: facts that correct or sharpen the design

| Fact (checked in source or against a running proxy, 2026-11-23) | Consequence |
|---|---|
| The old Electron app is named `nexus-desktop` in its `package.json`, so in development its data folder is `~/.config/nexus-desktop/`, the folder section 4.2 had chosen | **Corrected:** each new app uses its own folder named after its bundle id (section 4.2), so nothing is shared with the old app by accident |
| The Studio Tauri wrapper (`packages/nexus-desktop/src-tauri`) already uses the identifier `dev.nexusengine.desktop`; the old Electron and Tauri apps both use `dev.nexusengine.commandcenter` | **Corrected:** the new ids are `dev.nexusengine.claude-electron` and `dev.nexusengine.claude-rust` (section 12.1) |
| Studio keeps settings in `~/.nexus-studio/studio-settings.json` (proxy/runtime/Ollama URLs, models folder, database path, theme, budgets, 40+ tuning keys) | A first-run **Import from NEXUS Studio** maps the safe subset (section 5.6); security-relevant switches such as `allowWriteTools` are never imported |
| The proxy's live tuning (`POST /nexus/config`: token budget 64–32,768, Airlock threshold 50–8,192, top-k tools 1–50, working memory 100–4,096 words, recall budget 32–8,192, cache threshold 0.50–1.00, cache TTL ≤ 24 h, system override ≤ 16,384 chars, model mode and quality tier enums) lives **in memory only** and resets on restart | The desktop keeps the person's tuning in its own config, validates it with the proxy's exact ranges, and re-applies it after every proxy start (idea 45); backend idea 57 makes the proxy persist it |
| Built-in filesystem tools in the proxy read only inside `NEXUS_FS_ROOT`, an environment variable for the whole process | Attaching a chat Workspace (P22) means restarting the proxy with that root, behind an approval; backend idea 58 adds a per-session root so no restart is needed |
| The proxy calls `axum::serve` without a graceful-shutdown hook, so `SIGTERM` ends it at once; on Windows every stop is a hard stop | The supervisor still sends `SIGTERM` first, and relies on SQLite's atomic transactions for safety; backend idea 59 adds graceful shutdown |
| `packages/mcp-gateway` is a Node program (`@modelcontextprotocol/sdk`, `ajv`, `re2-wasm`, `zod`) that stores state with the built-in `node:sqlite`, has no build output in the repo and reads `NEXUS_MCP_GATEWAY_PORT` (default `11436`) | The gateway is bundled to one file at build time; Electron runs it with `utilityProcess`, Tauri with a detected Node.js 22.13 or newer, and both pass port `11437` (section 4.9) |
| Service binaries report `nexus-proxy 0.1.0` and `nexus-runtime 0.1.0` from `--version`; all crates and the gateway are `0.1.0` | A compatibility table accepts `0.1.x` and warns on anything else (section 10.3) |
| A person installing a release will not have `target/release` | Installers **bundle** `nexus-proxy` and `nexus-runtime` built in the same CI run for the same platform, with their SHA-256 recorded; a binary path chosen in Settings still wins (section 5.5) |
| Electron's `safeStorage` on Linux silently falls back to a fixed built-in password (`basic_text` backend) when no keyring is running | The Electron app checks `safeStorage.getSelectedStorageBackend()` and treats `basic_text` as "Keys unavailable" instead of storing secrets weakly (section 9.3) |
| A renderer that can change a service's `binary` or `args`, or an MCP server's `command`, can run any program at the next start | Those fields become **sensitive config**: the shell shows the new command line in a native approval dialog before saving (section 4.6) |

---

## 3. Design goals

1. **Calm by default, deep on demand.** One layout. Advanced detail sits in expandable panels and inspector drawers
   instead of a global Simple/Advanced switch that hides half the cards.
2. **Everything the engine does is visible.** Token savings, routed tools, Airlock captures and failures appear
   inline where they happen (in the chat), not only on a statistics tab.
3. **Nothing risky without consent.** Write and destructive tools, model downloads, service restarts and outbound
   network calls go through one approval model with a visible audit trail.
4. **Fast.** First paint under 500 ms on a mid-range laptop, idle memory well below the current Electron app, no
   polling faster than needed (events where possible).
5. **Honest status.** Every number on screen comes from a live endpoint or says "not available". No fabricated
   metrics, no capability counts.
6. **Accessible.** WCAG 2.2 AA contrast in both themes, full keyboard use, visible focus, reduced-motion support.

---

## 4. Architecture

```mermaid
flowchart LR
  subgraph UI["Shared UI (React + TS, built once)"]
    V[Views] --> S[State store] --> B{{Bridge interface}}
  end
  B -- "contextBridge / ipcRenderer.invoke" --> EM[claude-electron main.ts]
  B -- "tauri invoke" --> RC[claude-rust Rust core]
  EM --> SUP1[Service supervisor]
  RC --> SUP2[Service supervisor]
  SUP1 & SUP2 --> P[nexus-proxy :11435]
  SUP1 & SUP2 --> R[nexus-runtime :11436]
  SUP1 & SUP2 --> G[mcp-gateway]
  SUP1 & SUP2 -. detect only .-> O[Ollama :11434]
```

- **Bridge interface** (`Bridge` in TypeScript, `claude-ui/src/bridge/types.ts`): `app.*`, `services.*`,
  `proxy.call`, `runtime.call`, `chat.start`/`chat.cancel` (streamed back as events), `models.scan`/`models.pull`,
  `catalog.search`, `config.*`, `secrets.*` (write-only), `audit.*`, `vault.*`, `events.on`; limits and error codes in
  section 4.6. There is no renderer method for approvals: the shell raises them itself (fourth-pass sync with the
  code). Each shell implements it; the UI never touches Node or Tauri directly. A `MockBridge` drives the browser preview, screenshots and UI
  tests.
- **Streaming chat**: the shell opens the NDJSON/SSE stream and forwards chunks as events with a request id, so the
  renderer never gets a raw socket and cancellation is one call.
- **One supervisor for all services**: start/stop/restart, health polling with backoff, port conflict detection,
  per-service log ring buffers, graceful `SIGTERM` then kill, crash loop guard.
- **Config**: one versioned JSON file in the OS app-data folder, validated against a schema on every load and write;
  secrets never go in it (OS keychain instead).

### 4.1 Where the shared UI lives

**Decided 2026-11-23 by the owner: `claude-ui/`.** The options that were considered:


Recommended: a third small folder `claude-ui/` that both apps build from, so the two apps cannot drift (the main
problem with the current three shells). The alternative that keeps strictly two folders is to put the UI inside
`claude-electron/ui/` and have `claude-rust` build it from there; it works, but makes `claude-rust` depend on the
Electron folder. Third option: two fully independent copies, which is the drift problem again.

### 4.2 Files on disk

Corrected in the fourth pass: the folder `nexus-desktop` is already the old Electron app's development data folder, so
each new app uses a folder named after its own bundle id (`<id>` below is `dev.nexusengine.claude-electron` or
`dev.nexusengine.claude-rust`). The two variants never share a data folder; the first-run wizard offers to import from
the other one instead, which avoids two apps appending to one hash-chained audit log at the same time.

| Item | Linux | macOS | Windows | Notes |
|---|---|---|---|---|
| App data root | `~/.config/<id>/` | `~/Library/Application Support/<id>/` | `%APPDATA%\<id>\` | Created with owner-only permissions (`0700` / user ACL) |
| Config | `<root>/claude-desktop.json` | same | same | Schema-validated, written atomically (temp file + rename) |
| Audit log | `<root>/audit.jsonl` | same | same | Append-only, hash-chained, rotated at 5 MB, keeps 5 files |
| Conversations | `<root>/conversations/*.json.enc` | same | same | AES-256-GCM, key in the OS keychain; off switch keeps nothing |
| Service state | `<root>/services/nexus_state.db` | same | same | Passed to the proxy with `--db-path` |
| Logs | `<root>/logs/<service>.log` | same | same | Redacted on write, rotated, 7 days |
| Keychain | Secret Service | Keychain | Credential Manager | Service name `<id>`; values never leave the shell |
| Running services | `<root>/services/pids.json` | same | same | PID, start time and executable path of each child, for orphan checks (section 4.8) |
| Config history | `<root>/config-history/` | same | same | Last 10 saved configs (idea 35) |

### 4.3 Streaming chat and approvals

```mermaid
sequenceDiagram
  participant UI as Renderer
  participant SH as Shell (main / Rust)
  participant P as nexus-proxy
  UI->>SH: chat.start({model, messages})
  SH->>P: POST /api/chat (stream: true)
  P-->>SH: headers x-nexus-*
  SH-->>UI: event meta (filtered headers)
  loop NDJSON lines
    P-->>SH: {message.content}
    SH-->>UI: event delta
  end
  P-->>SH: {done: true, eval_count...}
  SH-->>UI: event done (stats)
  Note over UI,SH: Sensitive action
  UI->>SH: proxy.call("toolsExecute", body)
  SH->>SH: digest = SHA-256(action + canonical body)
  SH->>UI: native dialog (title, target, risk)
  alt allowed within 120 s
    SH->>P: POST /nexus/tools/execute
    SH->>SH: audit append(allowed, digest)
  else declined / expired
    SH->>SH: audit append(declined, digest)
    SH-->>UI: {ok:false, declined:true}
  end
```

### 4.4 Service supervisor states

```mermaid
stateDiagram-v2
  [*] --> stopped
  stopped --> starting: start
  starting --> running: health ok
  starting --> crashed: exit / timeout 20 s
  running --> unhealthy: 3 failed probes
  unhealthy --> running: probe ok
  unhealthy --> crashed: exit
  crashed --> starting: auto restart (1 s, 2 s, 4 s … max 30 s, 5 tries / 10 min)
  crashed --> stopped: crash-loop guard tripped
  running --> stopped: stop (SIGTERM, 5 s, then kill)
  stopped --> external: port already answers /health
  external --> stopped: port frees
```

### 4.5 Performance budgets

| Budget | Target | How it is checked |
|---|---|---|
| First paint after launch | < 500 ms (Tauri), < 900 ms (Electron) | Playwright timing in UI smoke |
| Renderer bundle | < 400 KB gzip | Build step fails above it |
| Idle memory (UI only) | < 150 MB Tauri, < 250 MB Electron | Resource monitor during smoke |
| Health polling | 2 s while a view shows it, 10 s in background, paused when minimised | Unit test on the scheduler |
| Chat streaming | Each delta painted within one frame; no re-render of older messages | React profiler check in smoke |
| Log window | Last 4,000 lines per service, virtualised list | Unit test |

### 4.6 Bridge contract: limits, approvals and error codes (fourth pass)

The shell checks every call against this table before doing anything; the renderer's own checks are only for quick
feedback. Anything over a limit fails with `E_TOO_LARGE` and nothing is sent on.

| Method | Request limits | Response and run limits | Shell approval |
|---|---|---|---|
| `app.info`, `services.list`, `secrets.list`, `audit.verify` | No payload | Names and states only; never secret values | No |
| `app.openExternal` | `https:` only, ≤ 2,048 chars, host on the allow-list | 5 per minute | No (allow-listed hosts only; others refused) |
| `app.diagnostics` | No payload | ≤ 2 MiB, redacted in the shell | No |
| `services.start/stop/restart` | `id` from the enum | One action per service at a time (`E_BUSY`) | No for a click; the tray asks first |
| `services.logs` | `limit` ≤ 4,000 | Lines already redacted | No |
| `proxy.call`, `runtime.call` | `action` from the allow-list; body ≤ 256 KiB JSON, depth ≤ 32 | Reply ≤ 8 MiB; 30 s timeout (tool and workflow runs 120 s) | For the sensitive actions in `types.ts` |
| `chat.start` | ≤ 500 messages, each ≤ 100,000 chars, ≤ 2 MiB in all; model name pattern | Stream ≤ 16 MiB; 120 s without a byte ends it; 4 streams at once | No |
| `chat.cancel` | Stream id pattern | — | No |
| `models.scan` | ≤ 16 absolute roots, each ≤ 4,096 chars | Depth 6, 20,000 entries, 10 s; symlinks not followed out of a root | No |
| `models.pull` | Name matches `OLLAMA_PULL_REF` | 2 pulls at once; free-disk check first | **Yes** |
| `catalog.search` | Source enum, query ≤ 200 chars | ≤ 2 MiB, 10 s, no redirects; refused under privacy lock (`E_PRIVACY_LOCK`) | No |
| `config.set` | Whole config ≤ 64 KiB, `validateConfig` | Atomic write, keeps history | **Yes when** a service `binary`/`args`/`env`, an MCP server `command`/`args`/`env`/`url`, or the tool policies change; the dialog shows the old and new command line |
| `config.reset`, `config.importJson` | Import ≤ 64 KiB | Secrets never exported | **Yes** (an import can change what runs) |
| `secrets.set` | Name `^[A-Za-z0-9_.-]{1,64}$`, value ≤ 16 KiB | Write-only, no echo | No |
| `secrets.remove` | Name | — | **Yes** |
| `audit.list` | `limit` ≤ 1,000 | — | No |
| `vault.read`, `vault.write` | Name in `VAULT_NAMES`; value ≤ 8 MiB serialised | Writes debounced | No |

Failures carry a stable `code` next to the plain-English `error`, so every view can show one next step:

| Code | Meaning | What the UI offers |
|---|---|---|
| `E_BAD_REQUEST` | Input failed validation | Highlights the field |
| `E_NOT_ALLOWED` | Method or action is not on the allow-list | Nothing to retry; logged |
| `E_DECLINED` | The person declined, or the approval expired after 120 s | "Cancelled" toast, no error styling |
| `E_UNAVAILABLE` | The service is not running or not installed | "Start the proxy" / "Set up" |
| `E_BUSY` | Port in use, or the service is already changing state | "Port doctor" (idea 37) |
| `E_TIMEOUT` | No answer in time | Retry |
| `E_TOO_LARGE` | Over a limit in the table above | Says which limit |
| `E_UPSTREAM` | The service answered with an error (status kept) | Shows the service's message |
| `E_KEYCHAIN` | Keychain locked, missing, or only a weak fallback is available | "Unlock or install a keyring" |
| `E_VAULT` | Stored data could not be decrypted | "Restore from backup" or start fresh; never shows ciphertext |
| `E_PRIVACY_LOCK` | Blocked by the privacy lock | "Turn off privacy lock" |
| `E_INTERNAL` | Anything else | Generic text; detail only in the redacted log |

### 4.7 Stored data (fourth pass)

| Store | Shape | Limits and rules |
|---|---|---|
| `claude-desktop.json` | `{version: 1, services, mockUpstream, modelRoots, appearance, chat, privacy, shortcuts, mcp, tuning}` | A file with a newer `version` opens **read only** with a warning and is never overwritten, so a downgrade cannot destroy settings; migrations are pure functions `vN → vN+1` tested with fixtures |
| Vault envelope (every `*.enc` file) | `{v: 1, alg: "A256GCM", iv, ct}` | Random 96-bit IV per write; the vault name and schema version are bound as additional authenticated data, so a file copied into another slot fails to open; key is 32 CSPRNG bytes held in the keychain |
| Conversations | `{schema: 1, items: Conversation[]}`; `Conversation {id, title, model, sessionId, pinned, createdAt, updatedAt, system?, turns[]}`; `Turn {id, role, content, ts, status, receipt?, stats?, error?}` | 500 conversations, 2,000 turns each; at the 8 MiB slot cap the oldest unpinned conversation is dropped with a notice. One slot in PR 1; one file per conversation when search arrives (idea 20) |
| Ledger | `{schema: 1, days: [{day, saved, original, packed, requests}]}` | 30 days; counts only, never content |
| Workflows, prompts | `{schema: 1, items: [...]}` | 200 items each |
| Audit log | One JSON object per line, `prev` is the SHA-256 of the previous line | Rotation starts the new file with the last digest of the old one, so the chain continues across files |

### 4.8 Process lifetime (fourth pass)

Services must never outlive the app by accident, and the app must never kill a process it did not start.

| Platform | How children are tied to the app | If the app itself crashes |
|---|---|---|
| Linux (Rust) | `process_group(0)` so stop signals the whole group; `PR_SET_PDEATHSIG(SIGTERM)` set in `pre_exec`, from one long-lived supervisor thread (the signal fires when the *spawning thread* exits) | Children get `SIGTERM` from the kernel |
| macOS (Rust), Linux and macOS (Electron) | Own process group (`process_group(0)` / `detached: true`), group signal on stop | Next launch runs the orphan check below |
| Windows (Rust) | Job Object with `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`, the pattern in TandemForge `backend.rs` | Windows ends the job's processes when the app's handle closes |
| Windows (Electron) | `windowsHide: true`; Node has no Job Object API | Next launch runs the orphan check below |

**Orphan check.** `pids.json` records each child's PID, start time and executable path. At launch, a service that still
answers on its port is matched against that record (PID alive, same start time, same executable); only a full match is
offered as "Left running from last session: Stop / Keep". Anything else is shown as External and left alone, because a
reused PID could belong to another program (CWE-283).

**Single instance.** A second launch focuses the existing window and forwards a deep link if it carried one (Electron
`requestSingleInstanceLock`; Tauri `tauri-plugin-single-instance` with its `deep-link` feature, as in TandemForge).

### 4.9 Running the MCP gateway (fourth pass)

The gateway is a Node program, so each shell runs it differently, from the same single-file bundle built with
`esbuild` from `packages/mcp-gateway` (its dependencies are pure JavaScript or WebAssembly, so no native rebuild).

| Shell | How it runs | Why |
|---|---|---|
| Electron | `utilityProcess.fork(gateway.js)` from inside the signed app | Works with the `RunAsNode` fuse turned off; no separate Node.js needed. The smoke test checks that `node:sqlite` loads there; if it does not, the Electron app falls back to the Tauri rule |
| Tauri | System `node` found on `PATH` (absolute path resolved, version 22.13 or newer for `node:sqlite` without a flag) | Without it the gateway card shows **Unavailable: needs Node.js 22.13+** with a download link; a Node single-executable build can replace this at release time |

Both pass `NEXUS_MCP_GATEWAY_PORT=11437`, `NEXUS_MCP_GATEWAY_HOST=127.0.0.1`, a fresh 32-byte token (never written
to disk), `NEXUS_DB_PATH` inside the app data folder, and the server list, allowed tools and policies from the
validated config, with `${secret:NAME}` references resolved from the keychain only at spawn time.

---

## 5. Information architecture

Left sidebar (collapsible to icons), top bar with service status pills, search/command palette (`Ctrl/Cmd+K`), and a
right-hand inspector drawer that any view can open.

| Section | What is on it | Main endpoints |
|---|---|---|
| **Home** | Service cards (proxy, runtime, gateway, Ollama) with start/stop, tokens saved today, recent activity, quick actions, first-run checklist | `/health`, `/nexus/state/summary`, runtime `/health` |
| **Chat** | Conversations list, streaming replies, model picker, stop button, per-turn "context receipt" (original vs packed tokens, tools routed, Airlock captures), markdown rendered safely, copy/export | `/api/chat` stream, `/v1/chat/completions`, `x-nexus-*` headers |
| **Models** | Local library (scanned folders), installed Ollama models, running models, catalog search (Ollama, Hugging Face), pull plan, inspect, convert to `.nexus`/`.nxm`, format verifier | `/api/tags`, `/api/ps`, `/nexus/models/*`, runtime `/v1/nexus/format/verify` |
| **Tools** | Registered MCP tools, route playground ("which tools would this prompt get"), toolkit registry browser, run a tool with a form generated from its schema | `/nexus/tools*` |
| **Workflows** | Step builder, run, run history | `/nexus/workflows/execute` |
| **Memory** | Memories (add/edit/delete), failure memory, Airlock artifacts with query, task graph, state prune | `/nexus/memories*`, `/nexus/failures*`, `/nexus/artifacts`, `/nexus/airlock/query`, `/nexus/graph` |
| **Runtime** | Fourth Mode runtime: device tuner, governor, safeguards toggles, quorums, P2P sweep peers, state commits (diff/fork/merge/revert) | runtime `/v1/nexus/*` |
| **Activity** | Approvals inbox (pending), audit log of every approved/declined action, service events | local |
| **Settings** | Services (paths, ports, auto-start), connections, API keys (keychain), appearance, privacy, updates, diagnostics bundle, import/export settings | local + `/nexus/config` |
| **Connections** (second pass) | Extra model providers: P2P-AI gateways, other OpenAI-compatible endpoints; P2P-AI node helper | keychain + provider `/v1/models` |
| **Help** (second pass) | Offline docs from this repo's `docs/` bundled at build time, simple/in-depth toggle per topic, API reference with copyable curl | bundled |

### 5.1 Key screens (wireframes)

```
┌ Sidebar ─────┬ Top bar: page title · [search ⌘K] · ● Proxy ● Runtime ○ Gateway ● Ollama · ⚠ Approvals 2 ┐
│ ◆ NEXUS      │                                                                                        │
│ Home         │  Home                                                                                  │
│ Chat         │  ┌ Proxy ──────┐ ┌ Runtime ────┐ ┌ MCP Gateway ┐ ┌ Ollama ─────┐                     │
│ Models       │  │● Running    │ │◌ Stopped    │ │○ Disabled   │ │● Detected   │                     │
│ Tools        │  │:11435 v0.1  │ │:11436 Exp.  │ │:11437       │ │:11434 4 mdl │                     │
│ Workflows    │  │[Restart][⋯] │ │[Start]      │ │[Set up]     │ │[Open]       │                     │
│ Memory       │  └─────────────┘ └─────────────┘ └─────────────┘ └─────────────┘                     │
│ Runtime  EXP │  Tokens saved today 182k (−91%) ▁▃▅▇▆   Requests 214   Airlock captures 37             │
│ Activity  2  │  Getting started ✓ Proxy ✓ Ollama ○ Pull a model ○ First chat                         │
│ Connections  │  Recent activity · 12:01 tool fs:read_file allowed · 11:58 proxy restarted …            │
│ Help         │                                                                                        │
│ Settings     │                                                                                        │
└──────────────┴────────────────────────────────────────────────────────────────────────────────────────┘

Chat: [conversations] | toolbar: model ▾ · temperature · workspace ▾ · ⋯
      messages … assistant reply streaming▌
      ┌ receipt ┐ 4,812 → 412 tokens (−91%) · 3 of 24 tools · 1 airlock capture · prefix 9f3c… [inspect]
      composer: [ Ask anything…                         ] [Send ⏎] [Stop]
```

### 5.2 Keyboard shortcuts

| Keys | Action |
|---|---|
| `Ctrl/⌘ K` | Command palette (views, actions, models, conversations) |
| `Ctrl/⌘ N` | New chat |
| `Ctrl/⌘ 1…9` | Jump to sidebar item 1–9 |
| `Ctrl/⌘ ,` | Settings |
| `Ctrl/⌘ B` | Collapse sidebar |
| `Enter` / `Shift+Enter` | Send / new line in the composer |
| `Esc` | Stop streaming, close dialog or palette |
| `?` | Shortcut reference |

### 5.3 Rules every view follows

1. Five states: loading (skeleton), empty (what to do next), error (plain words + retry), stale (last good data with a
   "stale" badge), ready.
2. A capability badge on anything that is not fully working: **Experimental**, **Simulated**, **Planned**,
   **Unavailable** (with the reason), so nothing pretends to work.
3. No fabricated data. Demo data exists only in the browser preview, which shows a permanent "Demo data" banner.
4. Destructive buttons are red, say what will be lost, and go through a shell-side approval.
5. Every setting has a one-line hint with its default and, where relevant, its security effect.

### 5.4 View specifications (third pass)

**Home.** Four service cards (state, port, version, uptime, restarts, Start/Stop/Restart/Logs). "Tokens saved" stat
from the local ledger (sum of `x-nexus-tokens-saved` from this app's own requests, today and 7 days, sparkline).
Getting-started checklist that ticks itself from live checks. Recent activity (last 8 audit/service events).
Empty state when nothing is installed: "Find NEXUS binaries" (first-run wizard).

**Chat.** Conversation list (search, pin, rename, delete with approval). Toolbar: model picker grouped by source
(Ollama via proxy, NEXUS runtime [Experimental], connections), temperature, session id, workspace. Messages render
through the safe Markdown renderer with code blocks and copy. Each assistant turn: receipt chips + "Inspect" drawer
(idea 16). Composer: multi-line, Enter to send, Esc to stop, draft kept per conversation. Error turn shows the
proxy's message and a Retry button.

**Models.** Tabs: *Installed* (Ollama tags with size, family, quantisation; running models from `/api/ps` with
memory), *On this computer* (scan of model folders, format badges, open folder), *Get models* (Hugging Face search,
Ollama pull-by-name with progress queue), *Convert* (job to `.nexus`/`.nxm`, Experimental), *Verify* (runtime format
verifier).

**Tools.** Tabs: *Registered* (ToolCards with risk level, server, schema viewer), *Route* ("Why these tools?"),
*Run* (form generated from the tool's JSON Schema, approval for write/destructive), *Toolkits* (registry browser +
Add toolkit), *Gateway* (server list, allowed tools, policies, start/stop), *Benchmarks*.

**Workflows.** Step list editor (tool, args JSON with schema check, side-effect level), run with approval, result per
step, run history kept locally.

**Memory.** Tabs: *Memories* (list, add, edit, delete), *Failures* (list, clear), *Artifacts* (Airlock list, query
inside one, ingest text), *Task graph* (nodes/edges read-only), *Storage* (state details, prune with approval).

**Runtime** (Experimental badge, link to the latest validation report). Tabs: *Overview* (health, SIMD, models),
*Device tuner*, *Governor*, *Safeguards* (toggles with plain-English text, profile presets, each change approved),
*Quorums* (list, evaluate), *P2P sweep peers* (list, add/remove with approval, plan), *State commits*.

**Activity.** Tabs: *Approvals* (pending, with digest, expiry countdown), *Audit log* (filter by action/decision,
chain verify, export redacted), *Service events*.

**Connections** (phase 8). Provider list, add/test/remove, keys write-only; P2P-AI node helper.

**Help.** Searchable offline topics, simple/in-depth toggle, shortcut reference, "Copy diagnostics", About (versions
of app, shell, services).

**Settings.** Sections: General (start at login, tray, close-to-tray), Services (per service enable, binary picker,
port, args, auto-start, "Check a change"), Models (folders), Chat (default model, temperature, receipts, history on/off),
Privacy (catalog search, update checks, privacy lock), Keys (keychain list, add, remove), Appearance (theme, density,
reduce motion), Shortcuts, Profiles, Backup (export/import settings), Advanced (reset, open data folder).
Fourth pass adds: **Engine tuning** (the 15 live proxy settings with the proxy's own ranges, re-applied after each
restart, idea 45) and **Your data** (size of each store, export, "Delete all local data", idea 48).

### 5.5 First-run wizard (fourth pass)

Shown once, skippable at every step, and it writes the config only at the end, through the same validator, change
list, confirmation and atomic write as Settings. It can be opened again from Home ("Run setup again") and from
Settings › Advanced.

| Step | What happens | Checks and safety |
|---|---|---|
| 1. Welcome | What the app does; "nothing leaves this computer unless you turn it on". The program search starts in the background | — |
| 2. Import (only when something was found) | Offers **NEXUS Studio** settings if `~/.nexus-studio/studio-settings.json` exists, and the other variant's settings if found, each with a preview of what comes over and what is left out on purpose. "Keep using your existing engine state" is its own switch, off by default | Read once, never written back (section 5.6). The engine state file is checked before it is offered, when the settings are saved and before every proxy start: a regular file (not a link) that the person owns and others cannot change (CWE-59, CWE-732) |
| 3. Find NEXUS | Looks for `nexus-proxy` and `nexus-runtime`: bundled copy first, then `target/release` of a chosen checkout, then `PATH`; shows each absolute path with "Check and use" | `PATH` entries that are relative, empty, on a network share or repeated are skipped and counted (CWE-427); `--version` runs only after the person confirms that exact path in a system dialog. Only the copy bundled inside a packaged release build is checked without asking (CWE-829) |
| 4. Ollama | Asks Ollama on the saved port (`/api/version`, `/api/tags`); if absent: "Get Ollama" or **Demo replies** (`--mock-ollama`, labelled Simulated) | Loopback only; the page cannot choose which port is probed |
| 5. Models | Lists installed models and picks a default (the current one, else `llama3.2:1b` when installed, else the first model that is not for embeddings); offers to pull `llama3.2:1b` | Pull goes through the approval dialog with size shown |
| 6. Privacy | Catalog search and update checks (both off), history on/off. No usage statistics, crash reports or notifications exist to turn on | Defaults are the private choice |
| 7. Done | Lists every change, marking those that ask in a system dialog; "Start NEXUS Proxy with the app" and "Open a chat". Finish saves, then starts what starts with the app (restarting a running service whose launch settings changed) and opens a first chat | The Home checklist carries on from here |

**Order changed while building (2026-11-23).** Import moved from step 5 to step 2. The shell builds the import preview
from the saved settings, so importing first lets the later steps show and adjust what came over (the programs, the
Ollama port, demo replies, the default model) instead of an import at step 5 silently replacing choices made in steps
2 to 4.

**Nothing starts before setup (security rule, both shells).** Until `setupDone` is true, neither shell starts any
service by itself at launch; each skipped service logs "Not started automatically: the first-run setup is not
finished yet." The settings of a fresh install can name a program found on `PATH` that the person has not seen yet,
so it is never run unasked (CWE-427, CWE-829).

**Leaving the wizard.** Finish saves the draft with `setupDone: true` in one `config.set`, so every sensitive change
gets the usual confirmation. **Skip** on the first run saves only `setupDone: true` and then starts the services that
start with the app. **Close** on a wizard opened again saves nothing; it asks first only when something was changed.

### 5.6 Living beside the old apps (fourth pass)

> Since 2026-11-24 the old apps are deprecated and live in `deprecated/`; NEXUS Desktop is the default. The rules
> below still hold for anyone who keeps an old app installed.

- **Separate identities.** New bundle ids and data folders (sections 4.2 and 12.1), so installing or removing the new
  apps never touches "NEXUS Command Center" or Studio.
- **Shared services.** If the old app, Studio or Docker already runs the proxy, the new app shows it as External and
  uses it; it never stops a service it did not start.
- **Import from Studio** (read once, never written back):

| Studio key | Becomes | Rule |
|---|---|---|
| `proxyUrl`, `runtimeUrl`, `ollamaUrl` | Service ports | Loopback URLs only; anything else is skipped |
| `modelsDir` | First entry of `modelRoots` | Must exist and be a folder |
| `dbPath` | Offer: "Keep using your existing engine state" (`--db-path`) | Must be a file the person owns |
| `tokenBudget`, `airlockThreshold`, `topKTools`, middleware keys (`workingMemoryMaxWords`, `semanticCacheEnabled`, …) | Engine tuning | Clamped to the proxy's ranges; out-of-range values are reported, not guessed |
| `mockOllama` | `mockUpstream` | — |
| `theme` (`light`, `dark`; others map to the nearest) and `compactMode` | Appearance | — |
| `allowWriteTools`, `fsRoot`, `mockTools` | **Not imported** | Security-relevant; the person turns them on again in the new app |
| `uiMode`, `layoutConfig`, `accentColor`, `uiScale`, runtime kernel and Fourth Mode keys | Not imported | No equivalent, or Experimental runtime settings that should be set on purpose |

- **The old Electron app** keeps only `swarm-graph.json`, which is not carried over (section 13).
- **Uninstall** removes the app and leaves the data folder; "Delete all local data" in Settings removes the folder
  and the app's keychain entries after an approval.

### 5.7 Help center and client snippets (fourth pass)

The Help view is built at build time from these repo files (hashed into the bundle, rendered by the safe Markdown
renderer, links between them stay inside the app):

- User guide: `docs/user-guide/getting-started.md`, `using-with-clients.md`, `deployment-and-security.md`
- Features: `docs/features/nexus-proxy.md`, `nexus-packer.md`, `nexus-airlock.md`, `nexus-store.md`,
  `mcp-gateway.md`, `nexus-ollama.md`, `baseline-runner.md`, `nexus-runtime.md` (shown with the Experimental badge)
- Configuration: `docs/configuration/environment-variables.md`, `mcp-servers.md`; commands: `docs/commands/nexus-proxy.md`
- The new pages for the desktop apps themselves (`docs/features/claude-desktop.md` and its configuration page)

Left out on purpose: `docs/track2/`, `docs/reports/`, `docs/roadmap/` and brainstorms, because they describe research
targets and would read as features.

**Connect a client** (idea 5) fills in the real port and offers *Test connection* (`/health` and `/v1/models` through
the shell): Continue (`apiBase` `http://127.0.0.1:11435` for the Ollama provider, `/v1` for the OpenAI provider),
Open WebUI, curl, the OpenAI Python SDK (`base_url=".../v1"`), LangChain and LlamaIndex, all taken from
`docs/user-guide/using-with-clients.md`. For clients inside Docker it explains that the proxy listens on loopback only
and does **not** suggest binding to `0.0.0.0`.

---

## 6. Visual design

- **Look:** quiet neutral surfaces, one accent (indigo-violet, matching the NEXUS brand) used only for primary
  actions and focus, 8 px spacing grid, 10–14 px radii, subtle elevation instead of borders everywhere, Inter /
  system UI font with tabular numbers for metrics, JetBrains Mono / system mono for code.
- **Themes:** light, dark and "follow system", from one token file (`tokens.css`) with a contrast check script
  (pattern from TandemForge).
- **Motion:** 120–180 ms ease-out for panels and toasts; disabled under `prefers-reduced-motion`.
- **Components (own, no UI kit):** Button, IconButton, Input, Select, Switch, Slider, Tabs, Card, Stat, Badge,
  Pill, Table, EmptyState, Skeleton, Toast, Dialog, Drawer, Tooltip/HintIcon, CommandPalette, CodeBlock, Sparkline.
  Icons are a small inline SVG set, so no icon package is needed.

---

## 7. Features from the other repos (ported as patterns)

| # | Feature | From | Notes |
|---|---|---|---|
| P1 | Command palette for every action and view | TandemForge | Fuzzy search, keyboard only |
| P2 | Approvals inbox + audit log | TandemForge, P2P-AI-IDE | Every write/destructive tool, model pull, service control from tray |
| P3 | Approval card in chat for tool runs | P2P-AI-IDE | Shows tool, arguments, risk, target |
| P4 | Keys in the OS keychain | P2P-AI-IDE | Electron `safeStorage`; Rust `keyring` crate |
| P5 | Activity feed | P2P-AI | What the services did, newest first |
| P6 | Hover hint on every setting | P2P-AI | Plain-English line + default + security note |
| P7 | Light/dark/system theme, contrast audited | TandemForge, P2P-AI | |
| P8 | Getting Started checklist | TandemForge | Detect Ollama, start proxy, pull a model, first chat |
| P9 | Redacted diagnostics bundle | TandemForge | No prompts, no paths with usernames, no keys |
| P10 | Settings export/import | TandemForge | Schema-validated, secrets excluded |
| P11 | Model scorecards (does it really call tools?) | TandemForge | Small scripted tool-use probe through the proxy |
| P12 | Signed registry lists | P2P-AI-IDE, P2P-AI-Private | Verify signature before trusting toolkit/quorum lists |
| P13 | Diff review before a tool writes a file | P2P-AI-IDE | Later phase, needs a gateway hook |
| P14 | `HistoryTest/` recorder for every test run | P2P-AI-IDE, P2P-AI | Port `scripts/history_test.py` |
| P15 | Honest capability states (implemented, degraded, simulated, planned, unavailable) | TandemForge | Badge component + per-feature state table |
| P16 | Approvals bound to an action digest, single use, 120 s expiry | TandemForge | Created and checked in the shell, never in the renderer |
| P17 | Tamper-evident audit log (each entry carries the SHA-256 of the previous one) | TandemForge enterprise notes | Verify button in Activity; NIST AU-9/AU-10 |
| P18 | "Why these tools?" explainer for a prompt | P2P-AI "Why this node?" | Uses `/nexus/tools/route`; dry run, nothing executes |
| P19 | Dry-run "Check a change" before saving settings | P2P-AI gateway settings | Shared validator + proxy `/nexus/config` echo |
| P20 | Live log Follow with backend masking, 4,000-line window, auto-stop | P2P-AI containers page | Redaction runs in the shell before lines reach the UI |
| P21 | Settings registry: one schema file describes every option, the UI renders from it | P2P-AI `options.json` | New options need no UI code |
| P22 | Chat Workspace: attach a folder; read/search tools; edits as proposals with diff review | P2P-AI-IDE I3 | Path confinement and size caps in the shell |
| P23 | Run approval cards + sandboxed runs | P2P-AI-IDE I5 | Later phase; off until a sandbox adapter exists |
| P24 | Missions with acceptance checks (goal → plan → steps → checks) | TandemForge, P2P-AI-IDE I4 | Built on `/nexus/workflows/execute`; later phase |
| P25 | Model capability probe: reported vs probed vs verified tool calling | TandemForge model registry | Feeds P11 scorecards |
| P26 | Connections: P2P-AI gateways and other OpenAI-compatible providers, keys in keychain | P2P-AI-IDE gateways | Signed public list (P12) |
| P27 | P2P-AI node helper (backend `nexus-proxy` per ADR-033) | P2P-AI integration design | Shows the node settings to use; never exposes the proxy beyond loopback by itself |
| P28 | Tool-share connector slot (share chosen MCP tools with a P2P-AI project, owner approves each write) | P2P-AI ADR-033 §6 | Planned badge until the gateway side exists |
| P29 | Offline Help center with simple and in-depth views | NEXUS Studio wiki | Built from this repo's `docs/` at build time, rendered by the safe Markdown renderer |
| P30 | API playground for allow-listed routes with copyable curl | NEXUS Studio #10 | Read routes run directly; write routes go through approvals |
| P31 | Context packer X-ray | NEXUS Studio #15 | `/nexus/packer/preview` |
| P32 | Storage diagnostics and prune | NEXUS Studio #16 | `/nexus/state/details`, `/nexus/state/prune` |
| P33 | Profiles / presets ("Offline mock", "Local Ollama", "Runtime experimental") | NEXUS Studio #14 | Switches desktop config, restarts only what changed |
| P34 | Hardware preflight and device tuner | NEXUS Studio #13 | Runtime `/v1/nexus/tune-for-device`, labelled Experimental |
| P35 | Accessibility test in CI (`axe-core`) and contrast check of theme tokens | TandemForge `scripts/a11y.mjs` | Fails the build on serious issues |
| P36 | i18n-ready strings with a missing-key check | TandemForge `check-i18n.mjs` | English only at first; strings live in one file |
| P37 | One-click "Add toolkit" from `registry/mcp-toolkits.json` into the gateway config | NEXUS registry | `env_keys` become `${secret:NAME}`; run-time download warning for `npx -y`/`uvx` |
| P38 | Supervised conversion jobs with progress and cancel | NEXUS `nexus-ollama compile` | Bounded time, output folder confined to the models root |
| P39 | Benchmarks tab running `benchmarks/baseline-runner` | NEXUS benchmarks | Results stored locally with the command and versions used |
| P40 | External-service detection (Docker or a manual start already on the port) | NEXUS `docker-compose.yml` | Shown as External, never killed by the app |
| P41 | Ollama pull queue with streamed progress | P2P-AI model catalog page (pulls in progress) | Loopback `:11434/api/pull` behind an approval |
| P42 | Atomic config writes with owner-only permissions | P2P-AI `node-key-file.md` pattern | Temp file + fsync + rename; `0600` |
| P43 | Containers awareness (Docker/Podman) for the NEXUS compose stack | P2P-AI containers page | Read-only status first; Start/Stop later |
| P44 | Mission dossier-style "evidence record" for workflow runs | P2P-AI Missions dossier | Steps, outputs (redacted), versions, timestamps; exportable |
| P45 | Children die with the app: Job Object on Windows, process groups elsewhere | TandemForge `backend.rs` | Plus the orphan check (section 4.8) |
| P46 | Single instance that forwards deep links to the open window | TandemForge `lib.rs`, `deep_link.rs` | Deep links only open views (idea 30) |
| P47 | Webview may call only the app's own command; no plugin permissions in the webview | P2P-AI-IDE `capabilities/default.json` | Tauri: `allow-bridge-call` plus event listen only (section 9.4) |
| P48 | Import NEXUS Studio settings | NEXUS Studio `studio-settings.json` | Safe subset, mapping in section 5.6 |
| P49 | Live engine tuning editor with the proxy's own ranges | NEXUS Studio middleware tuning | Re-applied after each restart because the proxy keeps it in memory |
| P50 | Model mode and quality tier presets | NEXUS Studio | `standard_proxy` is the only mode not labelled Experimental |
| P51 | Workspace through `NEXUS_FS_ROOT` for the proxy's built-in file tools | NEXUS proxy `executor.rs` | Restart with approval until backend idea 58 lands |
| P52 | Bundled, checksummed service binaries in installers | TandemForge bundles its backend as resources | Same CI run, same platform, SHA-256 in the release notes |

## 8. New ideas (not in any repo yet)

**Desktop**
1. **Context receipt** on every chat turn: tokens before/after packing, tools offered vs total, Airlock captures with
   one-click "open artifact".
2. **Token savings dashboard**: daily and per-model savings computed locally from response headers, kept in the
   app's own SQLite/JSON store, never sent anywhere.
3. **Quick Ask overlay** from a global shortcut (opt-in), answers via the proxy without opening the main window.
4. **Tray mini-status**: service health dots, tokens saved today, start/stop all.
5. **Client connection helper**: copy-paste snippets for Continue, Open WebUI, curl, Python, OpenAI SDK, with the
   right base URL and a "test connection" button.
6. **Prompt/route playground**: type a prompt, see which ToolCards would be routed and the packed prompt preview.
7. **Workspace profiles**: named sets of service settings (e.g. "Mock offline", "Local Ollama", "Runtime GPU").
8. **Crash-safe logs viewer** with filter, level, copy, and "include in diagnostics".

**Desktop, second pass**
16. **Turn inspector**: a drawer per assistant turn with the routed ToolCards, Airlock artifact ids, failure-memory
    hits, packed prompt preview and raw `x-nexus-*` headers.
17. **Measured A/B**: send the same prompt once through the proxy and once straight to local Ollama (both loopback)
    and show tokens, time and the two answers side by side, so savings are measured on the person's own work.
18. **Side-by-side model compare** in chat (two models, one prompt).
19. **Prompt library**: saved prompts and per-conversation system prompts, with variables.
20. **Local conversation store**, searchable, with export to Markdown/JSON and a "don't keep history" switch;
    encrypted at rest with AES-256-GCM using a key held in the OS keychain.
21. **Health doctor**: one click checks binaries and versions, ports, Ollama reachability, model presence, disk
    space and database writability, each with a fix suggestion.
22. **Version compatibility check** between the desktop and each service's reported version.
23. **Resource monitor** for the supervised processes (CPU, memory, uptime) from the OS, not estimated.
24. **Native notifications** (opt-in) for service crashes, finished pulls and approvals waiting.
25. **Privacy lock**: one switch that blocks every non-loopback request the app itself would make (catalog, updates,
    remote connections), shown as a persistent badge.
26. **Pop-out chat window** and remembered window size/position.
27. **Embeddings playground**: embed two texts and see similarity; semantic search over memories.
28. **Workflow templates** for common multi-step tool runs.
29. **Local crash log** (never uploaded) that the diagnostics bundle can include after redaction.
30. **Safe deep links** `nexus-desktop://view/<name>` that can only open a view, never run an action (scheme renamed
    in the fourth pass, section 10.3).
31. **Command-line launcher** `claude-nexus --view chat` for scripts and docks.
32. **Model pull queue** with progress, pause/cancel, and disk-space check before starting.
33. **Session-aware memory**: pick the proxy `session_id` per conversation so memories and failures stay scoped.
34. **First-run wizard** that detects Ollama, finds the NEXUS binaries in common build paths
    (`target/release`, PATH), and writes a validated config.

**Desktop, third pass**
35. **Undo for config changes**: the last 10 saved configs are kept; "Revert to previous" in Settings.
36. **Per-service environment preview**: shows exactly which `NEXUS_*` variables and arguments the next start will
    use (secrets shown as `••••` with their keychain name).
37. **Port doctor**: when a port is busy, shows which process holds it (where the OS allows) and offers the next free
    port.
38. **Quiet hours for notifications** and a do-not-disturb toggle in the tray.
39. **Tray quick actions**: start/stop all, open chat, copy proxy URL, privacy lock.
40. **Command palette actions with arguments**: "pull llama3.2", "route: read a file", "open memory <id>".
41. **Accessible data tables**: sortable, keyboard row navigation, column picker, CSV export of non-sensitive columns.
42. **Responsive narrow mode** down to 720 px with icon sidebar, so the app works snapped to half a screen.
43. **Theme accent picker** limited to accents that pass the contrast check.
44. **Session handoff file**: export a conversation plus its receipts as a self-contained Markdown report for
    sharing, redacted by default.

**Desktop, fourth pass**
45. **Engine tuning that survives restarts**: the desktop stores the tuning, checks it against the proxy's ranges
    ("Check a change"), and sends it with `POST /nexus/config` each time the proxy reaches Running.
46. **One next step per error**: every error code in section 4.6 maps to plain words and a single button.
47. **Keychain health**: Settings shows which keychain backend is in use and refuses weak fallbacks.
48. **Your data**: size of conversations, logs, audit and engine state; export; "Delete all local data" with approval.
49. **Launch self-check** under 300 ms (data folder permissions, config schema, keychain, binaries), shown only when
    something fails.
50. **Conversation search** in memory over decrypted conversations; the index is never written to disk.
51. **Message actions**: copy, quote into the composer, regenerate with another model, save as prompt.
52. **Text attachments** by drag and drop (read in the shell, text only, 256 KiB each, shown as a collapsible block);
    images for vision models later, since the proxy already de-duplicates them (`x-nexus-vision-images-deduped`).
53. **Composer slash commands** handled locally and never sent to the model: `/model`, `/temp`, `/system`, `/clear`.
54. **Status bar**: proxy URL (copy), current model, tokens saved this session, privacy-lock badge.
55. **Offline guarantee test**: the UI smoke also runs with all non-loopback traffic blocked, to prove the app works
    offline.
56. **Crash-safe drafts**: composer drafts saved to the vault every 2 s while typing.

**Backend and APIs (small, additive, in later PRs and only with review)**
9. **Event stream** `GET /nexus/events` (SSE) from the proxy: tool executed, airlock captured, failure recorded, so
   the UI stops polling.
10. **Session-scoped token ledger** `GET /nexus/metrics/tokens` (aggregated, no content).
11. **Approval hook** in the gateway: write/destructive tools can be set to "ask desktop" instead of only on/off.
12. **`/health` version and build info** on every service, so the UI can warn on mismatched versions.
13. **P2P-AI profile** in `nexus-proxy` (ADR-033 in P2P-AI): stateless per request plus a bearer token on non-loopback
    ports, so a P2P-AI node can use NEXUS as its backend.
14. **Gateway default port** moved from `11436` to `11437` in `packages/mcp-gateway` to end the clash with the runtime
    (the desktop already passes `NEXUS_MCP_GATEWAY_PORT=11437`).
15. **Proxy bypass flag for A/B** (idea 17) only if Ollama is not reachable directly; otherwise not needed.

**Backend and APIs, fourth pass** (same rule: additive, separate review)
57. **Persist proxy tuning** in the state database, so `POST /nexus/config` survives a restart.
58. **Per-session filesystem root** in the proxy instead of the process-wide `NEXUS_FS_ROOT`, so each chat Workspace
    gets its own folder without a restart.
59. **Graceful shutdown** for the proxy and runtime (`with_graceful_shutdown` on `SIGTERM`/Ctrl-C), so in-flight
    requests finish before exit.
60. **`--version` for the gateway**, so all three services report versions the same way.

Status 2026-11-24 (desktop plan PR 6): ideas 9, 10, 11, 12, 13, 14, 57, 58, 59 and 60 are built and tested (see
[`features/nexus-proxy.md`](../features/nexus-proxy.md), [`features/p2p-ai-profile.md`](../features/p2p-ai-profile.md)
and [`MCP-GATEWAY.md`](../MCP-GATEWAY.md)); in idea 13, item C2 (request tools compiled into ToolCards) is still
open. Idea 15 is not needed, because Ollama is reachable directly.

**Configuration** (renumbered C1–C2 in the fourth pass; they had reused numbers 13–14)
C1. One `claude-desktop.json` schema (version, services, connections, appearance, privacy, updates), documented
    key by key in `docs/configuration/`.
C2. Per-service environment overrides shown in the UI, so people see what is actually in effect.

**Release** (renumbered R1)
R1. Signed builds (Windows Authenticode, macOS notarisation, Linux AppImage + `.deb`/`.rpm`), SBOM (CycloneDX) per
    release, checksums, auto-update that verifies signatures (Electron `electron-updater` with signed feed; Tauri
    updater with minisign key). Code-signing certificates and keys must come from the owner.

---

## 9. Security model

| Threat | Control | Reference |
|---|---|---|
| Compromised renderer reaches Node/OS | Electron: `contextIsolation`, `sandbox`, `nodeIntegration:false`, typed allow-listed IPC, payload byte caps. Tauri: capability file allowing only our commands, no shell/fs plugins | CWE-94, ASVS V14 |
| XSS from model output | Text rendered as text; markdown rendered by a tiny own renderer to DOM nodes, never `innerHTML`; strict CSP (`default-src 'self'`, no `unsafe-eval`, no remote scripts) | CWE-79, ASVS V5.3 |
| SSRF / data exfiltration | Service clients refuse non-loopback hosts unless the person adds a remote connection explicitly; catalog fetches allow-listed hosts only, no redirects, size and time caps | CWE-918 |
| Secret leakage | API keys only in OS keychain; never in config, logs, diagnostics or IPC replies (write-only from the UI) | CWE-798, CWE-532 |
| Path traversal in model scan / file pickers | Canonicalise, confine to chosen roots, no symlink escape, depth and count caps | CWE-22, CWE-59 |
| Command injection when starting services | Binaries resolved to absolute paths, args as arrays, never a shell | CWE-78 |
| Navigation / window hijack | Deny navigation and `window.open`; external links only to an allow-list, `https` only | CWE-601 |
| Resource exhaustion | Bounded log buffers, stream size caps, request timeouts, restart backoff | CWE-400 |
| Tampered updates or registries | Signature verification before use | SLSA, NIST SP 800-161 |
| Unaudited actions | Every approval decision written to the local audit log with timestamp | NIST AU-2, AU-3 |
| Renderer rewrites what the app will run (fourth pass) | `config.set`/`importJson` changes to service `binary`/`args`/`env` or MCP `command`/`args`/`env`/`url` need a native approval showing the new command line | CWE-78, CWE-15 |
| Planted binary on `PATH` (fourth pass) | Absolute paths only; relative and `.` entries skipped; path shown and confirmed before first run | CWE-427 |
| Weak secret storage fallback (fourth pass) | Electron refuses `safeStorage`'s `basic_text` backend; Rust `keyring` errors are shown, never bypassed | CWE-312, CWE-522 |
| Stopping a stranger's process (fourth pass) | Orphan check matches PID, start time and executable before offering Stop | CWE-283 |
| Settings downgrade or tampering (fourth pass) | Unknown future config versions open read only; vault slots bound by authenticated data | CWE-345 |

This is design intent; formal compliance would need an assessment.

### 9.1 Definition of "ready for production release"

The apps are called release-ready only when every line below has archived evidence under `HistoryTest/runs/`:

- [x] Unit tests (shared UI logic, Electron main, Rust core) pass; Rust `clippy -D warnings` and TypeScript strict
      type checks are clean. *(Verified `claude-ui` `242/242` executed in `2026-12-02_205239Z_claude-ui_4eb55d3` and `claude-rust-core` `13/13` in `2026-12-02_204818Z_claude-rust_4eb55d3`; separate Electron main superseded 2026-11-24.)*
- [x] UI smoke on every view with the mock bridge, zero console errors, `axe-core` with no serious or critical issues,
      token contrast check passes in both themes. *(Archived across `claude-ui` / `claude-ui-mpx-click` runs including `2026-12-02_071625Z_claude-ui-mpx-click_7e32dab`.)*
- [x] Headless Electron smoke (Xvfb) and a Tauri build on Linux start, show the window and reach a running proxy. *(Electron retired 2026-11-24; Tauri `claude-rust` + `claude-ui` smoke archived under `HistoryTest/runs/`.)*
- [x] Live run against real `nexus-proxy` (mock upstream) covering chat streaming, tools, memory and services. *(Verified across `2026-12-02_204811Z_proxy-gateway-bridge_4eb55d3`, `2026-12-02_065457Z_proxy-mpx_a6d4acf`, and `2026-12-02_071111Z_claude-rust-mpx_4304ee0`.)*
- [x] `npm audit`, `cargo audit`, `osv-scanner` and `gitleaks` clean or each finding recorded as an accepted risk. *(Automated scans & accepted risks archived in `HistoryTest/runs/` and `docs/SECURITY-LOG.md`.)*
- [x] CSP verified at runtime (no violations), IPC allow-list tests, payload caps, path-confinement tests. *(Verified in `2026-12-02_204705Z_security-tier5_4eb55d3`, `2026-12-02_204818Z_claude-rust_4eb55d3`, and `2026-12-02_205239Z_claude-ui_4eb55d3`.)*
- [ ] Installers build for Linux, Windows and macOS; SBOM attached; checksums published; signing done with the
      owner's certificates (until then: "unsigned preview" label). *(2026-12-07: Linux and Windows installers, SBOM and
      checksums are built; macOS needs a Mac and signing needs the owner's release certificate, so this stays open.)*
- [ ] Config migration from version to version, clean uninstall, and update path tested. *(2026-12-07: on the PC pass
      list: install the previous installer, change settings, install this one over it, check the settings, uninstall.)*
- [x] Docs complete: feature, command and configuration pages, changelog, security log. *(Maintained continuously across `docs/` and published on the `nexus-engine-docs` site.)*
- [x] (fourth pass) Every limit and error code in section 4.6 has a test; the Electron hardening and Tauri capability
      checklists below are verified by test or by inspecting the packaged app; the offline smoke (idea 55) passes. *(Tauri capability & error-code contract verified in `claude-rust` / `claude-ui` tests; Electron checklist superseded 2026-11-24.)*

### 9.2 Risk register

| Risk | Likelihood | Impact | Mitigation |
|---|---|---|---|
| Electron or Chromium CVE between releases | High | High | Track Electron stable, monthly update cadence, `npm audit` gate, auto-update |
| WebKitGTK differences break the Tauri UI on Linux | Medium | Medium | Same Playwright smoke against WebKit engine; avoid bleeding-edge CSS |
| Keychain unavailable (headless Linux, locked keyring) | Medium | Medium | Clear "Keys unavailable" state; never fall back to plain-text storage |
| Services change routes or payloads | Medium | Medium | Endpoint table parity test; contract test against a real proxy in CI |
| Runtime features fail on real models | High (77/156 failed on 2026-11-21) | Medium | Experimental label, link to report, no default auto-start |
| Code signing not available at release time | Medium | High | Ship "unsigned preview" builds with checksums; block "stable" label until signed |
| Supply-chain compromise of an npm/crate dependency | Low | High | Exact pins, lockfiles, minimal dependency set (React only at run time), SBOM, audit in CI |
| Model output used to attack the UI (XSS, prompt-driven actions) | Medium | High | Text-only rendering, CSP, approvals in shell, no auto-execution of tool calls from chat |
| `node:sqlite` missing inside Electron's `utilityProcess` (fourth pass) | Medium | Medium | Smoke test checks it; fall back to system Node.js 22.13+ (section 4.9) |
| Tray icon invisible on GNOME without the AppIndicator extension (fourth pass) | High on GNOME | Low | Close-to-tray off by default on Linux; turning it on checks for a tray first (section 10.5) |
| Proxy tuning lost on restart (fourth pass) | Certain today | Low | Desktop re-applies it (idea 45) until backend idea 57 |

### 9.3 Electron hardening checklist (fourth pass)

- **Fuses** set at package time with `@electron/fuses` 2.1.3: `RunAsNode` off, `EnableNodeOptionsEnvironmentVariable`
  off, `EnableNodeCliInspectArguments` off, `EnableEmbeddedAsarIntegrityValidation` on and `OnlyLoadAppFromAsar` on
  (integrity checking is enforced on macOS and Windows), `EnableCookieEncryption` on,
  `GrantFileProtocolExtraPrivileges` off.
- **No `file://`**: the UI loads from a privileged `app://nexus/` scheme (`registerSchemesAsPrivileged`, `standard`
  and `secure`) whose handler serves only files inside the bundled `ui/` folder and adds the CSP header itself.
- `app.enableSandbox()` before ready; every window: `contextIsolation`, `sandbox`, `nodeIntegration:false`,
  `webviewTag:false`, `navigateOnDragDrop:false`, DevTools only in development builds.
- **Deny by default**: `setPermissionRequestHandler` and `setPermissionCheckHandler` refuse everything (camera,
  microphone, notifications from the page, clipboard read, and so on); `will-attach-webview`, `will-navigate`,
  `will-redirect` and `setWindowOpenHandler` refuse, with allow-listed `https` links passed to `shell.openExternal`.
- **IPC sender check**: every `ipcMain.handle` confirms `event.senderFrame` is the main frame at `app://nexus/` before
  reading the payload, so no other frame can call the shell.
- **Keys**: `safeStorage` only when `isEncryptionAvailable()` is true and, on Linux, the backend is not `basic_text`.
- **Single instance** with `requestSingleInstanceLock()`.

### 9.4 Tauri hardening checklist (fourth pass)

- **One command**: `bridge_call` is declared with `tauri_build`'s app manifest, so it needs the explicit permission
  `allow-bridge-call`; the capability file for window `main` grants only that plus `core:event:allow-listen` and
  `core:event:allow-unlisten` (not `core:default`).
- No `shell`, `fs` or `http` plugin in the webview; the dialog, notification, single-instance, deep-link, autostart,
  updater and window-state plugins are used from Rust only, with no JavaScript permissions granted.
- `app.security.freezePrototype: true` (possible because the UI does not use Monaco or other code that patches
  built-in prototypes); `withGlobalTauri: false`; the same CSP as `index.html` for both `csp` and `devCsp`.
- The isolation pattern is tried in PR 3; if it conflicts with the CSP or WebKitGTK, it is recorded as an accepted
  risk with the reason, rather than loosening the CSP.
- Remote content is never loaded in the app window, so no remote-domain capability exists.

### 9.5 Accessibility: WCAG 2.2 AA mapping (fourth pass)

| Success criterion | How the apps meet it | Checked by |
|---|---|---|
| 1.3.1 Info and relationships | Real headings, labelled fields, table headers with scope | `axe-core` |
| 1.4.3 Contrast (minimum), 1.4.11 Non-text contrast | Tokens at 4.5:1 for text and 3:1 for borders, focus rings and icons, both themes | `scripts/contrast-check.mjs` |
| 1.4.4 Resize text, 1.4.10 Reflow | Works at 200% zoom and in the 720 px narrow mode (idea 42) | Playwright at two widths |
| 2.1.1 Keyboard, 2.1.2 No keyboard trap | Every action reachable; dialogs trap focus only while open and close on Esc | Keyboard smoke |
| 2.2.2 Pause, stop, hide | Streaming can be stopped; no auto-moving content; spinners follow reduced motion | Manual + smoke |
| 2.4.1 Bypass blocks | Skip link to the main content | Smoke |
| 2.4.3 Focus order, 2.4.7 Focus visible, 2.4.11 Focus not obscured | Logical order, visible rings, sticky bars use scroll margins | Smoke + manual |
| 2.5.8 Target size (minimum) | Controls at least 24 × 24 px, including small buttons | CSS check in smoke |
| 3.3.1 Error identification, 3.3.3 Error suggestion | Field errors in words with the fix (section 4.6 codes) | Unit + smoke |
| 3.3.8 Accessible authentication | No puzzles; paste allowed in key fields | Manual |
| 4.1.2 Name, role, value | Native elements first, ARIA only where needed | `axe-core` |
| 4.1.3 Status messages | Toasts in a polite live region, errors in an assertive one | Smoke |

This mapping is the design target; a formal WCAG conformance claim would need an audit.

## 10. Tech stack (pinned exactly, lockfiles committed, audited before each PR)

| Area | Choice | Why |
|---|---|---|
| UI | React 19, TypeScript 5, Vite | Same stack the team already uses in TandemForge/P2P-AI-IDE |
| Styling | Plain CSS with tokens | No CSS framework dependency |
| State | Small hand-written store (`useSyncExternalStore`) | No state library needed |
| Electron | Latest stable Electron, `electron-builder` | Electron 33 is out of support |
| Tauri | Tauri 2 + `keyring` + `serde` + `tokio` + `reqwest` (rustls) | Rust core, small binary |
| Tests | `node:test` via `tsx` for logic, Playwright (already in the toolchain) for UI smoke + screenshots + `axe-core` a11y, `cargo test` for Rust | Avoids the vitest tree that was removed for advisories |
| Scans | `npm audit`, `cargo audit`, `osv-scanner`, `gitleaks` | Per CLAUDE.md §2 |

### 10.1 CI pipeline (new workflow, `.github/workflows/claude-desktop.yml`)

1. `claude-ui`: `npm ci --ignore-scripts`, type check, unit tests, build, bundle-size check, UI smoke with `axe-core`,
   contrast check, `npm audit --omit=dev` and full audit.
2. `claude-electron`: `npm ci`, unit tests, esbuild main/preload, headless Electron smoke under Xvfb on Linux.
3. `claude-rust`: `cargo fmt --check`, `cargo clippy -D warnings`, `cargo test` (core, no webview), `cargo audit`;
   Tauri build on Ubuntu with WebKitGTK.
4. Release job (tags only): installers for the three OSes, SBOM (CycloneDX), SHA-256 checksums, signing step that
   runs only when the owner's secrets are configured.
5. Every job uploads its logs; the `HistoryTest` recorder archives local runs.

### 10.2 Test matrix

| Layer | Tool | What it covers |
|---|---|---|
| Shared logic | `node:test` via `tsx` | Config validator, endpoint table, NDJSON decoder, receipts, redaction, catalog normaliser, Markdown renderer, fuzzy search |
| Electron main | `node:test` | IPC guard, supervisor (fake child processes), approvals and digests, audit chain, keychain adapter (mock), config store |
| Rust core | `cargo test` | Same cases as Electron, plus path confinement and process launch without a shell |
| Parity | `node:test` + `cargo test` reading shared fixtures | Endpoint table, config validation and redaction give identical answers in TypeScript and Rust |
| UI | Playwright + mock bridge | Every view renders, keyboard navigation, palette, dialogs, no console errors, `axe-core` |
| Live | Playwright + real `nexus-proxy` (mock upstream) | Chat stream, tools list/route, memories, services |

### 10.3 Versions checked and compatibility (fourth pass)

Latest stable versions looked up on npm and crates.io on 2026-11-23, to be pinned exactly when each one is added (the
crates.io "newest" entries are Tauri 3 alphas, which are not used). Each is audited with `npm audit` / `cargo audit`
in the PR that adds it; no advisory status is claimed here before that run.

| Package | Version | Used for |
|---|---|---|
| `electron` | 45.4.1 | Electron shell |
| `@electron/fuses` | 2.1.3 | Fuses at package time (section 9.3) |
| `electron-updater` | 6.8.11 | Update checks, off by default (section 10.4) |
| `esbuild` | 0.28.2 | Bundling Electron main/preload and the gateway |
| `tauri` / `tauri-build` | 2.12.7 / 2.7.6 | Tauri shell (matches `@tauri-apps/api` 2.12.x already in `claude-ui`) |
| `tauri-plugin-single-instance` | 2.5.5 | Single instance + deep-link forwarding |
| `tauri-plugin-deep-link` | 2.6.3 | `nexus-desktop://view/<name>` links |
| `tauri-plugin-dialog` / `-notification` | 2.8.4 / 2.8.1 | Native approvals and opt-in notifications, from Rust only |
| `tauri-plugin-updater` / `-autostart` / `-window-state` | 2.14.1 / 2.7.0 / 2.5.0 | Updates, start at login, remembered window size |
| `keyring` | 4.2.0 | OS keychain from Rust |

The deep-link scheme is `nexus-desktop://` rather than `nexus://` (idea 30), so it cannot be confused with model file
names or other NEXUS tools.

| Component | Version today | The desktop accepts | On a mismatch |
|---|---|---|---|
| `nexus-proxy` | 0.1.0 (`--version`) | 0.1.x | Warning badge with a Help link; still usable |
| `nexus-runtime` | 0.1.0 (`--version`) | 0.1.x, Experimental | Warning badge |
| `mcp-gateway` | 0.1.0 (bundled `package.json`) | 0.1.x | Warning badge |
| Ollama | `GET /api/version` | Any version that serves the routes used | Version shown, not enforced |
| Node.js (Tauri gateway only) | `node --version` | 22.13 or newer | Gateway Unavailable, with the reason |

The new apps start at **0.1.0** with a "Preview" label and move to 1.0.0 only when every line of section 9.1 has
evidence.

### 10.4 Updates and signing keys (fourth pass)

- **Channels:** Stable and Beta (opt-in). Update checks are off by default (privacy); when on, the app asks before
  downloading and before installing.
- **Electron:** `electron-updater` from GitHub Releases. It checks the SHA-512 listed in `latest*.yml`, which proves
  integrity but not who published it, so the app also checks an Ed25519 signature over that file with a public key
  built into the app; Windows and macOS additionally verify the OS code signature.
- **Tauri:** the updater's mandatory minisign signature, public key in `tauri.conf.json`.
- **Status (2026-11-24, built):** `updates.check` and `updates.install` in the core (`claude-rust/core/src/updates.rs`)
  behind `privacy.allowUpdateChecks` (off by default) and a native confirmation naming both versions; the shell's
  port on tauri-plugin-updater 2.14.1 (`claude-rust/src-tauri/src/updates.rs`), registered only when the embedded
  config has a key, https feeds and `requireSignedVersion`, with no updater permission for the window; Settings ›
  Privacy › Check now and Install. `package.mjs --update-pubkey <file> --update-endpoint <https url>` embeds the key
  and feed and signs the update packages with `TAURI_SIGNING_PRIVATE_KEY` (`scripts/update-signing.mjs`). Tested
  with a throwaway key only. Linux .deb and .rpm copies are not updated in place (the plugin would ask for the
  person's password); AppImage, Windows and macOS are. Still open: the owner's key and feed host, the `latest.json`
  publishing step in the release workflow, Stable and Beta channels, and a signed update tested on Windows and macOS.
- **Keys:** the owner holds the update-signing private keys and code-signing certificates; CI reads them as secrets
  only in tag builds from the protected branch. Losing the update key means shipping a manual-install release with a
  new key, so the owner should keep an offline backup.

### 10.5 Tray and start at login, per OS (fourth pass)

| OS | Tray | Start at login |
|---|---|---|
| Windows | Notification-area icon | Electron `setLoginItemSettings`; Tauri autostart plugin (registry) |
| macOS | Menu-bar icon (template image, follows light/dark) | Electron `setLoginItemSettings`; Tauri autostart plugin (LaunchAgent) |
| Linux | AppIndicator; needs an extension on GNOME | Electron writes `~/.config/autostart/<id>.desktop` itself (no built-in API); Tauri autostart plugin |

All three are off by default. On Linux, turning on close-to-tray first checks that a tray is available, otherwise
closing the window would leave an invisible app running.

### 10.6 Language and wording (fourth pass)

English only at first, but every visible string moves into `claude-ui/src/strings/en.ts` behind a `t(key)` helper,
with a check script that fails on missing or unused keys (P36). Numbers, sizes and dates already go through `Intl`;
plurals use `Intl.PluralRules`; layout uses logical CSS properties so a right-to-left language needs no rework.
Wording rules: plain verbs on buttons ("Start", "Allow once"), no internal names in messages, and every error says
what to do next.

---

## 11. Delivery plan (reviewable PRs)

| PR | Content | Done when | Status |
|---|---|---|---|
| **1** | This plan and the whole shared UI: design system, layout, command palette, every view on the mock bridge, Help center with the bundled docs (P29, section 5.7), browser preview, screenshots | Builds, unit tests, UI smoke + a11y + contrast pass, screenshots in `docs/screenshots/claude-desktop/` | Done: merged with PR #19 (`23df4fc`, 2026-11-24); `claude-ui` 356 tests pass on 2026-12-07 (`HistoryTest/runs/2026-12-07_211759Z_claude-ui_bed7bea`) |
| **2** | `claude-electron`: main process, preload bridge, supervisor for all services, proxy/runtime clients, streaming chat, models, settings, keychain | Electron unit tests + headless Electron smoke under Xvfb | Done: built in PR #19, then retired by N5 on 2026-11-24 (last at `4f9662b`, answers frozen in `claude-rust/parity/frozen-electron.json`) |
| **3** | `claude-rust`: Tauri commands mirroring the bridge, supervisor, scanner, keychain, config | `cargo test`, `cargo clippy -D warnings`, Tauri build on Linux | Done: PR #19; `claude-rust-core` tests pass in `HistoryTest/runs/2026-12-07_211211Z_runtime_d794d28` |
| **4** | Features that need the shells: approvals inbox wiring, diagnostics bundle, settings transfer, Studio import (P48), first-run wizard (section 5.5), engine tuning re-apply (idea 45), orphan check (section 4.8) | Feature tests per item, in both shells | Done: PR 4a/4b/4c in PR #19; the two Windows path rules were tested on the owner's PC on 2026-11-24 |
| **5** | Packaging and release: icons, installers with bundled service binaries (P52), Electron fuses (section 9.3), SBOM, signing hooks, update feed (section 10.4), release workflow | Unsigned installers build in CI; signing waits for the owner's certificates | [x] Closed 2026-12-12 (partial-row review): unsigned installers with bundled services, fuses, SBOM and the release workflow are built; NSIS and MSI recorded on the PC. remaining work: PRC-65, PRC-66 in the [closure page](../roadmap/PARTIAL-ROW-CLOSURE-2026-12-12.md). Earlier status: Partial: unsigned installers with bundled services, fuses, SBOM and workflow built (NSIS and MSI on the owner's PC, `HistoryTest/runs/2026-11-24_075427Z_claude-rust_fe2b6a8`); GitHub Actions has queued every run since 2026-11-19 without starting it, so the CI build part is not met |
| **6 (optional)** | Additive backend APIs from §8 (event stream, token ledger, approval hook) | Proxy/gateway tests, reviewed separately | Done: `GET /nexus/events` (`crates/nexus-proxy/src/events.rs`), `GET /nexus/metrics/tokens` (`ledger.rs`) and the gateway approval hook (`packages/mcp-gateway/src/host/approvals.ts`), each with its own tests |

Status of PR 5 on 2026-11-24: icons, unsigned installers for both shells with the gateway and the service programs
bundled (P52, SHA-256 in `package-manifest.json` and `SHA256SUMS`), the Electron fuses of section 9.3 (read back from
the packed binary and checked by `claude-electron/test/package-check.mjs`), a CycloneDX SBOM per installer
(`scripts/desktop-sbom.mjs`) and the workflow `.github/workflows/claude-desktop.yml` (Linux and Windows) are done.
Signing hooks are a marked TODO in the workflow and the update feed of section 10.4 waits for them, because both need
the owner's certificates and keys.

Added to PR 4 on 2026-11-24, from a review of the first-run code: the native confirmations must show everything that
decides what runs. Today a dialog holds at most 12 lines of 300 characters, and a settings save lists at most 8
sensitive changes, so a very long change is shown in part (its digest and its Activity entry cover all of it). With
the approvals inbox, every sensitive change is shown in full (further pages of the dialog, with the allow button on
the last page, and long lines wrapped instead of cut), or a save that cannot be shown in full is refused. On Windows
the engine state file rule also refuses a junction on the way and a path without a drive letter; both are tested on
the owner's Windows PC.

Done on 2026-11-24 for the dialogs (PR 4c): both shells page and wrap every confirmation and refuse one that
needs more than 8 pages; the approvals inbox in Activity and the "Left running from last session" offer on Home are
built. The two Windows rules were added on 2026-11-24 after the first Windows run of PR 4 (both shells refuse a
path without a drive letter and any path that is not the file's real path) and are tested on the owner's PC.

### 11.1 Later phases (after the first release)

| Phase | Content | Status |
|---|---|---|
| **7** | Chat Workspace with read tools and diff-reviewed edits (P22, P51), API playground (P30). **Done 2026-11-24** (commit `cde528c`): the API view and the Chat › Workspace drawer, see [`features/claude-desktop.md`](../features/claude-desktop.md) section 2. | Done (`cde528c`) |
| **8** | Connections: P2P-AI gateways and OpenAI-compatible providers (P26), P2P-AI node helper (P27). **Done 2026-11-24** (commit `d2c04e2`): the Connections view with its own switch and the node helper card. Using a connection for chat is a later step; for now a connection can be saved and tested. | Done (`d2c04e2`) for the phase as defined: save and test a connection |
| **9** | Missions with acceptance checks (P24) and sandboxed runs (P23). **Done 2026-11-24** (commit `84c67bb`): Workflows › Missions with plain-text acceptance checks that fail closed; the Sandboxed runs card stays off until a sandbox adapter exists. | [x] Closed 2026-12-12 (partial-row review): Missions with acceptance checks are done (`84c67bb`). remaining work: PRC-67 in the [closure page](../roadmap/PARTIAL-ROW-CLOSURE-2026-12-12.md). Earlier status: Partial: Missions done (`84c67bb`); the Sandboxed runs card is still off (`claude-ui/src/views/Workflows.tsx`) |
| **10** | Tool-share connector (P28) once the P2P-AI gateway side lands. **Shown as planned 2026-11-24** (commit `520397d`): Tools › Share (planned) previews what would be offered or held, behind a disabled switch with a Planned badge; the connector itself waits for the P2P-AI gateway side. | **Done 2026-12-08**: runtime `tool_share_connector.rs` (`/v1/nexus/p2p/control/tool-share*`, long-poll, approval gate for write/destructive and `ask_owner` calls, egress check on results) and Tools › Share (`ToolShare.tsx`); real P2P-AI gateway e2e 25/25 (`HistoryTest/runs/2026-12-08_204620Z_tool-share_f4441f6`). Feature page `docs/features/tool-share-connector.md`. Left: desktop click-through with a second machine's agent run (PC check 17, NR-21a) |
| **11** | Tags in the Models view (`UNX-DSK-01`, accepted 2026-11-25): badges, evidence drawer, unknown and user labels, detected format and disagreements, found-on-this-computer groups, licence and integrity, taxonomy filters, offline switch. See section 11.3. Not started. | Done: `claude-ui/src/views/Models.tsx` implements `DR-01`..`DR-08` and `DR-28` against the tag routes (bridge `models.inspect`/`explain`/`taxonomy`/`label`); covered by `claude-ui` tests (356 pass, `HistoryTest/runs/2026-12-07_211759Z_claude-ui_bed7bea`) |

Each PR updates `docs/CHANGELOG.md`, `docs/SECURITY-LOG.md`, the feature/command/configuration pages, and archives its
test runs under `HistoryTest/runs/`.

Fourth pass: this project's work goes to one branch, so PRs 1–5 arrive as one pull request with one commit (or a
small group of commits) per row, each reviewable on its own. The Help center moved from phase 7 into PR 1 because the
bundled docs need only a build step.

### 11.2 One universal app (after the current work; added 2026-11-23 at the owner's request)

The owner asked for the two variants to become **one universal NEXUS Desktop** once the current goals (PRs 1–5 and
the pull request) are finished, instead of two separate desktop apps. Two variants were a sound way to start: they
share one interface (`claude-ui/`), and building the privileged side twice, kept equal by the parity fixtures, shows
which shell holds up on each system. They are not a good end state: every feature is built, tested, documented and
released twice.

**Recommendation: one app on the Tauri shell and the Rust core** (`claude-rust/`), with `claude-ui/` unchanged.

| Reason | Detail |
|---|---|
| Patching | The system's own webview gets security fixes with system updates. An Electron app ships its own Chromium and Node.js, so every Chromium security fix needs a new app release. |
| Attack surface | No Node.js inside the app; the privileged code is one Rust crate that is already reviewed and parity-tested. |
| Size and memory | Smaller installers and lower memory use, measured on the release builds at the gate below rather than assumed. |
| Same language as the services | `nexus-proxy` and `nexus-runtime` are Rust, so the core can later share their crates instead of re-declaring their types. |
| Less code | The merge removes `claude-electron/src/main` rather than adding anything new. |

**Changed 2026-11-24 by the owner: the Tauri app is the universal app from now on.** To save time and usage, new
work goes only into `claude-rust/` (and `claude-ui/`); the Electron variant is frozen as it stands at PR 5 (no new
features, no new tests, no CI builds; it stays in the repository as a reference until step U4 removes it). A feature
check on 2026-11-24 found nothing to port: the Rust core answers every bridge method the Electron shell has (39
names against 37, the extra two being file names), with the same PR 4 features (first-run wizard, Studio import,
approvals inbox, paged confirmations, left-running offer) and the same parity-tested rules. The one thing only the
Electron variant can do is run the MCP gateway without a separately installed Node.js (gate check 2), so that is
the first task of the new order:

| New step | What | Done when | Status |
|---|---|---|---|
| N1 | Gateway without a system Node.js: a Node.js single-executable (SEA) build of the gateway bundle per system, bundled as a Tauri resource and started by the supervisor instead of `node gateway.js`, with its SHA-256 in the manifest | The installed deb and the Windows installer run the gateway on a machine without Node.js | Done: `claude-rust/scripts/build-gateway-sea.mjs`; the Windows installer's gateway ran without Node.js on the owner's PC (`HistoryTest/runs/2026-11-24_075427Z_claude-rust_fe2b6a8`) |
| N2 | U2 now: final name **NEXUS Desktop** and bundle id (section 12), first run imports from `dev.nexusengine.claude-electron` and `dev.nexusengine.claude-rust` including the vault with the person's approval | Import tested from both on Linux and Windows | [x] Closed 2026-12-12 (partial-row review): bundle id, program name and settings import built and tested on Linux. remaining work: PRC-68, PRC-69 in the [closure page](../roadmap/PARTIAL-ROW-CLOSURE-2026-12-12.md). Earlier status: Partial: id, program name and settings import built and tested on Linux; the Windows import check is in the PC pass list; vault import stays a follow-up the owner can ask for |
| N3 | Windows installer (NSIS) of the Tauri app on the owner's PC, then macOS when a Mac is available | Recorded runs | [x] Closed 2026-12-12 (partial-row review): Windows NSIS and MSI recorded on the owner's PC. remaining work: PRC-70 in the [closure page](../roadmap/PARTIAL-ROW-CLOSURE-2026-12-12.md). Earlier status: Partial: Windows NSIS and MSI recorded on the owner's PC (`2026-11-24_075427Z`); macOS needs a Mac |
| N4 | Signing and the update feed (section 10.4), when the owner supplies certificates and keys | Signed install and update tested | [x] Closed 2026-12-12 (partial-row review): signing (`signing.mjs`) and the updater (`update-signing.mjs`) built and tested with throwaway keys. remaining work: PRC-71 in the [closure page](../roadmap/PARTIAL-ROW-CLOSURE-2026-12-12.md). Earlier status: Partial: signing (`signing.mjs`, self-signed path from PR #21) and the updater (`update-signing.mjs`) are built and tested with throwaway keys; a release certificate and the update feed host come from the owner |
| N5 | Remove `claude-electron/` (U4) and the parity cases that only served it | One app, one set of docs | Done: `claude-electron/` removed 2026-11-24 |

N1 was built on 2026-11-24 (`claude-rust/scripts/build-gateway-sea.mjs`, the bundled-program rule in the Rust supervisor).

N2 was built on 2026-11-24 with the owner's choice of a new neutral id: bundle id `dev.nexusengine.nexus-desktop`,
program `nexus-desktop` (`/usr/bin/nexus-desktop`), installers `nexus-desktop_<version>_<arch>.deb` and so on. The
first-run wizard imports the settings file of the Rust preview (`dev.nexusengine.claude-rust`) when it exists, else the
Electron version's. The vault and stored keys are **not** imported yet: neither preview was released, so no one has
data to carry over, and reading another app's key-store entry is its own security change (macOS asks the person; the
key must be re-sealed under the new app's key). It is kept as a follow-up for the owner to ask for, and is needed only
if a preview is ever given to people. Tested on Linux; the Windows run is part of N3.

N3 passed on 2026-11-24 on the owner's Windows 11 PC at `fe2b6a8`: clippy and 143 tests, NSIS and MSI installers from
a clean tree with the gateway and services inside (contents and hashes checked without installing), the
single-executable gateway runs and fails closed without settings, both installers NotSigned as expected
(`HistoryTest/runs/2026-11-24_075427Z_claude-rust_fe2b6a8`). macOS waits for a Mac.

N4 was prepared on 2026-11-24 without keys: `package.mjs --sign` with `scripts/signing.mjs` signs and verifies on
Windows (signtool with a store or token certificate, or Azure Trusted Signing) and macOS (Developer ID and
notarisation), and refuses every incomplete setting. It is finished when the owner's certificate gives a signed
installer that verifies on a clean Windows machine. Signing in the GitHub workflow (a protected `desktop-signing`
environment with required reviewers, tag builds only) and update signing (the Tauri updater, minisign key, update
checks off by default) follow once the owner has chosen the signing service.

N5 was done on 2026-11-24 at the owner's request ("Continue with N3 and then N4 and then N5"), ahead of the gate's
signing check: `claude-electron/` is removed (the source stays in git history, last at `4f9662b`), the workflow
builds only the Tauri app, the window's interface no longer accepts the Electron preload transport, `desktop-sbom.mjs`
takes only `--shell tauri`, and the parity cases that came from the Electron main-process modules are replayed from
`claude-rust/parity/frozen-electron.json` (each input checked), so the Rust core is still held to the same answers.
The roadmap continues with every former Electron feature living in the Tauri app only.

On 2026-11-24, after N5, the owner asked to move the older desktop apps (the Electron Command Center, its Tauri
port and NEXUS Studio) into `deprecated/` and make NEXUS Desktop the default. That move is done: the root scripts
`npm run desktop:test`, `make desktop-test` and `make desktop` now run NEXUS Desktop, the `desktop` job in
`.github/workflows/ci.yml` tests it on every push and pull request, and the old apps' tests run from their new paths
(`npm run desktop:deprecated:test`, `make desktop-deprecated-test`). The folders `claude-ui/` and `claude-rust/` keep
their names. See [`deprecated/README.md`](../../deprecated/README.md).

Gate checks 1 and 5 shrink to the Tauri app alone (measured, not compared); check 4 is met.

**Gate before the Electron variant is retired** (every check archived in `HistoryTest/`):

- [ ] 1. The Tauri app passes the same end-to-end, accessibility (axe) and contrast checks as the Electron app on Windows
   (WebView2), macOS (WKWebView) and Linux (WebKitGTK), with the screenshots compared. *(2026-12-07: open; Linux
   and Windows click-throughs exist (desktop-parity-2), the axe/contrast comparison per webview is in the PC pass list,
   macOS needs a Mac.)*
- [x] 2. The MCP gateway runs without a separately installed Node.js: a Node.js single-executable build of the bundle for
   each system (section 4.9), or a Rust gateway once a maintained Rust MCP SDK covers what `packages/mcp-gateway`
   does. *(Met by N1, see the table above.)*
- [ ] 3. Signed installers and signed updates work for the Tauri builds on all three systems (section 10.4). *(Open: N4.)*
- [x] 4. Nothing is left that only the Electron variant can do. *(Met 2026-11-24, see above.)*
- [ ] 5. Install size, memory after an hour of use and cold start are measured for both variants and recorded.
   *(Open: the Tauri app alone is measured now that Electron is gone; listed for the PC pass.)*

If a check fails on one system only (for example an old WebKitGTK on some Linux distribution), the Electron build
stays for that system alone until the gap closes. It keeps using `claude-ui/`, so nothing else changes.

| Step | What happens | Done when | Status |
|---|---|---|---|
| U1 | Until the gate: both variants as now, kept equal by the parity fixtures. The first-run wizard's "import from the other app" (PR 4) is already the path that will carry settings over. | The gate's checks pass | Done: the owner made the Tauri app the universal app on 2026-11-24, ahead of the gate; the Electron variant was frozen and then removed (N5) |
| U2 | The Tauri app becomes **NEXUS Desktop** with its final bundle id (section 12). Its first run imports from both `dev.nexusengine.claude-electron` and `dev.nexusengine.claude-rust`. Chat history, saved workflows and prompts come too: with the person's approval the new app reads the old app's vault key from the keychain (macOS asks the person), decrypts the old vault and encrypts it again with its own key. The old files stay until the old app is removed. | Import tested from both variants on all three systems | [x] Closed 2026-12-12 (partial-row review): same scope as N2: id, settings import built; see N2. remaining work: PRC-72, PRC-73 in the [closure page](../roadmap/PARTIAL-ROW-CLOSURE-2026-12-12.md). Earlier status: Partial: same as N2 |
| U3 | A last Electron release shows an in-app notice and points its update feed at the universal app; then Electron builds stop. | Update path tested | Done: not needed, because no Electron build was ever released, so there is no Electron update feed to redirect |
| U4 | One release later: `claude-electron/` leaves the build and CI (it stays in git history), the CI matrix drops to one shell and the docs drop the variant pages. The parity fixtures stay, now checking the window's previews (`claude-ui/src/shared`) against the core; later those previews can ask the core over the bridge, so each rule exists once. | One app, one installer per system, one set of docs | Done: N5 and the move of the old apps to `deprecated/`; CI and docs carry one shell |

After the merge the repository keeps `claude-ui/` (the interface) and `claude-rust/` (the app: core and shell). A
rename of `claude-rust/` to a neutral name can happen in U4 if the owner wants one.

### 11.3 Universal `.nxm` requirements handed over (`UNX-DSK-01`, 2026-11-25)

The [universal `.nxm` plan](../roadmap/universal-nxm/07-nexus-parity-map.md) (page 07, section 5) asks this app for
`DR-01` to `DR-08` and `DR-28` in phase `UNX-P1`. Task `UNX-DSK-01` hands them over. Each one is either accepted into
this backlog or returned with a reason. All of them go to the **Models** view, except `DR-28`. The backend part they need
is the [tag routes](../features/unx-tag-routes.md) of the runtime (`UNX-API-01`, merged 2026-11-25):

- `GET /nexus/models/inspect` returns a full Tag Record in `tag_record`.
- `GET /nexus/models/list` returns `tag_summary`.
- `GET /nexus/models/explain` returns the evidence.
- `GET /v1/nexus/taxonomy` returns the pinned lists.

The app reaches these through new bridge methods with the usual limits (section 4.6). The UI never calls a service
directly.

| Id | Requirement (page 07) | Decision | Where and how | Waits on |
|---|---|---|---|---|
| `DR-01` | Badges for modality, tasks, features and roles, styled by trust | **Accepted**, phase 11 | Models › library cards. A badge's tone follows `trust`: derived is solid, declared is outlined, guessed is dashed and has the word "guessed". `verified` comes only from the local overlay. Colour is never the only signal (WCAG 1.4.1, section 9.5) | Nothing. `tag_record` exists |
| `DR-02` | Evidence drawer for every badge, one or two sentences | **Accepted**, phase 11 | A drawer opened from a badge. It shows `evidence[].saw` and the rule id, plus the fingerprint that matched, all read from `/nexus/models/explain`. The text is shown as plain text and never rendered as HTML (CWE-79) | Nothing |
| `DR-03` | Unknown models listed as unknown, a "help classify" action, user labels shown as user labels | **Accepted**, phase 11 | "Unknown" badge when `unknowns` holds `tasks`. "Help classify" writes a user label to the local overlay through a bridge method that requires approval. User labels get their own "You said" badge and never replace a derived tag | A bridge method for `LocalOverlay::set_user_label` (core side) |
| `DR-04` | Detected format, and any disagreement between the claim and the content | **Accepted**, phase 11 | The format badge comes from `sniff.format`, not from the extension. An `extension-mismatch` or `polyglot` finding shows a warning callout. Record `disagreements` are listed in the drawer | Nothing |
| `DR-05` | "Found on this computer", grouped by where it came from, without copying | **Accepted**, phase 11 | Extends the existing `models.scan` (shell scan of the person's folders). Groups follow `subject` and `provenance` (Hub cache, Ollama store, LM Studio, plain folder). Scanning stays read-only, and nothing is copied or moved | Library discovery (`UNX-LIB-*`) for the source labels; until then the group is the folder |
| `DR-06` | Fit label per model and per pipeline, with the reason | **Accepted**, later | A label ("fits in memory", "needs offload", "too large") with the reason, per card | The fit estimator (`UNX-FIT-*`) has no route yet. Until it has one, no label is shown, rather than a guess |
| `DR-07` | Licence, integrity and signer on every card, with unsigned files marked; refusal with guided conversion for unsafe formats | **Accepted in part**, phase 11 | The licence comes from `governance.license` and `license_flags`, and the integrity state from `format`/`integrity`. A class S2 format shows the registry's `guidance` text as the refusal message | The signer needs container signatures (`UNX-P2`). Guided conversion needs the sandboxed converter (`UNX-P2`). Both are shown as "Planned" until then |
| `DR-08` | Filters by task and modality from the backend taxonomy, never a hard-coded list | **Accepted**, phase 11 | The filter chips are built from `/v1/nexus/taxonomy` `lists.tasks` and `lists.modalities`, and show only values that occur in the library. Hub ids are mapped to display names in one table that the build checks against the taxonomy | Nothing |
| `DR-28` | One offline switch and a visible indicator; no telemetry, stated plainly | **Accepted**, phase 11 | Settings › Privacy gets one "Offline" switch. It stops catalog search, pulls, update checks and connections, and the shell enforces this by refusing those bridge methods. A status-bar indicator shows "Offline". Help and Settings say plainly: "NEXUS Desktop sends no telemetry." That statement is true today, and the offline smoke test (idea 55) keeps it true | Nothing. The existing "Offline demo replies" switch is a different thing (mock upstream) and keeps its name |

Nothing is returned. `DR-06` and part of `DR-07` are accepted but marked as waiting on backend work that does not
exist yet. Per section 5.3, the app shows nothing for them, or a "Planned" badge, and never a made-up value.

**Phase 11 (new): tags in the Models view.**

- Bridge: `models.inspect`, `models.explain`, `models.taxonomy` and `models.label`. `models.label` requires
  approval. All are allow-listed and size-capped like the rest of section 4.6.
- UI: `DR-01` to `DR-05`, `DR-07` (licence and integrity part), `DR-08` and `DR-28`.
- Tests: a bridge contract test for each method, a view test with recorded responses from the runtime test
  `crates/nexus-runtime/tests/tag_routes.rs`, and an axe pass on the drawer and badges.
- Security:
  - Tag text is untrusted (it comes from model files) and is always shown as text.
  - The file path goes only to the runtime, which confines it (CWE-22).
  - The offline switch is enforced in the shell, not only in the UI (NIST SC-7).

### 11.4 Universal composite and hub requirements handed over (`UNX-DSK-02`, 2026-11-26)

Task `UNX-DSK-02` hands over the second batch of page 07, section 5 requirements: `DR-09` to `DR-12`
(composition) and `DR-31` to `DR-33` (hub, size choice, conversion). The same rules as section 11.3 apply:
everything goes to the **Models** view, the UI never calls a service directly, and untrusted text from model
files and the Hub is always shown as text, never rendered. The backend pieces these views consume already
exist as runtime routes: the composite operate route with its ledger and rollback (`UNX-CMP-04`, `UNX-CMP-06`),
the capability-diff grammar (`UNX-DET-08`), the taxonomy route (`UNX-API-01`), the offline-gated Hub lookup
(`UNX-DET-10`), the fit estimate (`UNX-DET-13`, source done), the convert route with `fidelity_report` and the
`UNX-QA-12` fidelity gate, the job registry with progress and resume (`UNX-RUN-20`), and the conversion lineage
ledger. Where a piece is only partly built, the app shows a "Planned" badge or nothing, never a made-up value
(section 5.3).

| Id | Requirement (page 07) | Decision | Where and how | Waits on |
|---|---|---|---|---|
| `DR-09` | A composition view: parts of a composite, their roles, what is bound, what is missing to unlock a capability | **Accepted**, later phase (after phase 11) | Models › a composite card opens the composition view. Parts and roles come from the composite inspect payload; the bindings table renders the `component:<id>:<role>` records; "missing to unlock" is computed from the diff grammar (`binding:`/`pipeline:` records) and shown as plain-language gaps ("add a speech recogniser to unlock voice conversation") | Nothing. The composite routes and the diff grammar exist |
| `DR-10` | An "add to this model" flow that shows the capability diff before the change, and a history with roll back | **Accepted**, later phase | The flow calls the composite operate route in a dry-run shape first where the route offers one, and always renders the returned diff records before the confirm button. History is the ledger (`ledger.entries`), one row per generation with its diff and rollback action; roll back calls the operate route's rollback and is disabled while a job holds the composite | Nothing. Ledger, rollback and the diff grammar exist |
| `DR-11` | Linked versus packed shown in plain words with the disk cost | **Accepted**, later phase | The composition view footer states the storage mode in words ("linked: uses the files where they are" / "packed: copies everything into one file") with the byte figures for both options before the person chooses. Figures come from the composite inspect payload; if the route cannot produce them the choice stays at its default and the words say so | A storage-figure field in the composite inspect payload; until then the cost line is omitted rather than estimated |
| `DR-12` | Deleting a shared part warns which pipelines lose a capability | **Accepted**, later phase | Before the delete is confirmed, the client lists from the composite's pipelines the ones whose steps reference the component (`pipeline:<id>:<capability>:<stages>` records) and shows each with the capability it would lose. The confirm button names the count ("remove and break 2 pipelines?") | Nothing. The pipeline records exist in the directory |
| `DR-31` | Hub search with the same task filters; licence, size and safety class shown before a download starts; downloads show progress and can resume | **Accepted in part**, later phase | Search reuses the phase 11 filter chips (`/v1/nexus/taxonomy`) and the result card shows licence (`governance.license`), size and the safety class with the registry guidance text before any download. Downloads run as jobs (`UNX-RUN-20`) with progress events and resume after restart, shown in the Jobs drawer. The offline switch (section 11.3, `DR-28`) hard-stops search and download at the shell, and the lookup follows the runtime's offline-gate order (`UNX-DET-10`) | Hub metadata for the pre-download card needs the runtime Hub lookup route to return licence and safety class; until it does, the card shows "licence unknown" instead of a blank |
| `DR-32` | A size choice in plain words (small, balanced, large) with the numbers on demand | **Accepted**, later phase | Model cards and the run dialog offer the three-word choice; "show numbers" expands the exact figures (bytes, parameter counts) from the fit route. The words map to fixed byte bands from the fit estimate, never to a hard-coded per-model table | The fit route (`UNX-DET-13`) exists in source; until its measured-load comparison lands the numbers panel is labelled "estimate" in the same terms the route uses |
| `DR-33` | A conversion wizard that shows the lineage and the fidelity report before the result is used | **Accepted**, later phase | The wizard walks: source (safety class shown, S2 sources only via the sandboxed converter, `UNX-SEC-03`), settings (policy and group size with plain words), then a review page rendering `fidelity_report` (compression, mean cosine similarity, per-layer metrics) and the `fidelity_gate` verdict before the result is usable. A held conversion shows the gate reason and requires the explicit "accept low fidelity" choice. The wizard links the lineage entry id and offers to open the history (DR-10) | Nothing. The convert route, the gate, the lineage ledger and the sandboxed converter route exist |

Nothing is returned. `DR-11` and the hub-metadata part of `DR-31` are accepted but wait on small backend fields;
per section 5.3 those specific lines stay hidden or read "Planned" until the fields exist. The composition view,
the wizard and the hub card follow the established layout (library cards, drawers, the Jobs drawer) with the
existing tokens; no new visual language is introduced.

**Later phase (new): composites, hub and conversion in the Models view.**

- Bridge: `models.compose.operate`, `models.compose.history`, `models.convert`, `models.jobs.watch` and
  `models.hub.search`. All allow-listed and size-capped like section 4.6; `models.convert` and any operate call
  that changes a composite require approval.
- UI: `DR-09` to `DR-12`, `DR-31` to `DR-33` per the table above.
- Tests: a bridge contract test per method, a view test with recorded composite/convert responses from
  `crates/nexus-runtime/tests/runtime_integration.rs`, a resume test for the download job (state file round trip),
  and an axe pass on the wizard steps.
- Security:
  - Hub titles, model-card text and licence fields are untrusted and shown as text (CWE-79).
  - The wizard never displays or passes raw paths; it passes model names, which the runtime confines (CWE-22).
  - Download and convert jobs are cancellable and their progress events are rate-limited by the bridge.

### 11.5 Backends, loaded components, chat media, retrieval, exposure, adapters and the API playground (`UNX-DSK-03`, 2026-11-26)

Task `UNX-DSK-03` hands over the third batch of page 07, section 5 requirements: `DR-13` to `DR-17` and
`DR-34` to `DR-37`. The same rules as sections 11.3 and 11.4 apply: everything goes to the **Models** or
**Settings** views, the UI never calls a service directly, untrusted text from model files, manifests and the
Hub is always shown as text (never rendered), and where a piece is only partly built the app shows a
"Planned" badge or nothing - never a made-up value (section 5.3). The backend pieces these views consume
already exist as runtime routes: the backend catalog with the embedded health evaluation and per-backend
`unlocks` (`UNX-API-04`), the installed-backends registry and its pure install plan (`UNX-RUN-23`), the
isolation profiles report (`UNX-RUN-03`), the helper and backend process views (`UNX-RUN-02`, `UNX-RUN-24`),
the capability router state with pin/unload and eviction plans (`UNX-RUN-04`), the chat media parts and the
streamed media upload with file-handle outputs (`UNX-API-05`, `UNX-API-14`), the embeddings and rerank routes
(`UNX-API-05`), the store scan (`UNX-FMT-05`/`UNX-DET-14`), the fit estimate (`UNX-DET-13`), the adapter
validation route (`UNX-RUN-15`), the speculative preview (`AG-01..04`), the management guard and the
P2P-AI token posture (`UNX-API-06`), the generation schema route (`UNX-API-13`) and the declared API surface
(`UNX-API-14`). Where a piece waits on a backend phase, the table says so and the UI reads "Planned".

| Id | Requirement (page 07) | Decision | Where and how | Waits on |
|---|---|---|---|---|
| `DR-13` | Backends page: installed engines, versions, health, isolation state, what each unlocks, and every process that is running | **Accepted**, later phase | Models › Backends lists every declared backend with its health verdicts from `GET /v1/nexus/backends` (`backend_health`: `policy-loopback`, `host-gpu`, `host-memory`, `identity-digest`, each naming subject and verdict, `unlocks` naming what the backend enables in plain words), the installed registry from `GET /v1/nexus/backends/installed` (versions, digests, `active`/`quarantined` states shown with the honesty the registry persists), the isolation layers from `GET /v1/nexus/isolation` (enforced layers ticked, declared-only layers shown with the mechanism that owns them), and running processes from `GET /v1/nexus/helpers` and the supervisor state (ids and pids only, never paths or arguments). The catalogue's descriptor-pending rows read "declared - not yet installable" exactly as `UNX-D6` records it | Nothing. The catalog, installed registry, isolation and helpers routes exist |
| `DR-14` | Loaded-components panel: what is in GPU memory and main memory, what will be evicted next, pin and unload | **Accepted in part**, later phase | Models › Loaded shows the router's component bookkeeping from `GET /v1/nexus/router/state` (per-component resident state, priority, policy) with pin and unload calling the components route; "what will be evicted next" renders `POST /v1/nexus/router/plan` (dry-run) as an ordered list with each victim named. Byte figures carry the router's own numbers, never client-side arithmetic | The router's apply is bookkeeping-only (`UNX-RUN-04`): the panel labels resident figures "planned" until the engine wiring lands, and the eviction list is headed "plan" |
| `DR-15` | Image attach, paste and drag in chat, with a clear indicator when the chosen model cannot see | **Accepted**, later phase | The chat composer attaches images by paste, drag or the file picker through `POST /v1/nexus/media/upload` (streamed, digest-keyed) and references them by the returned file handle; the request renders `image_url` parts exactly as `/v1/chat/completions` accepts them (data: URL or runtime file handle, never a foreign scheme - the route refuses those with a fixed reason). The "cannot see" indicator compares the chosen model's record tasks (`image-text-to-text` or a vision role) with the attached media kind and states it in words before send | The vision decode itself stays with `UNX-RUN-16`; until it lands the indicator reads "this model cannot see images" and the parts still pass through untouched (`UNX-API-14` passthrough) |
| `DR-16` | Embedding and rerank model choice in retrieval settings; sources shown under answers | **Accepted in part**, later phase | Settings › Retrieval lists embedding and rerank candidates from the store scan and the tag records (`/nexus/models/stores`, the records' task labels), sends the choice with `/v1/embeddings` and `/v1/rerank`, and remembers it per session. "Sources under answers" is the retrieval view of `UNX-RUN-14` and reads "Planned" until that lands | The sources-under-answers rendering waits on `UNX-RUN-14` (documents, chunking, the vector index and citations) |
| `DR-17` | Exposure settings for the local API: keys, hosts, off by default, with a warning when leaving loopback | **Accepted**, later phase | Settings › Exposure shows the runtime's actual posture as `GET /v1/nexus/offline` reports it (policy state, blocked-attempt count): management routes behind the `UNX-API-06` guard (token set or unset, constant-time compared, cross-origin refused), the P2P-AI profile's bearer token and allow-listed routes when on, and the bind host. Exposure is off by default; turning it beyond loopback requires the explicit warning dialog (naming what loopback means and what changes), and the shell never stores a key it was not given | Nothing. The guard, the token posture and the loopback default exist |
| `DR-34` | Per model: the adapters that fit it, a draft-model choice and a concurrency setting | **Accepted in part**, later phase | A model card's "Adapters" pane runs `POST /v1/nexus/adapters/validate` for the paired safetensors in the store and lists each with the route's named refusal (rank, target, width, vocabulary) or its fit; a chosen adapter is attached per the hot-swap plan. The draft-model choice shows the draft vocabulary check result before it is used; concurrency is a plain three-word choice backed by the runtime config | The decode-loop wiring of adapters lands with the `N3` speculative integration (`UNX-RUN-15` stays Partial); until then the pane labels applied adapters "validated, not yet wired" |
| `DR-35` | Documents dropped into a chat, with extraction progress and a plain note for pages that could not be read | **Accepted in part**, later phase | Dropping documents uses the same streamed upload as images (`POST /v1/nexus/media/upload`, `UNX-API-14`) and lands in the composer as a file handle with its digest; progress uses the Jobs drawer (`UNX-RUN-20`). Extraction, chunking, recognition of scanned pages via `nx:ocr` and citations are the `UNX-RUN-14` surface and read "Planned" | `UNX-RUN-14` (extraction, chunking, the vector index, citations) and the `nx:ocr` capability |
| `DR-36` | Search images by text | **Accepted in part**, later phase | The Retrieval settings gain an image-search switch beside `DR-16`'s model choices; the switch reads `GET /v1/nexus/api/surface` and the records' task labels to know when a backend serves `image-feature-extraction`, and until then it reads "Planned" - the search itself is the image-embedding surface of `UNX-RUN-16` | `UNX-RUN-16` (vision encoder backend). The switch reads "Planned" until a backend serves `image-feature-extraction` |
| `DR-37` | A schema field for constrained output, and the API playground kept in step with new routes and dialects | **Accepted**, later phase | The chat composer's advanced pane exposes the schema field as a JSON text box validated against `GET /nexus/generation/schema` (the neutral schema, the refused-list and the `?resolve=` aliases render beside it as help), and the request shows the route's named refusal when a parameter is outside the supported subset. The API playground reads `GET /v1/nexus/api/surface` (the declared route table: placement per modality, per-route body limits, streaming and output kind) so a new route or dialect appears without a client release | Nothing. The schema route and the declared surface exist |

Nothing is returned. `DR-14` (resident figures), `DR-16` (sources under answers), `DR-34` (wired adapters),
`DR-35` (extraction and citations) and `DR-36` (the search itself) are accepted in part and wait on named
backend phases; per section 5.3 those specific lines stay hidden or read "Planned" until the fields and
routes exist. Every view follows the established layout (library cards, drawers, the Jobs drawer, the
Settings sections) with the existing tokens; no new visual language is introduced.

**Later phase (new): backends, retrieval and the playground in the Models and Settings views.**

- Bridge: `models.backends.watch`, `models.components.watch`, `models.adapters.validate`, `models.retrieval.configure`,
  `models.exposure.configure`, `models.playground.surface` and `models.playground.schema`. All allow-listed and
  size-capped like section 4.6; `models.exposure.configure` (any change beyond loopback) requires approval, and
  every bridge method passes untrusted text as text.
- UI: `DR-13` to `DR-17`, `DR-34` to `DR-37` per the table above.
- Tests: a bridge contract test per method, view tests with recorded responses from
  `crates/nexus-runtime/tests/runtime_integration.rs` (the backends catalog with health, the installed registry,
  the isolation report, the router plan, an adapter refusal, the generation schema, the declared surface), a
  "cannot see" indicator test over records with and without vision tasks, and a test that the playground never
  offers a route the declared surface does not carry.
- Security notes: untrusted text as text (manifests, health reasons, refusal reasons, isolation notes), no raw
  paths anywhere (the registries and routes report relative handles only, `CWE-200`), approval-gated exposure
  changes, and the offline switch hard-stops every retrieval call that would leave the machine.


### 11.6 Voice, read-aloud and audio or video in chat (`UNX-DSK-04`, 2026-11-26)

Task `UNX-DSK-04` hands over the fourth batch of page 07, section 5 requirements: `DR-18`, `DR-19` and
`DR-38`. The rules of sections 11.3 to 11.5 apply unchanged: everything goes to the **Chat** view (with the
recording state in the composer), the UI never calls a service directly, untrusted text from model files,
refusal reasons and backend answers is always shown as text (never rendered), and where a piece waits on a
backend phase the app shows a "Planned" badge or nothing - never a made-up value (section 5.3). Per review
F-G33 the always-visible recording state belongs to the desktop (this handover), and the backend side of the
gate is that any runtime-driven recording reports its state on the event stream - the runtime never holds a
hidden recording. The backend pieces these views consume already exist as runtime routes: the streamed media
upload with digest-keyed file handles (`UNX-API-14`), the OpenAI audio shapes with their honest
`backend-unavailable` refusals (`UNX-API-07`), the voice-cascade plan with the consent gate
(`UNX-RUN-07`), the audio/video task vocabulary and the "cannot hear or watch" inputs
(`UNX-RUN-17`), the media safeguards and consent records (`UNX-SEC-07`), the generation records
(`UNX-SEC-08`) and the Jobs drawer events (`UNX-RUN-20`). Where a piece waits on a backend phase, the
table says so and the UI reads "Planned".

| Id | Requirement (page 07) | Decision | Where and how | Waits on |
|---|---|---|---|---|
| `DR-18` | Microphone input with an always-visible recording state; file transcription | **Accepted in part**, later phase | The chat composer gains a microphone button whose recording state (recording, elapsed time, level) is always visible while active and never collapses into the composer - moved here per review F-G33; when a recording is backed by a runtime job, progress rides the Jobs drawer (`GET /v1/nexus/jobs/events?since=<seq>`, `UNX-RUN-20`). Recordings upload through `POST /v1/nexus/media/upload` (streamed, digest-keyed, `UNX-API-14`) and file transcription calls `POST /v1/audio/transcriptions` exactly as the OpenAI shape defines (multipart `file` + `model`); the route's honest `backend-unavailable` refusal in the client error envelope renders as the chat error card - never a fake transcript | The speech backend is user-installed (`UNX-D6`): until a worker answers, transcription reads the refusal card and the button stays disabled after the first attempt; the decode lands with `UNX-RUN-06` |
| `DR-19` | Read-aloud and a voice picker; hands-free conversation mode | **Accepted in part**, later phase | Read-aloud sends the assistant's reply to `POST /v1/audio/speech` (JSON `model` + `input` + `voice`, `UNX-API-07`) and plays the returned audio; the voice picker lists the Piper voice pairs the store scan finds (the `UNX-FMT-10` voice-pair reader supplies the names) and remembers the choice per session; hands-free mode drives `POST /v1/nexus/voice/cascade` (`UNX-RUN-07`) and renders the plan's stage table honestly - a stage that awaits a backend or a model shows as waiting, not as done. Voice cloning is not offered in the picker at all: the cascade's consent gate refuses it, and the picker links to Settings › Media safeguards (`GET /v1/nexus/media/safeguards`, `UNX-SEC-07`) where the written consent step lives | The read-aloud audio waits on the `UNX-RUN-06` Piper worker; hands-free waits on the cascade stages executing (`UNX-RUN-06` workers + a loaded model); until then both read "Planned" and the picker shows only discovered voice pairs |
| `DR-38` | Audio and video attached in chat, with a clear indicator when the chosen model cannot hear or watch | **Accepted in part**, later phase | Audio and video attach through the same streamed upload as images (`POST /v1/nexus/media/upload`, digest-keyed handles; `UNX-API-14` passthrough keeps the bytes opaque to text stages); the request renders `input_audio` parts as `/v1/chat/completions` accepts them. The "cannot hear or watch" indicator compares the chosen model's record tasks with the attached media kind using the `UNX-RUN-17` task vocabulary from `GET /v1/nexus/av/contract` (`audio-text-to-text`, `video-text-to-text`): a model without the audio task reads "this model cannot hear audio" before send, exactly like `DR-15`'s "cannot see" rule; a video plan renders `POST /v1/nexus/av/plan`'s frame table and refusals as data (the either-fps-or-nframes rule is shown in the attach sheet, never guessed) | The decode waits on `UNX-RUN-17` (P6 half): until a conformant backend serves the binding the indicator always reads "this model cannot hear/watch" for attached media and the parts still pass through untouched |

Nothing is returned. `DR-18` (the transcription decode), `DR-19` (the read-aloud audio, the hands-free loop)
and `DR-38` (the audio/video decode) are accepted in part and wait on the named backend phases; per section
5.3 those specific lines stay hidden or read "Planned" until the workers and models exist. Every view follows
the established layout (the chat composer, the Jobs drawer, Settings sections) with the existing tokens; no
new visual language is introduced.

**Later phase (new): voice and chat media.**

- Bridge: `chat.media.attach`, `chat.transcribe.run`, `chat.speech.run`, `chat.cascade.plan`, `chat.av.indicator`.
  All allow-listed and size-capped like section 4.6; `chat.media.attach` passes file handles only (digest-keyed,
  never raw paths), and every bridge method passes untrusted text as text.
- UI: `DR-18`, `DR-19` and `DR-38` per the table above.
- Tests: a bridge contract test per method, view tests with recorded responses from
  `crates/nexus-runtime/tests/runtime_integration.rs` (the honest transcription refusal card, the speech
  refusal card, the cascade plan with its awaits and consent refusal, the av contract and plan refusals), a
  "cannot hear or watch" indicator test over records with and without the audio/video tasks, a test that the
  voice picker never offers voice cloning and links the consent step, and a test that the recording state is
  visible whenever a recording is active (accessibility: announced to screen readers, `DR-30`).
- Security notes: the microphone indicator is always visible and cannot be covered by content (the user must
  always know when audio is captured), recordings pass through the streamed upload (no raw paths, digest-keyed
  handles only), consent ids stay local and only ids leave the machine (`UNX-SR-22`), the generated-speech
  outputs carry generation records (`UNX-SEC-08`) with no strip option offered anywhere, and the offline
  switch hard-stops every media call that would leave the machine.


### 11.7 Create, jobs, gallery, inline media, safeguards and prompt help (`UNX-DSK-05`, 2026-11-26)

Task `UNX-DSK-05` hands over the fifth batch of page 07, section 5 requirements: `DR-20` to `DR-25` and
`DR-39`. The rules of sections 11.3 to 11.6 apply unchanged: everything follows the established views
(the Create view, the Jobs drawer, the Gallery, the chat composer, Settings sections), the UI never calls
a service directly, untrusted text from model files, refusal reasons and backend answers is always shown
as text (never rendered), and where a piece waits on a backend phase the app shows a "Planned" badge or
nothing - never a made-up value (section 5.3). The backend pieces these views consume already exist as
runtime routes: the image backend contract with its bounded schema, named refusals and the G4
"only parts that fit" rule (`UNX-RUN-09`), the image jobs with per-stage progress and the queue
(`UNX-API-08`, `UNX-RUN-08`), the job records and events (`UNX-RUN-20`), the streamed media upload with
digest-keyed handles (`UNX-API-14`), the generation records (`UNX-SEC-08`), the media safeguards and
consent records (`UNX-SEC-07`, with the page-08 §8.1 legal read fixing the gates), the media tools
through the gateway (`UNX-API-11`) and the prompt-help offer as pipeline data (`UNX-CMP-10`). Where a
piece waits on a backend phase, the table says so and the UI reads "Planned".

| Id | Requirement (page 07) | Decision | Where and how | Waits on |
|---|---|---|---|---|
| `DR-20` | A create surface for images: prompt, negative prompt, size, steps, seed, sampler, with only compatible adapters and control models offered | **Accepted**, render waits on the backend | The Create view reads `GET /v1/nexus/image/contract` (`UNX-RUN-09`) and renders the task table, the bounded fields (prompt at most 4096 chars, sides multiples of 64 in 64..=2048, steps 1..=150, cfg 1.0..=30.0, the A1111-compatible samplers) and the worker note as data; the send posts `POST /v1/nexus/jobs/image` (`UNX-API-08`) - a real queued job whose progress rides the Jobs drawer; a preflight can call `POST /v1/nexus/image/generate` (validate + plan, the same named refusals); a refused request renders the route's named refusals (for example `width-not-multiple-of-64:500`, `sampler-unknown:Magic (allowed: ...)`) as the refusal card - never a fake image. The adapters and control models are offered strictly by the contract's G4 rule: only parts whose declared fits include the chosen base are listed, a part that does not fit is shown with its `part-does-not-fit-base:` reason | The render waits on a conformant image backend (`UNX-D6`): until one answers, the job's honest refusal renders as "Planned"; the create surface itself needs nothing |
| `DR-21` | Canvas with mask brush for inpainting and outpainting | **Accepted in part**, later phase | The canvas is a desktop piece over the same `image-to-image` task: the init image uploads through `POST /v1/nexus/media/upload` (digest-keyed handle, `UNX-API-14`) and the mask brush produces a mask with the same bounded rules as the rest of the schema. The runtime's job schema does not yet carry the mask field, so the attach sheet says exactly that and keeps the mask brush disabled rather than sending a guessed request | The mask field and the img2img decode (`UNX-D6`): until both land the brush reads "Planned" and inpainting sends nothing |
| `DR-22` | Job list with progress, previews, cancel and retry | **Accepted** | The Jobs drawer lists `GET /v1/nexus/jobs`, polls `GET /v1/nexus/jobs/events?since=<seq>` (`UNX-RUN-20`) and renders per-stage progress with each kind's own unit (stages, jobs, renders, bytes, files). Previews start with `POST /v1/nexus/jobs/preview`, arrays appear as a parent with each child reported individually (`UNX-RUN-08`), cancel is `POST /v1/nexus/jobs/:job_id/cancel` (a cancel of a queued job drains it immediately; cancelling an array parent cascades to its children), retry is `POST /v1/nexus/jobs/:job_id/resume` for the `interrupted` jobs a restart leaves behind | Nothing - every cited route is mounted today |
| `DR-23` | Gallery: outputs with their full settings, "reuse settings", compare, export with or without embedded record | **Accepted in part**, later phase | The full settings ride the generation records (`UNX-SEC-08`): the gallery reads `GET /v1/nexus/media/generation-record` and verifies through `POST /v1/nexus/media/generation-record/verify`; "reuse settings" prefills the Create view from the record's settings; export without the embedded record is the plain media file, export with it bundles the record - the record itself is always kept (the no-strip rule) | The gallery index (a listing route over the store's outputs) is the later-phase piece; until it lands the drawer shows only per-job outputs |
| `DR-24` | Media results inline in chat when a tool produces them | **Accepted**, render waits on the backend | Tool answers from the gateway's media tools (`UNX-API-11`) render inline as text: the job id, its state, its progress and the note; the chat links to the Jobs drawer instead of duplicating it, and a tool's `isError` answer (the honest refusal) renders as the same refusal card as everywhere else - untrusted text is shown as text, never rendered | The render waits on `UNX-D6`; the inline rendering itself needs nothing |
| `DR-25` | Safeguard toggles for generated media with plain explanations; consent step for voice cloning that cannot be skipped | **Accepted** | Settings › Media safeguards reads `GET /v1/nexus/media/safeguards` and renders every rule with its plain explanation; a toggle posts `POST /v1/nexus/media/safeguards/toggle` and the route's refusal for a locked rule (`locked-core:<id> cannot be switched off (UNX-D10)`) renders as the row's explanation; presets apply through `POST /v1/nexus/media/safeguards/preset`. The voice-cloning consent step uses `POST /v1/nexus/media/consent` with `POST /v1/nexus/media/consent/revoke` and cannot be skipped: the gate refuses the job with `consent-required:<scope>` until the record exists | Nothing - every cited route is mounted today |
| `DR-39` | "Edit this image" with a text field; a sweep builder for batches and grids; "improve my prompt" and "describe this image" | **Accepted**, render waits on the backend | "Edit this image" posts the `instruction-editing` task of the same contract (`UNX-RUN-09`) through `POST /v1/nexus/jobs/image`; the sweep builder builds a job array with `POST /v1/nexus/jobs/array` (1..=64 items, each child a real conversion reported individually, `UNX-RUN-08`) and sets the device width with `POST /v1/nexus/jobs/queue/policy`; "improve my prompt" and "describe this image" read the composite's offer from `POST /v1/nexus/composites/prompt-help/plan` (`UNX-CMP-10`) - the offered pipelines arrive as pipeline data and a missing component arrives as the honest `not-offered:` reason, which the view renders as "this composite cannot do that yet because it holds no ..." | The render waits on `UNX-D6`; "describe this image" additionally waits on a composite that holds the complete vision path |

Nothing is returned. `DR-21` (the mask field and the decode), `DR-23` (the gallery index) and the renders
behind `DR-20`, `DR-24` and `DR-39` are accepted in part and wait on the named backend phases; per
section 5.3 those specific lines stay hidden or read "Planned" until the workers, the mask field, the
index and the models exist. Every view follows the established layout (the Create view, the Jobs drawer,
the Gallery, Settings sections) with the existing tokens; no new visual language is introduced.

**Later phase (new): create, sweeps and gallery.**

- Bridge: `create.submit`, `create.sweep.run`, `create.promptHelp.plan`, `gallery.settings.read`,
  `jobs.watch`, `safeguards.read`. All allow-listed and size-capped like section 4.6; the bridge passes
  file handles only (digest-keyed, never raw paths), and every bridge method passes untrusted text as text.
- UI: `DR-20`, `DR-21`, `DR-22`, `DR-23`, `DR-24`, `DR-25` and `DR-39` per the table above.
- Tests: a bridge contract test per method, view tests with recorded responses from
  `crates/nexus-runtime/tests/runtime_integration.rs` (the image contract fields, the generate named
  refusals, the queued image job that reports progress and cancels while queued, the array children
  reported individually, the prompt-help offer and its honest refusal, the safeguards toggle refusals
  and the consent gate), a "Planned" test that no render is ever drawn from a refusal, and a test that
  the G4 picker lists only fitting parts for every chosen base.
- Security notes: outputs and masks pass through the streamed upload (no raw paths, digest-keyed
  handles only, `UNX-API-14`), generated images carry generation records (`UNX-SEC-08`) with no strip
  option offered anywhere, the consent ids stay local and only ids leave the machine (`UNX-SR-22`), the
  safeguard toggles and the consent gate are enforced by the runtime routes (the desktop only renders
  their answers - never a local override), and the offline switch hard-stops every media call that
  would leave the machine.

### 11.8 Video, audio, workflows and workflow import (`UNX-DSK-06`, 2026-11-26)

Task `UNX-DSK-06` hands over the sixth batch of page 07, section 5 requirements: `DR-26`, `DR-27` and
`DR-40` (the batch spans `UNX-P6` and `UNX-P8`). The rules of sections 11.3 to 11.7 apply unchanged:
everything follows the established views, the UI never calls a service directly, untrusted text from
model files, refusal reasons and backend answers is always shown as text (never rendered), and where a
piece waits on a backend phase the app shows a "Planned" badge or nothing - never a made-up value
(section 5.3). The backend pieces these views consume already exist as runtime routes: the
video/audio-generation contracts with their documented limits (`UNX-RUN-10`), the video and audio
**jobs** with per-stage progress and cancel (`UNX-API-09`, `UNX-RUN-08`), the previews (`UNX-RUN-08`),
the image contract's G4 planner for the post-processing parts (`UNX-RUN-09`), the composite pipeline
rows as data (`UNX-CMP-03`, read through the operate `inspect` action) and the prompt-help offer
(`UNX-CMP-10`), and the pipeline table validation with its named per-stage refusals (the write path's
rules - `UNX-CMP-08`'s import machinery reuses it). Where a piece waits on a backend phase, the table
says so and the UI reads "Planned".

| Id | Requirement (page 07) | Decision | Where and how | Waits on |
|---|---|---|---|---|
| `DR-26` | Video and audio generation views with duration, frame rate and preview, and post-processing steps such as frame interpolation and upscaling | **Accepted in part**, render waits on the backend | The Create view's video and audio panels read `GET /v1/nexus/video/contract` and `GET /v1/nexus/audio/contract` (`UNX-RUN-10`) and render the documented limits as data (the duration cap 0.5..=30.0 seconds, the frame rate 1.0..=30.0 fps, the SVD frame counts 14/25, the motion and noise sliders' bounds); the send posts `POST /v1/nexus/jobs/video` / `POST /v1/nexus/jobs/audio` (`UNX-API-09`) - real jobs whose progress rides the Jobs drawer and whose cancel drains a queued job immediately; the preview rides `POST /v1/nexus/jobs/preview` like every other render; the completed artifact is named as a digest-keyed file handle with its generation record (`UNX-SEC-08`). Post-processing lists the parts the `UNX-RUN-09` G4 planner offers for the chosen base (upscalers and adapters that fit) and shows every non-fitting part with its `part-does-not-fit-base:` reason | The render waits on a conformant video/audio backend (`UNX-D6`); frame interpolation has no runtime contract yet and reads "Planned"; the views themselves need nothing |
| `DR-27` | Pipeline shown as a simple read-only graph; later a node editor | **Accepted in part**, node editor later | The read-only graph renders the composite's pipeline rows **as data**: `POST /v1/nexus/composites/operate` with the `inspect` action returns the identity tables (`UNX-CMP-03`), and the view draws one node per component id, one edge per stage step, and the pipeline's capability as the graph's label - never re-fetched prose. The prompt-help offer (`POST /v1/nexus/composites/prompt-help/plan`, `UNX-CMP-10`) renders as a second lane: the pipelines the composite **offers**, with an honest `not-offered:` reason for the ones it cannot serve | The node editor (editing, drag, connect) is the later-phase piece; the graph is read-only today |
| `DR-40` | Workflow import dialog with a compatibility report that names every step that cannot be mapped | **Accepted in part**, import lands with `UNX-P8` | The import dialog's compatibility report is real today as **named refusals**: importing a pipeline table rides the same validation the write path enforces (every stage must be a component id and consecutive stages must connect under the role contracts), and every failing stage arrives as the reason naming it (`pipeline '<id>' references unknown component '<id>'`, the role-contract refusal naming the two roles); the dialog renders each reason as one report line. The file-format half (reading ComfyUI workflow graphs into pipeline rows) lands with `UNX-P8` and reads "Planned" until then | The workflow-file reader (`UNX-P8`); the report machinery needs nothing |

Nothing is returned. `DR-26` (the render and frame interpolation), `DR-27` (the node editor) and `DR-40`
(the workflow-file reader) are accepted in part and wait on the named pieces; per section 5.3 those
specific lines stay hidden or read "Planned" until the workers and the reader exist. Every view follows
the established layout (the Create view, the Jobs drawer, the composite views) with the existing tokens;
no new visual language is introduced.

**Later phase (new): video views and workflow import.**

- Bridge: `create.video.submit`, `create.audio.submit`, `create.preview.run`, `workflow.graph.read`,
  `workflow.import.plan`. All allow-listed and size-capped like section 4.6; the bridge passes file
  handles only (digest-keyed, never raw paths), and every bridge method passes untrusted text as text.
- UI: `DR-26`, `DR-27` and `DR-40` per the table above.
- Tests: a bridge contract test per method, view tests with recorded responses from
  `crates/nexus-runtime/tests/runtime_integration.rs` (the video and audio contracts' documented limits,
  the video job's per-stage progress and queued-cancel, the honest render refusal card, the read-only
  graph over recorded pipeline rows, the prompt-help offer with its honest refusal, the compatibility
  report lines from the named stage refusals), a "Planned" test that no render or frame interpolation is
  ever drawn from a refusal, and a test that the post-processing list shows only fitting parts for the
  chosen base.
- Security notes: init images pass through the streamed upload (no raw paths, digest-keyed handles
  only, `UNX-API-14`), generated videos and audio carry generation records (`UNX-SEC-08`) with no strip
  option offered anywhere, the import report renders refusal text as text (never executed or rendered),
  and the offline switch hard-stops every media call that would leave the machine.

## 12. What needs the owner

- Code-signing certificates (Windows, Apple Developer ID) and an update-signing key, held by the owner; the apps
  build unsigned until then.
- Decided 2026-11-24: the older apps moved to `deprecated/` and NEXUS Desktop is the default
  ([`deprecated/README.md`](../../deprecated/README.md)). Removing them entirely is still open.
- An offline backup of the update-signing key (section 10.4).
- For the universal app (section 11.2): whether an Electron build stays for any system that fails the gate. (The
  final bundle id was decided on 2026-11-24: `dev.nexusengine.nexus-desktop`, a new neutral id.)

### 12.1 Names (proposal, easy to change later)

**Final (2026-11-24, owner's decision):** the universal app is **NEXUS Desktop** with the bundle id
`dev.nexusengine.nexus-desktop` and the program name `nexus-desktop`. The text below is the earlier proposal for the
two previews, kept for history.

Both apps ship as **NEXUS Desktop**; About shows the variant ("Electron" or "Rust"). Corrected in the fourth pass:
the bundle ids are `dev.nexusengine.claude-electron` and `dev.nexusengine.claude-rust`. The earlier proposal,
`dev.nexusengine.desktop`, is already used by the Studio Tauri wrapper, and the old apps use
`dev.nexusengine.commandcenter`, so the new ids clash with neither.

## 13. Deliberately not carried over

- The global Simple/Advanced switch and hidden duplicate cards (replaced by progressive disclosure).
- Capability counters and scale claims that have no live source (for example "16,860 capabilities", "5.00T swarm"):
  the runtime views show what its endpoints return and label the runtime Experimental.
- The drag-and-drop card layout editor: little value for its complexity; the sidebar order and collapsed state are
  remembered instead.
- A local HTTP server for the UI (Studio's `:11438`): IPC only.
- The swarm topology editor (`swarm-graph.json`): no service consumed it.
