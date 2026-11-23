# NEXUS Desktop redesign plan: `claude-electron/` and `claude-rust/`

**Status:** proposal for review, second pass (2026-11-23). The second pass (sections 2.3, 5.1–5.3, 7 rows P15–P36,
8 ideas 16–34, 9.1, 11.1 and 13) and the third pass (sections 2.4, 4.2–4.5, 5.4, 7 rows P37–P44, 8 ideas 35–44,
9.2, 10.1–10.2 and 12.1) were added at the owner's request to go deeper before building. Nothing in `desktop/`, `packages/nexus-desktop/` or the crates is changed
by this plan; the new apps live in new top-level folders and talk to the existing services over their HTTP APIs.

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

---

## 2. What I studied and what I found

### 2.1 Current NEXUS desktop surfaces (kept as they are)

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

- **Bridge interface** (`Bridge` in TypeScript): `services.*`, `proxy.call`, `proxy.stream`, `runtime.call`,
  `models.scan`, `catalog.*`, `config.*`, `secrets.*`, `approvals.*`, `events.on`, `app.*`. Each shell implements
  it; the UI never touches Node or Tauri directly. A `MockBridge` drives the browser preview, screenshots and UI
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

| Item | Linux | macOS | Windows | Notes |
|---|---|---|---|---|
| App data root | `~/.config/nexus-desktop/` | `~/Library/Application Support/nexus-desktop/` | `%APPDATA%\nexus-desktop\` | Created with owner-only permissions (`0700` / user ACL) |
| Config | `<root>/claude-desktop.json` | same | same | Schema-validated, written atomically (temp file + rename) |
| Audit log | `<root>/audit.jsonl` | same | same | Append-only, hash-chained, rotated at 5 MB, keeps 5 files |
| Conversations | `<root>/conversations/*.json.enc` | same | same | AES-256-GCM, key in the OS keychain; off switch keeps nothing |
| Service state | `<root>/services/nexus_state.db` | same | same | Passed to the proxy with `--db-path` |
| Logs | `<root>/logs/<service>.log` | same | same | Redacted on write, rotated, 7 days |
| Keychain | Secret Service | Keychain | Credential Manager | Service name `nexus-desktop`; values never leave the shell |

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
30. **Safe deep links** `nexus://view/<name>` that can only open a view, never run an action.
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

**Configuration**
13. One `claude-desktop.json` schema (version, services, connections, appearance, privacy, updates), documented
    key by key in `docs/configuration/`.
14. Per-service environment overrides shown in the UI, so people see what is actually in effect.

**Release**
15. Signed builds (Windows Authenticode, macOS notarisation, Linux AppImage + `.deb`/`.rpm`), SBOM (CycloneDX) per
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

This is design intent; formal compliance would need an assessment.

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

---

### 9.1 Definition of "ready for production release"

The apps are called release-ready only when every line below has archived evidence under `HistoryTest/runs/`:

- [ ] Unit tests (shared UI logic, Electron main, Rust core) pass; Rust `clippy -D warnings` and TypeScript strict
      type checks are clean.
- [ ] UI smoke on every view with the mock bridge, zero console errors, `axe-core` with no serious or critical issues,
      token contrast check passes in both themes.
- [ ] Headless Electron smoke (Xvfb) and a Tauri build on Linux start, show the window and reach a running proxy.
- [ ] Live run against real `nexus-proxy` (mock upstream) covering chat streaming, tools, memory and services.
- [ ] `npm audit`, `cargo audit`, `osv-scanner` and `gitleaks` clean or each finding recorded as an accepted risk.
- [ ] CSP verified at runtime (no violations), IPC allow-list tests, payload caps, path-confinement tests.
- [ ] Installers build for Linux, Windows and macOS; SBOM attached; checksums published; signing done with the
      owner's certificates (until then: "unsigned preview" label).
- [ ] Config migration from version to version, clean uninstall, and update path tested.
- [ ] Docs complete: feature, command and configuration pages, changelog, security log.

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

---

## 11. Delivery plan (reviewable PRs)

| PR | Content | Done when |
|---|---|---|
| **1** | This plan, shared UI skeleton (design system, layout, command palette, mock bridge), browser preview, screenshots | Builds, UI smoke + a11y pass, screenshots in `docs/screenshots/claude-desktop/` |
| **2** | `claude-electron`: main process, preload bridge, supervisor for all services, proxy/runtime clients, streaming chat, models, settings, keychain | Electron unit tests + headless Electron smoke under Xvfb |
| **3** | `claude-rust`: Tauri commands mirroring the bridge, supervisor, scanner, keychain, config | `cargo test`, `cargo clippy -D warnings`, Tauri build on Linux |
| **4** | Remaining views (Tools, Workflows, Memory, Runtime, Activity/Approvals), diagnostics, settings transfer | Feature tests per view |
| **5** | Packaging and release: icons, installers, SBOM, signing hooks, update feed, release workflow | Unsigned installers build in CI; signing waits for the owner's certificates |
| **6 (optional)** | Additive backend APIs from §8 (event stream, token ledger, approval hook) | Proxy/gateway tests, reviewed separately |

### 11.1 Later phases (after the first release)

| Phase | Content |
|---|---|
| **7** | Chat Workspace with read tools and diff-reviewed edits (P22), Help center (P29), API playground (P30) |
| **8** | Connections: P2P-AI gateways and OpenAI-compatible providers (P26), P2P-AI node helper (P27) |
| **9** | Missions with acceptance checks (P24) and sandboxed runs (P23) |
| **10** | Tool-share connector (P28) once the P2P-AI gateway side lands |

Each PR updates `docs/CHANGELOG.md`, `docs/SECURITY-LOG.md`, the feature/command/configuration pages, and archives its
test runs under `HistoryTest/runs/`.

## 12. What needs the owner

- Code-signing certificates (Windows, Apple Developer ID) and an update-signing key, held by the owner; the apps
  build unsigned until then.
- Whether the new apps should eventually replace `desktop/` and `packages/nexus-desktop` (not part of this work).

### 12.1 Names (proposal, easy to change later)

Both apps ship as **NEXUS Desktop**; About shows the variant ("Electron" or "Rust"). Bundle ids
`dev.nexusengine.desktop` and `dev.nexusengine.desktop.rust`, so they install beside the existing "NEXUS Command
Center" without clashing.

## 13. Deliberately not carried over

- The global Simple/Advanced switch and hidden duplicate cards (replaced by progressive disclosure).
- Capability counters and scale claims that have no live source (for example "16,860 capabilities", "5.00T swarm"):
  the runtime views show what its endpoints return and label the runtime Experimental.
- The drag-and-drop card layout editor: little value for its complexity; the sidebar order and collapsed state are
  remembered instead.
- A local HTTP server for the UI (Studio's `:11438`): IPC only.
- The swarm topology editor (`swarm-graph.json`): no service consumed it.
