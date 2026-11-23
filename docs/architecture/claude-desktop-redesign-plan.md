# NEXUS Desktop redesign plan: `claude-electron/` and `claude-rust/`

**Status:** proposal for review (2026-11-23). Nothing in `desktop/`, `packages/nexus-desktop/` or the crates is changed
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

### 4.1 Where the shared UI lives (decision for the owner)

Recommended: a third small folder `claude-ui/` that both apps build from, so the two apps cannot drift (the main
problem with the current three shells). The alternative that keeps strictly two folders is to put the UI inside
`claude-electron/ui/` and have `claude-rust` build it from there; it works, but makes `claude-rust` depend on the
Electron folder. Third option: two fully independent copies, which is the drift problem again.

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

**Backend and APIs (small, additive, in later PRs and only with review)**
9. **Event stream** `GET /nexus/events` (SSE) from the proxy: tool executed, airlock captured, failure recorded, so
   the UI stops polling.
10. **Session-scoped token ledger** `GET /nexus/metrics/tokens` (aggregated, no content).
11. **Approval hook** in the gateway: write/destructive tools can be set to "ask desktop" instead of only on/off.
12. **`/health` version and build info** on every service, so the UI can warn on mismatched versions.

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

---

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

Each PR updates `docs/CHANGELOG.md`, `docs/SECURITY-LOG.md`, the feature/command/configuration pages, and archives its
test runs under `HistoryTest/runs/`.

## 12. What needs the owner

- The shared-UI decision in §4.1.
- Code-signing certificates (Windows, Apple Developer ID) and an update-signing key, held by the owner; the apps
  build unsigned until then.
- Whether the new apps should eventually replace `desktop/` and `packages/nexus-desktop` (not part of this work).
