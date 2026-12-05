# Develop tab and NEXUS terminal CLI plan (`DEV-*`, `CLI-*`)

**Asked by:** the project owner, 2026-12-05 (project thread "Build Develop tab and NEXUS CLI").
**Status of this file:** plan plus what was built on 2026-12-05. A status cell is this plan author's claim; "verified"
needs the done-when text to run on a real build (see [real-run verification](../qa/real-run/README.md)).

## 1. What the owner asked for

NEXUS Desktop had chat, projects (the chat Workspace), git-style diffs and live views of work being done, but no
place for the *planning* stages. The owner asked for:

1. A new **Develop** tab laid out like Claude desktop projects: projects, their threads, a notice when a thread's
   context shrinks, plus Antigravity-style subagent / orchestration / swarm views with a general overview.
2. Sub-tabs **Brainstorm / Research** (split view) and **Planning / Todos / Goals / Roadmap** (split view) with a
   FocusQueue-style queue whose tasks link to the threads working on them.
3. **Models drive all of it** through NEXUS tool calls from chat, like Hermes Agent's Kanban, so the person only has
   to text the model ("add a goal", "start on the roadmap", "work out the checks we need"), while still being able
   to edit goals, tasks and completion signals by hand.
4. **Validation checks** that prove a goal is done: passed command runs, like local GitHub Actions, and support for
   the project's own GitHub Actions workflows.
5. A **Credits** sub-tab: scan the project's code, look for where it came from on GitHub and alternatives, with AI or
   traditional scraping, AI by default and on local models (the NEXUS runtime).
6. **Multi-workspace** context: several project folders at once, context pulled from all of them.
7. **Advanced routing settings** (every routing mode, tier ladders, repeated ladder climbing, till solved) shown when
   the app is on a P2P-AI gateway or in dev-orchestrator mode.
8. A **placeholder tab for the IDE / ADE** (P2P-AI-IDE drops in later).
9. A plan for a **NEXUS terminal CLI** like Claude Code / Kimi Code that also does image, music, voice and video.
10. Direct commits to `main`; unstable code kept in opt-in files so it is one line away from being removed.

## 2. Design in one picture

```mermaid
flowchart LR
  P[Person in Develop tab] -->|develop.act as person| B[(board.json in the owner-only data folder)]
  M[Model reply in a Develop thread] -->|nexus-develop blocks, as model| B
  C[MCP client: Claude Code, Kimi, Hermes, NEXUS chat] -->|nexus-develop mcp, as model| B
  T[Terminal] -->|nexus-develop act, as person| B
  B --> V[Threads, Agents, Brainstorm & Research, Plan queue, Checks, Credits, Routing]
  P -->|approve exact argv in a native dialog| K[Checks run in the attached folder]
  K -->|passed with approved digest| B
```

One board, four ways in. The **actor** decides the rights:

| Right | Person (window, terminal) | Model (chat reply, MCP) |
|---|---|---|
| Add / update projects, threads, notes, items, checks | yes | yes |
| Move an item to `done` | yes; refused while a linked check has not passed, unless "Mark done anyway" | only when every linked check passed with its approved command; otherwise it goes to `review` |
| Approve, revoke or run a check | yes (native dialog shows the exact command) | no |
| Confirm / reject credits | yes | suggests only |
| Remove a project, change routing, clear activity | yes | no |

## 3. Tasks

| Id | Task | Done when | Status |
| --- | --- | --- | --- |
| `DEV-1` | Board core `claude-rust/core/src/develop.rs`: projects (multi-workspace list, docs folder), threads (tree), notes, items with FocusQueue states, checks, credits, routing policy, activity; allow-listed actions, model-actor limits, dependency gating, done needs evidence; one owner-only file with an O_EXCL lock and atomic writes. | Unit tests cover refusals, gates, cycle refusal, approval reset, file round trip. | done: 11 unit tests pass ([run](../../HistoryTest/runs/2026-12-05_143352Z_claude-rust_721c61d/RUN.md)) |
| `DEV-2` | Claude-desktop layout (redesign 2026-12-05): a left rail on every section (New chat, search, Chats / Projects / Artifacts, Starred, projects with chats and subthreads filtered by section, Recents, Archived), a mode bar for the sections, the project page (composer, prompt cards, chats, Project knowledge: person-only instructions and knowledge, folders, memory, artifacts; star, settings, archive), and the open chat with a context meter, the "context shrank" notice, subthreads and an artifacts pane. | A planning chat's reply with a `nexus-develop` block adds the goal to the board in the desktop app. | partial: built and clicked through in the browser preview ([run](../../HistoryTest/runs/2026-12-05_195046Z_claude-ui-develop-preview_521a685/RUN.md), [UI tests](../../HistoryTest/runs/2026-12-05_195029Z_claude-ui_521a685/RUN.md), [core tests](../../HistoryTest/runs/2026-12-05_195020Z_claude-rust_521a685/RUN.md)); real model run open |
| `DEV-2b` | Agents & swarm sub-tab: orchestrators with their subagent / swarm workers, status, context use, and the board's activity feed as the swarm overview. | Workers started from a thread show under it. | done in the browser preview |
| `DEV-3` | Brainstorm & Research split view: notes with sources, "Discuss in a thread", "Make a todo", "Save to folder" (Markdown into the project's docs folder through the Workspace diff + native confirmation). | A note saves to `docs/develop/<kind>/<slug>.md` after the confirmation. | partial: built; save path needs a real-app run |
| `DEV-4` | Plan · Todos · Goals · Roadmap: "Today's focus" (in progress, then top queued, five at most), rest of queue, review, blocked & triage, plus the four-column split; checklists, dependencies, linked threads and checks; "Start a thread on it". | Items move through states with the gates of DEV-1 in the app. | done in the browser preview; shell gates covered by tests |
| `DEV-5` | Checks: add by hand, propose from a model, **Import GitHub Actions** (`run:` steps of `.github/workflows/*.yml`, multi-line blocks through `bash -eo pipefail -c` / `pwsh -Command`), approve in a native dialog bound to the argv SHA-256, run confined to the attached folder with a reduced environment, time limit and 64 KiB output tail, one at a time. | Bridge test: model cannot approve/run; declined approval; approved run passes; changed command loses approval; workflow import; audit entry. | done: bridge test passes ([run](../../HistoryTest/runs/2026-12-05_143352Z_claude-rust_721c61d/RUN.md)) |
| `DEV-6` | `nexus-develop` command and MCP server (`show`, `act`, `mcp`, `actions`): two MCP tools (`develop_read`, `develop_act`) so any MCP client drives the board as the model actor. | MCP transcript: initialize, tools/list, itemAdd works, routingSet refused, parse error answered. | done: transcript archived ([run](../../HistoryTest/runs/2026-12-05_143439Z_nexus-develop-mcp_721c61d/RUN.md)) |
| `DEV-7` | Credits: local scan (attribution lines and code-host links), code-search links for GitHub (opens), GitLab, Codeberg, Sourcegraph, Bitbucket, Software Heritage (copy), AI review on a local model through a Credits thread, confirm/reject, CREDITS.md export. | A scan of this repository lists the ggml attribution in `nexus-ternary-kernels`. | partial: scan tested on a fixture folder; real repository scan and AI review open |
| `DEV-8` | Routing sub-tab (P2P-AI gateway or dev-orchestrator): modes auto, single, tier ladder, repeating ladder, till solved, fan-out, prompt tiers to the Tier 4 apex cluster; backends Ollama, NEXUS, NEXUS sliced, NEXUS proxy; tier ladder editor with escalation thresholds; light-work share; licence filter (SPDX). Stored on the board, exported as JSON. | The P2P-AI gateway reads the exported policy. | partial: desktop side built; gateway side belongs to the P2P-AI roadmap |
| `DEV-9` | IDE / ADE placeholder tab ("Soon") for the P2P-AI-IDE, which will reuse the Develop board, chat, workspaces and runtime. | Tab present. | done |
| `DEV-10` | Small models and big projects: a "work loop" that splits a project too big for one prompt into queue items, runs one item per fresh context with the board summary as memory, uses mid-prompt injection (MPI/MPX) to feed test failures back mid-answer, and re-runs checks until they pass. | A 0.5B-3B model finishes a multi-file change that does not fit its context, checks passing. | not started |
| `DEV-11` | Real-app click-through of DEV-2..DEV-7 in the Tauri window (cloud harness and the owner's Windows PC on A:). | Both pass. | not started |
| `DEV-12` | Web scraping for credits beyond links: fetch candidate upstream files (allow-listed hosts, robots-aware, size caps) and compare by fingerprint (winnowing) to find copied code; AI scraper mode summarises pages with a local model. | Finds a planted copied function in a fixture. | not started |
| `CLI-1` | `nexus-develop`: the board from a terminal (first CLI piece). | See DEV-6. | done |
| `CLI-2` | `nexus` agent loop: read/edit/search files, run approved commands, plan with the Develop board, on local NEXUS runtime or Ollama models through the proxy; permission modes (ask, auto-edit, plan-only) like Claude Code and Kimi Code. | Edits a file and runs tests in a sample repo with a local model. | not started |
| `CLI-3` | Sandboxed command runs in the CLI with the ported Codex sandbox (`sandbox_windows.rs`, Linux namespaces / seccomp, macOS seatbelt). | Network and write access outside the project refused in a test. | not started |
| `CLI-4` | Mid-prompt injection from the terminal (type while the model answers: interrupt, add context, after this answer). | Works against the native runtime. | not started |
| `CLI-5` | `nexus image` (SD-Turbo / SD 2.1 native), `nexus music` (MusicGen), `nexus voice` (Parler-TTS, Voxtral), `nexus video` (when the runtime has a video backend); outputs signed with media provenance. | Each makes a file from a prompt on the native runtime. | not started |
| `CLI-6` | MCP client in the CLI (uses the gateway's ToolCards, token-thrifty tool routing). | Calls a tool through the gateway. | not started |
| `CLI-7` | Auto setup: benchmark the machine once, pick the model and settings ("run with Auto"), reuse the desktop's auto-tune. | `nexus --auto` picks a model that fits RAM/VRAM. | not started |
| `CLI-8` | Sessions, resume, `/compact` with board summaries, cost and token receipts like the desktop's. | Resume a session after restart. | not started |
| `CLI-9` | Packaging: one signed binary per OS with the desktop installers; `nexus` on PATH. | Installed by the MSI/NSIS/deb. | not started |
| `CLI-10` | Docs and HistoryTest runs for each CLI piece. | Pages under `docs/commands/`. | not started |

## 4. Decisions taken (owner rule: go with the recommended option)

- **One board file in the app's owner-only data folder**, not in the repository: the board holds model chatter and
  check output that should not be committed by accident. Notes can be saved into the repository on purpose
  ("Save to folder"), and CREDITS.md is exported as text.
- **Text protocol first, tools second**: chat replies use fenced ```` ```nexus-develop ```` blocks so *every* local
  model can drive the board, including small ones without tool calling; MCP tools serve models that have it.
- **Two MCP tools, not fifteen**: fewer tool-definition tokens per request (the owner's MCP token-economy goal).
- **Checks never run without a native approval of the exact command**; models can only propose them.
- **Opt-in files**: every new piece is its own file; removing `pub mod develop;` (lib.rs), the `#[path]` module line
  and two match arms in bridge.rs, and the two lazy imports in App.tsx removes the feature.
- **Direct commits to `main`** as the owner asked, after the full UI and core suites pass.

## 5. Security summary

Threats: a model or a prompt-injected document asks for destructive changes (OWASP LLM01, LLM06 excessive agency);
a check command that deletes or leaks data (CWE-78, CWE-526); path tricks (CWE-22, CWE-59); oversized input
(CWE-400); terminal escape injection in output (CWE-150); concurrent writers (CWE-362). Controls are listed in the
headers of `develop.rs`, `develop_bridge.rs`, `nexus-develop.rs`, `lib/develop.ts` and in
[the feature page](../features/develop-tab.md). Writing code to these controls does not make the app compliant with
any standard by itself; that needs an assessment.

## 6. Credits

FocusQueue (queue layout), Hermes Agent Kanban (states, review/complete signals, read + act tools), Google
Antigravity (agent manager view), Claude desktop projects (project and thread layout, context notice), Claude Code and
Kimi Code (terminal agent shape), the Model Context Protocol specification. Ideas only; no code copied. See
[CREDITS.md](../../CREDITS.md).
