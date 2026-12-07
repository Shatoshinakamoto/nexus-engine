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
| `DEV-2` | Claude-desktop layout (redesign 2026-12-05): a left rail on every section (New chat, search, Chats / Projects / Artifacts, Starred, projects with chats and subthreads filtered by section, Recents, Archived), a mode bar for the sections, the project page (composer, prompt cards, chats, Project knowledge: person-only instructions and knowledge, folders, memory, artifacts; star, settings, archive), and the open chat with a context meter, the "context shrank" notice, subthreads and an artifacts pane. | A planning chat's reply with a `nexus-develop` block adds the goal to the board in the desktop app. | done 2026-12-07 (cloud window): a real Qwen2.5-Coder 1.5B reply's nexus-develop block, applied with Plan › Apply all, added the goal to the board in the Tauri app; the run found desktop replies cut at 32 tokens on the native runtime (fixed: the app sends num_predict 2,048). Evidence `HistoryTest/runs/2026-12-07_222151Z_develop-native-clickthrough_816982b-2` (6 of 7; read aloud needs a speech model); PC window in the PC pass |
| `DEV-2b` | Agents & swarm sub-tab: orchestrators with their subagent / swarm workers, status, context use, and the board's activity feed as the swarm overview. | Workers started from a thread show under it. | done in the browser preview |
| `DEV-3` | Brainstorm & Research split view: notes with sources, "Discuss in a thread", "Make a todo", "Save to folder" (Markdown into the project's docs folder through the Workspace diff + native confirmation). | A note saves to `docs/develop/<kind>/<slug>.md` after the confirmation. | done 2026-12-07 (cloud window): Save to folder wrote `docs/develop/brainstorm/window-save-check.md` after the native confirmation; the first real run found the save refused when `docs/develop/<kind>` did not exist (fixed: up to 4 inner folders are made after the confirmation, which names them). Evidence `HistoryTest/runs/2026-12-07_225349Z_develop-native-clickthrough_88a9b50-2` |
| `DEV-4` | Plan · Todos · Goals · Roadmap: "Today's focus" (in progress, then top queued, five at most), rest of queue, review, blocked & triage, plus the four-column split; checklists, dependencies, linked threads and checks; "Start a thread on it". | Items move through states with the gates of DEV-1 in the app. | done in the browser preview; shell gates covered by tests |
| `DEV-5` | Checks: add by hand, propose from a model, **Import GitHub Actions** (`run:` steps of `.github/workflows/*.yml`, multi-line blocks through `bash -eo pipefail -c` / `pwsh -Command`), approve in a native dialog bound to the argv SHA-256, run confined to the attached folder with a reduced environment, time limit and 64 KiB output tail, one at a time. | Bridge test: model cannot approve/run; declined approval; approved run passes; changed command loses approval; workflow import; audit entry. | done: bridge test passes ([run](../../HistoryTest/runs/2026-12-05_143352Z_claude-rust_721c61d/RUN.md)) |
| `DEV-6` | `nexus-develop` command and MCP server (`show`, `act`, `mcp`, `actions`): two MCP tools (`develop_read`, `develop_act`) so any MCP client drives the board as the model actor. | MCP transcript: initialize, tools/list, itemAdd works, routingSet refused, parse error answered. | done: transcript archived ([run](../../HistoryTest/runs/2026-12-05_143439Z_nexus-develop-mcp_721c61d/RUN.md)) |
| `DEV-7` | Credits: local scan (attribution lines and code-host links), code-search links for GitHub (opens), GitLab, Codeberg, Sourcegraph, Bitbucket, Software Heritage (copy), AI review on a local model through a Credits thread, confirm/reject, CREDITS.md export. | A scan of this repository lists the ggml attribution in `nexus-ternary-kernels`. | done 2026-12-07: a scan of this repository (16.8K files) lists `crates/nexus-ternary-kernels/src/kquant.rs:8` "port of the" ggml reference (the real run found the old pattern missed "port of" and docs links filled the 400-line list first; now code files first, 12 lines a file, bare links once). AI review in the real window: the Credits thread now carries its findings note and the `creditAdd` form, and the 1.5B model suggested ggml with the finding's file. Evidence `HistoryTest/runs/2026-12-07_225349Z_claude-rust_88a9b50`, `..._225349Z_develop-native-clickthrough_88a9b50-2` |
| `DEV-8` | Routing sub-tab (P2P-AI gateway or dev-orchestrator): modes auto, single, tier ladder, repeating ladder, till solved, fan-out, prompt tiers to the Tier 4 apex cluster; backends Ollama, NEXUS, NEXUS sliced, NEXUS proxy; tier ladder editor with escalation thresholds; light-work share; licence filter (SPDX). Stored on the board, exported as JSON. | The P2P-AI gateway reads the exported policy. | partial: desktop side built; gateway side belongs to the P2P-AI roadmap |
| `DEV-9` | IDE / ADE placeholder tab ("Soon") for the P2P-AI-IDE, which will reuse the Develop board, chat, workspaces and runtime. | Tab present. | done |
| `DEV-10` | Small models and big projects: a "work loop" that splits a project too big for one prompt into queue items, runs one item per fresh context with the board summary as memory, uses mid-prompt injection (MPI/MPX) to feed test failures back mid-answer, and re-runs checks until they pass. | A 0.5B-3B model finishes a multi-file change that does not fit its context, checks passing. | **partly done 2026-12-07** via CWF-10 `nexus-develop work`: items, one item per fresh context, board summary as memory, check re-runs with failures fed back between rounds; Qwen2.5-Coder 1.5B passed a two-file task ([run](../../HistoryTest/runs/2026-12-07_072332Z_work-loop-real_b1f13d3/RUN.md)). MPI/MPX feedback measured 2026-12-07 (CWF-15): mid-answer injection lands after the answer ends, so not used; `work --warm` resumes each worker's KV between rounds instead (-34% per call). Projects larger than the context, 2026-12-07 (8884b843): `work --map-chars` project map; on a 40-module ~80 KB project Qwen2.5-Coder 1.5B reused the hidden helper 2/2 (0/2 without) and finished 4x faster, but did not pass in 2 rounds ([run](../../HistoryTest/runs/2026-12-07_093514Z_dev10-project-map_8884b84/RUN.md)); planner drops items naming the check's files and merges items sharing a file. Arena agent rows 2026-12-07: delta repair (long files shown as outline + relevant blocks, changed by `EDIT:` blocks; a long file can no longer be rewritten whole, after the 1.5B worker wiped a 30 KB module 2/2) and AR-15 receipt replay are built (e2e 12/12); the 1.5B model wrote no EDIT block, so no real gain shown yet ([run](../../HistoryTest/runs/2026-12-07_114619Z_dev10-delta-repair_c0f3a95/RUN.md), partial); other rows' status in docs/research/arena-ideas-catalog.md. Left: passing runs on a big project and on delta repair with a 7B+ model (PC pass, PC-CWF-6) |
| `DEV-11` | Real-app click-through of DEV-2..DEV-7 in the Tauri window (cloud harness and the owner's Windows PC on A:). | Both pass. | partial 2026-12-07: cloud HistoryTest/runs/2026-12-07_112338Z_develop-native-clickthrough_b5d224e (9/10); PC at ec2e41a3 runs 2026-12-07_112506Z_develop-native-clickthrough_ec2e41a (6/10), -2 (8/10 after the harness chained-dialog fix), -3 (low integrity 2/3). Fixed after: npx.cmd on the default Windows path, label_low error names the Win32 code. Open on PC: npx connector rerun, low-integrity with a data folder under the user profile, read aloud/dictation (no speech models on the PC), phone QR scan, second-computer LAN import |
| `DEV-12` | Web scraping for credits beyond links: fetch candidate upstream files (allow-listed hosts, robots-aware, size caps) and compare by fingerprint (winnowing) to find copied code; AI scraper mode summarises pages with a local model. | Finds a planted copied function in a fixture. | done 2026-12-07: credit_match.rs (winnowing k=30, w=20, robots.txt per RFC 9309, allow-listed raw hosts) + bridge `creditCompare` (person only, Connections on) + Credits card "Compare with an upstream file" and "Read the page into a Credits thread" (AI scraper mode via web.fetch). Planted-copy tests in credit_match.rs and bridge.rs; preview click-through 8/8. Renamed identifiers are not detected (limit). |
| `DEV-13` | Context window like Claude: a ring in the composer, and a panel (Claude Code's `/context`) that splits the window into board rules and mode, project instructions and knowledge, board summary, compacted summary, messages, reply reserve and free, with what would be left out; measured numbers when the runtime reports them. | The panel's parts add up to the window; dropped messages match what the chat leaves out. | done in the browser preview ([run](../../HistoryTest/runs/2026-12-05_200057Z_claude-ui-develop-preview_b2fd33c/RUN.md), [UI tests](../../HistoryTest/runs/2026-12-05_200045Z_claude-ui_b2fd33c/RUN.md)) |
| `DEV-14` | Compact (Claude Code's `/compact`): the model writes a summary, the chat continues in a fresh conversation with the summary in its system prompt; the board, instructions and knowledge are always resent. | A compacted chat keeps working on the same goals with a real model. | done 2026-12-07 (cloud window): /compact wrote a 332-character summary, the chat moved to a fresh conversation and the real model still named the goal (evidence `HistoryTest/runs/2026-12-07_222151Z_develop-native-clickthrough_816982b-2`; first run `..._816982b` failed on the 32-token cap) |
| `DEV-15` | Composer environment bar: model picker, **Ask / Plan / Auto** mode (Claude Code permission modes; Plan lists the reply's board changes for review, applied with the model's rights), run settings (Google AI Studio: temperature, context size), attached folders and knowledge count. | Plan mode changes nothing until Apply; Ask mode never changes the board. | done in the browser preview ([run](../../HistoryTest/runs/2026-12-05_200057Z_claude-ui-develop-preview_b2fd33c/RUN.md), [UI tests](../../HistoryTest/runs/2026-12-05_200045Z_claude-ui_b2fd33c/RUN.md)) |
| `DEV-16` | Message actions: Copy, Retry the last reply, Edit and resend (ChatGPT's edit, kept linear), reply token and time line; while a reply streams the composer adds to it (NEXUS mid-prompt injection: interrupt now, add as context, after this answer). | Adding to a streaming reply works against the native runtime from the Develop chat. | done 2026-12-07 (cloud window): "Interrupt now" added while a reply streamed on the native runtime; the reply answered the added line (BANANA) (evidence `HistoryTest/runs/2026-12-07_222151Z_develop-native-clickthrough_816982b-2`; first run `..._816982b` failed on the 32-token cap) |
| `DEV-17` | Compare two models side by side on one prompt (Google AI Studio compare mode, Arena), with the receipts, and "use this one" for the chat. | Two local models answer the same prompt side by side. | done (preview) 2026-12-07: lib/compare.ts + DevelopCompare.tsx, HistoryTest/runs/2026-12-07_062652Z_claude-ui_6688bd9, 2026-12-07_062709Z_claude-ui-develop-preview_6688bd9; real two-model run in DEV-11 |
| `DEV-18` | Think and Research toggles in the composer (Grok's Think / DeepSearch, ChatGPT deep research): Think raises the minimum thinking budget (MPX-7); Research runs a research chat that must save notes with sources. | Research toggle produces research notes with links. | done 2026-12-07: Research as DEV-26; Think as a prompt (DEV-23) plus, on NEXUS runtime models, the runtime thinking budget (`chat.start` `thinkTokens` → `nexus_min_think_tokens` 1,024, MPX-7; Ollama models get the prompt only because the proxy refuses the field for them). Unit tests in chat.rs + tests/think-budget.test.ts; real-window check in the PC pass |
| `DEV-19` | Task cards with diffs (Codex): a chat working on an item shows the files it changed as a diff with Keep / Undo, and runs the item's checks before it may move to done. | A change made from a chat is reviewed as a diff and its check runs. | done (preview) 2026-12-07: lib/fileChanges.ts + DevelopChanges.tsx (```nexus-file blocks, Keep/Discard/Undo via workspace.apply, Run checks), HistoryTest/runs/2026-12-07_065515Z_claude-ui_f0504e3, 2026-12-07_065528Z_claude-ui-develop-preview_f0504e3; real-window check in the PC pass |
| `DEV-20` | Reach the board from other channels (OpenClaw-style personal assistant): optional, off by default, through the MCP server (`nexus-develop mcp`) so any channel bot is the model actor with the same limits. | A local channel bot adds a goal through MCP. | done 2026-12-07: `channel allow/revoke/list` + `mcp --channel=NAME` (develop_channel.rs; channel actions itemAdd/noteAdd by default, 20 a minute, logged without text); end-to-end test `tests/develop_channel_cli.rs` drives the real binary as a bot. Real Telegram/Matrix bridge not tried. |
| `DEV-21` | Claude-style warm dark theme for the Develop page (scoped variables, toggle back to the app theme), collapsible rail, keyboard shortcuts (Ctrl+K, Ctrl+Shift+O, Ctrl+B, Ctrl+/, Ctrl+Shift+P). Owner request 2026-12-06. | Theme on by default, toggle works, shortcuts act. | done (preview) |
| `DEV-22` | Side panels, several at once (Context window, Subthreads, Artifacts, Progress, Environment), stacked or side by side; replaces the context drawer and the single artifacts pane. Owner request 2026-12-06. | Four panels open together in both layouts. | done (preview) |
| `DEV-23` | Claude desktop composer and chat parity: response styles, extended thinking (folded), picture and text-file attachments (drag and drop), slash commands, Stop, rename, export as Markdown, delete, thumbs feedback. | Each works in the preview click-through. | done (preview) |
| `DEV-24` | Bypass permissions mode (Claude Code style): person opens a 15/30/60-minute window per project through `bypassSet` + native dialog; model may approve and run checks; shells, inline code and sudo still refused; kill switch; audited. | Shell tests (core) and preview click-through. | done; real-window check in DEV-11 |
| `DEV-25` | Add from GitHub: person links repositories on the project page (board field `repos`, person-only); the composer picks up to 4 files from a repository tree (`github.repo/tree/file`, fixed host `api.github.com`, optional key `GITHUB_TOKEN`). Owner request 2026-12-06. | Shell tests (fixed host, switch, caps) and preview click-through. | done (preview); real-app check in DEV-11 |
| `DEV-26` | Web search and Research through the person's SearXNG or Brave Search connection (`web.search`), Research reads the top 3 pages (`web.fetch`, SSRF-checked, pinned DNS); results fenced as untrusted data with [n] citations. Covers DEV-18's Research half. Owner request 2026-12-06. | Shell tests (public-address checks, redirects, caps) and preview click-through. | done (preview); real search in DEV-11 |
| `DEV-27` | Models on saved Connections in Develop's model picker (`connections.complete`, OpenAI-compatible, non-streaming, asks once per connection per run, pictures refused). Owner request 2026-12-06. | Shell test (asks once, only to the connection) and preview click-through. | done (preview) |
| `DEV-28` | Connectors menu in the composer (Web search, Research, GitHub, board, Connections) and Share as a standalone no-script HTML page. | Preview click-through. | done (preview) |
| `DEV-29` | Voice: dictation through the runtime's `/v1/audio/transcriptions` (needs multipart through the bridge and microphone permission handling per OS) and read aloud through `/v1/audio/speech`. | Dictated message on the PC window. | partial 2026-12-06: dictation built (voice.arm/voice.transcribe, raw WAV to the runtime, window mic rule), tests in HistoryTest/runs/2026-12-06_204222Z_claude-rust_1288574, 2026-12-06_204250Z_claude-ui-develop-preview_1288574; read aloud added 2026-12-07 as DEV-29b (voice.speak, HistoryTest/runs/2026-12-07_033056Z_claude-rust_1524579, 2026-12-07_033134Z_claude-ui-develop-preview_1524579); the PC check (DEV-11) open |
| `DEV-30` | Provider and connector presets on Connections: Browse providers (9router's API-key providers + models.dev, OpenAI-compatible) and Browse connectors (Claude's default connectors first, vendors' remote MCP servers from the MCP Registry); connection kind `mcp`; up to 64 connections. Owner request 2026-12-06. | UI tests (https-only presets) and preview click-through. | done (preview) |
| `DEV-31` | Connector sign-in and tools in the shell: `mcp.tools/call/signIn/signOut`, streamable HTTP, OAuth 2.1 with PKCE + DCR + loopback redirect, every call asked in a native dialog. | Bridge test with a fake MCP server and authorization server. | done (fakes); real vendor sign-in in DEV-11 |
| `DEV-32` | Connector tools in Develop chats: per-chat switches in the Connectors menu, `nexus-tool` blocks (3 a reply, 4 rounds a message), fenced results. | UI tests and preview click-through ([run](../../HistoryTest/runs/2026-12-06_062735Z_claude-ui-develop-preview_4473ee7/RUN.md)). | done (preview) |
| `DEV-33` | Local model servers (kind `local`): LM Studio, Ollama, llama.cpp, LocalAI, KoboldCpp, Jan, vLLM, text-generation-webui, GPT4All, AnythingLLM presets; http only to loopback/private addresses. Owner request 2026-12-06. | Shell tests and preview click-through. | done (preview); real LM Studio on the PC in DEV-11 |
| `DEV-34` | GitHub alternatives for Develop repositories: GitLab, Codeberg, gitea.com, self-hosted GitLab/Gitea/Forgejo (`forge.rs`). | Bridge test with fakes; built addresses checked live on Codeberg and gitlab.com. | done |
| `DEV-35` | Connectors other apps offer (Antigravity, LM Studio, ...): 31 more vendor servers probed live; 9router registry feeds Browse providers. | UI tests and click-through ([run](../../HistoryTest/runs/2026-12-06_071001Z_claude-ui-develop-preview_6051747/RUN.md)). | done (preview) |
| `DEV-36` | Local (stdio) MCP servers like Antigravity, LM Studio and AnythingLLM run (`npx …` commands): needs a per-command approval bound to argv + a process sandbox. | Sandbox tests on Linux and Windows. | done 2026-12-06 on Linux (bubblewrap; real npm and PyPI servers, `HistoryTest/runs/2026-12-06_202334Z_claude-rust-local-mcp-real_e60be9e`); Windows/macOS run unisolated with a warning, sandbox there still open; 2026-12-06 DEV-36b macOS Seatbelt + Windows Job Object; 2026-12-07 DEV-36c opt-in Windows low-integrity start (`win_sandbox.rs`, HistoryTest/runs/2026-12-07_033826Z_claude-rust_74be271, 2026-12-07_033839Z_claude-rust-winsandbox-check_74be271), PC check open |
| `CLI-1` | `nexus-develop`: the board from a terminal (first CLI piece). | See DEV-6. | done |
| `CLI-2` | `nexus` agent loop: read/edit/search files, run approved commands, plan with the Develop board, on local NEXUS runtime or Ollama models through the proxy; permission modes (ask, auto-edit, plan-only) like Claude Code and Kimi Code. | Edits a file and runs tests in a sample repo with a local model. | done 2026-12-07: `nexus` bin + core/src/agent_cli.rs, docs commands/nexus.md + features/nexus-agent-cli.md; Qwen2.5-Coder 7B on the native runtime fixed the sample bug in auto-edit and ask modes and planned in plan mode (HistoryTest/runs/*_nexus-cli-agent_*); 1.5B learns the format but does not find the bug |
| `CLI-3` | Sandboxed command runs in the CLI with the ported Codex sandbox (`sandbox_windows.rs`, Linux namespaces / seccomp, macOS seatbelt). | Network and write access outside the project refused in a test. | done 2026-12-07 (Linux tested): `agent_cli::jail` reuses the local-connector sandbox (bubblewrap/Seatbelt) + Windows Job via `work_loop::run_command`; `--sandbox`, `--allow-net`; test `sandboxed_commands_cannot_write_outside_or_into_git_or_reach_the_network`. PC check: Windows job on the PC window run |
| `CLI-4` | Mid-prompt injection from the terminal (type while the model answers: interrupt, add context, after this answer). | Works against the native runtime. | done 2026-12-07: `nexus --live` (agent_stream.rs), real 7B run: a typed context line changed the file the model wrote (HistoryTest/runs/*_nexus-cli-agent_*) |
| `CLI-5` | `nexus image` (SD-Turbo / SD 2.1 native), `nexus music` (MusicGen), `nexus voice` (Parler-TTS, Voxtral), `nexus video` (when the runtime has a video backend); outputs signed with media provenance. | Each makes a file from a prompt on the native runtime. | done 2026-12-07 for image and voice (`agent_media.rs`, `nexus image|music|voice|video`): real SD 2.1-base picture (256x256, 12 steps, 76 s) and native VITS speech on the cloud runtime, both with a valid installation signature verified through `verify-file`, `FILE.provenance.json` written, no overwrite. `music` is built but needs MusicGen small (CC-BY-NC, the owner accepts the licence; PC pass); `video` shows the runtime's honest refusal until a video backend exists. Runs in docs/features/nexus-agent-cli.md |
| `CLI-6` | MCP client in the CLI (uses the gateway's ToolCards, token-thrifty tool routing). | Calls a tool through the gateway. | done 2026-12-07: `nexus --tools URL` (`agent_tools.rs`): proxy tool routing, `TOOL:`/`TOOLS:` lines, a yes per call, plan = readonly, gateway-held calls resent with the approval id. Real run: Qwen2.5-Coder 7B read a file and wrote another (held, approved) through nexus-proxy + MCP gateway + filesystem server ([run](../../HistoryTest/runs/2026-12-07_214941Z_nexus-cli-agent_8b0f7b1-2/RUN.md)); PC check in §3b |
| `CLI-7` | Auto setup: benchmark the machine once, pick the model and settings ("run with Auto"), reuse the desktop's auto-tune. | `nexus --auto` picks a model that fits RAM/VRAM. | done 2026-12-07 (RAM; VRAM not read): agent_auto.rs, real pick + cache on the native runtime; PC check: pick from the owner's Ollama list |
| `CLI-8` | Sessions, resume, `/compact` with board summaries, cost and token receipts like the desktop's. | Resume a session after restart. | done 2026-12-07: sessions + `--resume` + `sessions compact` + receipts; real 7B run stopped at 2 steps, runtime restarted, resumed to DONE |
| `CLI-9` | Packaging: one signed binary per OS with the desktop installers; `nexus` on PATH. | Installed by the MSI/NSIS/deb. | done 2026-12-07 (Linux): `package.mjs --cli <folder>` bundles `nexus` + `nexus-develop` (checked by `--version`, hashed in the manifest) to `bin/`; the real deb installed both as `/usr/bin/nexus*`, they answered `--version` from PATH and were removed on uninstall (`HistoryTest/runs/2026-12-07_223020Z_claude-rust-package_6a3c510`). Windows/macOS installers do not edit PATH (documented). PC check: NSIS/MSI |
| `CLI-10` | Docs and HistoryTest runs for each CLI piece. | Pages under `docs/commands/`. | done 2026-12-07: `docs/commands/nexus.md` (every flag incl. `--version`, media commands, a run per piece in its Test evidence table) and `docs/commands/nexus-develop.md`; feature page `docs/features/nexus-agent-cli.md` |

## 3a. Feature map: what we take from other apps, and why (2026-12-05)

The base is the Claude desktop layout (owner's choice). Features from other apps are added only where they help a
person plan and build with local models, and only in a form that keeps the model actor's limits.

| From | Feature | Where it lands in Develop | Why it fits | Row |
|---|---|---|---|---|
| Claude desktop / Claude Code | Sidebar with projects, Starred, Recents; project knowledge and instructions; artifacts pane; context indicator; `/context`; `/compact`; permission modes | Rail, project page, chat, composer | The owner's base layout; small local models run out of context fast, so seeing and compacting it matters most | DEV-2, DEV-13..DEV-15 |
| ChatGPT | Edit a sent message and resend; memory; projects; canvas | Edit and resend on messages; the board is the memory; artifacts pane is the canvas | Fixing a prompt is the most common correction; memory stays inspectable on the board instead of hidden | DEV-16 |
| Google AI Studio | Run settings (temperature, limits); token counts; compare mode | Run settings in the composer; token line under replies; side-by-side compare | Local models differ a lot; compare picks the right one for a task | DEV-15, DEV-17 |
| Grok | Think and DeepSearch modes | Think and Research toggles | Maps to the runtime's thinking budget (MPX-7) and research chats that must cite sources | DEV-18 |
| OpenAI Codex | Parallel tasks; diff review before changes are kept; repo instructions file | Agents & swarm view; task cards with diffs and checks | Keeps code changes reviewable and tied to the goal's checks | DEV-2b, DEV-19 |
| Hermes Agent | Kanban the model drives with tools; review before done | Plan · Todos · Goals · Roadmap, `nexus-develop` tools | Already the board's model; done needs a passing check | DEV-1, DEV-4, DEV-6 |
| OpenClaw | Personal assistant reachable from chat channels; skills | Optional channel access through the MCP server | Lets the person text a goal from a phone, with the same limits as in the app | DEV-20 |
| Antigravity | Agent manager with subagents | Agents & swarm | Shows who is working on what | DEV-2b |
| NEXUS itself | Mid-prompt injection | "Add to the answer" while a reply streams | Steer a small model mid-answer instead of re-asking | DEV-16 |

Left out on purpose: voice mode and image generation in the Develop chat (Studio has them), shared links and
public galleries (projects stay local), and browsing agents that act on websites (no sandbox for them here yet).

## 3b. Checklist for the full PC pass (owner 2026-12-07: PC runs paused, one full local pass later)

Run in the real NEXUS Desktop window on the owner's Windows PC (A: drive), archive in HistoryTest, and report each
result to the thread that asked for it.

| Check | What to do | Ask from |
|---|---|---|
| PC check DEV-11 base | Develop opens; project, chat with a real local model, board actions from chat, Plan apply, artifacts, side panels | this plan |
| PC check DEV-29 / 29b | Dictate (needs a Whisper model in the runtime; first use asks once) and Read aloud (Piper or native VITS voice) | this plan |
| PC check DEV-17 | Compare two installed local models on one prompt; Use this one | this plan |
| PC check DEV-19 | With a repo attached, ask for a file change; Keep (native dialog shows the diff), Undo, Run checks | this plan |
| PC check DEV-36 / 36b / 36c | Local connectors (npx/uvx presets) in Job mode, then with `NEXUS_LOCAL_MCP_WIN_LOW_INTEGRITY=1` (writes outside its folder refused) | this plan |
| PC check DEV-18 | Think on with a NEXUS runtime thinking model (Qwen3): the folded Thinking block is at least ~1,024 tokens; Think on with an Ollama model still answers (prompt only, no error) | this plan |
| PC check CLI-3/6/7 | `nexus` in a Windows terminal: a RUN command under the Job (sandbox label "job"); `--auto` picks from the owner's Ollama/runtime models; `--tools` against a proxy + gateway with the filesystem MCP server (one readonly call, one write call held for approval and approved in NEXUS Desktop) | this plan |
| PC check CLI-5 | `nexus music "calm piano" --seconds 5` with MusicGen small installed (owner accepts CC-BY-NC with `fetch_models.py --accept-licence musicgen-small`); `nexus image` with SD-Turbo if installed; signature `valid` | this plan |
| PC check CLI-9 | `package.mjs --bundles nsis,msi --services ..\target\release --cli target\release --sign` on the PC; install; `"<install folder>\bin\nexus.exe" --version` answers; uninstall removes it | this plan |
| Mac check CLI-3 | `--sandbox on` on a Mac: Seatbelt refuses writes outside the folder and network (no Mac available) | this plan |
| PC check DEV-25..35 | GitHub repo picker, web search, a real connection (LM Studio), one MCP connector sign-in | this plan |
| Coordinator tab | Seed with `nexus-develop coord act roleSet` + `resourceCreate`; tab, resource, rules, Send to all, Add rule | thread "Build coordinator workflows into NEXUS" |
| DOC-10 | Docs & summaries: attach a repo, switch the documenter on, use it | thread "Build native documenter and project summaries" |
| QAH-14 | Quality · Security · Speed: attach, add/approve/run an audit check, Start AI review, Show beside, Runtime hub strip | same documenter thread |
| Settings share codes | Settings › Backup: redacted export + offline code (NXS:), 16-char share code, preview/apply, single use, revoke, optional secrets passphrase | thread "Add project settings export and share codes" |
| Settings share extras (main 801c6e74) | (a) "Show QR code" next to the offline and share codes; scanning it with a phone returns the same code. (b) With Connections on, switch on "Offer my shares on this network"; note whether the Windows firewall prompt appears; on a second computer on the same network run `nexus-settings import CODE --lan -o got.json` (real multicast; the cloud covered loopback only). (c) Switch Connections off and confirm the offer switch goes off. | thread "Add project settings export and share codes" (send the run folder back) |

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
