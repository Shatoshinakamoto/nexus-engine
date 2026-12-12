# NTI item 01: LM Studio and LM Studio Bionic, screen by screen

Part of the one-item-at-a-time review asked for on 2026-12-12 (plan:
[NATIVE-TOOLS-INTEGRATION-PLAN.md](../../roadmap/NATIVE-TOOLS-INTEGRATION-PLAN.md), rows `NTI-14`, `NTI-15`, and the
new rows `NTI-31`..`NTI-38` below). Owner direction: where a product cannot be reverse engineered, look at it as a
user would: every screen, button, layout and feature it offers, and decide how NEXUS can offer the same.

## 1. What is open and what is not (checked 2026-12-12)

| Part | Open? | Licence | Use in NEXUS |
|---|---|---|---|
| LM Studio desktop app | **No public source** (no `lmstudio-ai` app repository) | proprietary | visual/feature breakdown only (this page) |
| LM Studio Bionic app | **No public source** | proprietary | visual/feature breakdown only |
| `lms` CLI (`lmstudio-ai/lms`) | yes | MIT | read the source; command shapes for `NTI-14` |
| `lmstudio-js` SDK, `lmstudio-python` SDK | yes | MIT | read the source; API shapes for `NTI-14` |
| `mlx-engine` (Apple MLX engine) | yes | MIT | reference only (NEXUS is native Rust) |

So "LM Studio is open source" is true for the CLI, SDKs and MLX engine, not for the two apps. Everything below
about the apps comes from their public docs (`lmstudio.ai/llms-full.txt`), changelogs, blog posts and official
screenshots. Nothing was decompiled.

## 2. LM Studio, screen by screen

### 2.1 App shell

- **Left rail** of icons, each with a number badge and shortcut: Chat (`Ctrl/⌘+1`), Discover (`+2`), My Models (`+3`),
  Developer/server, and folders; Settings gear at the bottom. 0.4.0 slimmed it to a few icons with a download icon and
  a panel toggle in the title bar.
- **Bottom status bar** (0.3.x): app version, a **User / Power User / Developer** mode switch, and a live
  **System resources usage** readout (RAM GB, CPU %).
- **Modes:** *User* shows only chat and auto-configures everything; *Developer* unlocks load/inference parameters,
  keyboard shortcuts, and "insert, edit and continue" on any message.
- **Command palette style shortcuts:** theme picker `Ctrl/⌘+K` then `T`; settings `Ctrl/⌘+,`; runtimes manager
  `Ctrl/⌘+Shift+R`; new chat `+N`; new folder `+Shift+N`. Localised UI (community translations).

### 2.2 Discover (model search and download) — the part the owner singled out

Layout (official screenshot, `search.webp`): two panes.

| Element | What it shows / does |
|---|---|
| Search bar | Keyword (`gemma`), an exact `user/model`, or a **pasted full Hugging Face URL** |
| Format filter | Checkbox per format (GGUF; MLX on Macs) with a help icon |
| Sort | `Best Match`, plus likes / downloads / recently updated; ascending/descending toggle |
| Result count | "Showing 1349 GGUF models from Hugging Face Hub" |
| Result card (left) | repo name chip, **likes**, **downloads**, publisher, "Last updated: July 16, 2024 (51 days ago)" |
| Detail header (right) | link icon + `owner/repo` (copyable), **Model Card ↗** button |
| "Choose a download option" | "6 Options Available"; each option row = quant chip (`Q4_K_M`), model name, **fit badge** (green "Full GPU Offload Possible"; also partial-offload and "likely too large" states), a **thumbs-up "recommended" mark**, file size, and an expander listing every variant |
| Download button | big green "Download 5.76 GB" (size of the selected variant) |
| Hugging Face Stats table | repository (copy), downloads, likes, last updated |
| README | the repository's model card rendered in a collapsible panel |
| Landing view | **"New & Noteworthy — a curated playlist of LLMs"** with a refresh button and a filter box (staff picks); a built-in snapshot of the catalog ships with each release so the page works before the network answers |
| Downloads panel | download icon (bottom-left in 0.3, title bar in 0.4) opens the queue with progress |

Behaviour notes from the docs: search needs the internet, everything else works offline; you can change the models
folder in My Models; models obtained elsewhere can be **sideloaded** (`lms import` moves or copies a file into the
expected `publisher/model/file` layout, with a dry-run flag).

### 2.3 My Models

Official screenshot (Bionic blog, same design as LM Studio 0.4): "My Models", a **Filter models…** box, three square
buttons (**download**, **open folder**, **add**), "Showing 14 local models", a **sort** select (`Latest`).
Each row: publisher icon, model name, size chip (with a device icon when it runs on another device), **format chips
(GGUF, MLX)**, **capability icons (eye = vision, hammer = tools, brain = reasoning)**, then **Load** or **Eject**,
and a `•••` menu. A **gear** per model edits its *default load settings*, which are then used everywhere the model
loads (app, `lms load`, API).

### 2.4 Model loader

Opened from the chat's model picker. "Manually choose model load parameters" reveals: **GPU offload** (layers or
0–1/max), **context length**, flash attention, **Max Concurrent Predictions** (continuous batching, default 4),
idle **TTL** and **auto-evict**, and "remember as default for this model". The CLI shows a **resource estimate**
before loading (`lms load --estimate-only`: estimated GPU and total memory, honouring context length, GPU share,
flash attention and vision).

### 2.5 Chat

- Threads in **folders**, drag and drop, duplicate, "Reveal in Finder", stored as JSON.
- **Split view**: two chats side by side (drag a tab to a half), each with its own model; parallel requests run
  through continuous batching.
- Message: model id label, collapsible **"Thought for 12.24 seconds"** reasoning, and an action row: **stats
  (timer)**, **regenerate**, **branch**, **copy**, **edit**, **delete**.
- Composer: "Send a message to the model…", model picker chip with **eject** and **settings** icons, **+** (attach
  files), **hammer** (tools/MCP), send.
- **Chat with documents:** a short file is placed in context whole; a long one switches to retrieval (RAG); all
  local.
- **Presets:** system prompt + inference settings saved per use case; import from file/URL; **publish to the LM
  Studio Hub**; pull updates of presets you downloaded.
- **Prompt template override** per model (Jinja or manual).
- **Speculative decoding** with a draft-model picker that lists compatible drafts.

### 2.6 Developer / local server

Start/stop server, port, **CORS**, bind to the network, live logs (`lms log stream` for server and model), **JIT
model loading** for API requests, idle TTL, auto-evict of JIT-loaded models, **API tokens with permissions**,
endpoints: OpenAI-compatible `/v1/*` (incl. `/v1/responses`), **Anthropic-compatible `/v1/messages`** (so Claude
Code can use local models), and the native REST API `/api/v1/*` (stateful chats, MCP via API, **download / load /
unload**). Headless: **llmster** daemon (systemd service, start on login).

### 2.7 Runtimes, MCP, plugins, LM Link

- **LM Runtimes** manager: download and hot-swap engines (llama.cpp CPU/CUDA/Vulkan builds, MLX).
- **MCP host:** `mcp.json`, restrict tool access, and a one-click **"Add to LM Studio" deeplink**
  (`lmstudio://add_mcp?name=…&config=<base64 JSON>`) with a generator page and a "be cautious" warning.
- **Plugins** (TypeScript SDK): tool providers, prompt preprocessors, generators; dev mode, publish to Hub.
- **LM Link:** your devices find each other (Tailscale-based end-to-end encrypted tunnels; the Hub only does
  discovery), remote models appear in the model list, a **preferred device** can be set.
- **model.yaml:** an open description of a model with variants, used for catalog entries.

## 3. Bionic, screen by screen

Official screenshots (coding workspace, documents with PowerPoint, model picker, My Models) plus the Bionic docs.

| Area | What is on screen |
|---|---|
| Left sidebar | **Workspace** selector; **Projects** list, each expandable into its **sessions**; a spinner on a session that is running in the background and a **blue dot** for unread results; "Show more"; Settings at the bottom |
| Tabs | each session opens as a tab; tabs can be placed **side by side** |
| Message area | long answers with code blocks (language label + **Copy**), headings, a "Worked for 2m 38s ›" line, copy and branch actions, a floating **"↓ Latest"** button |
| Composer | "Ask Bionic to do something", **+** attach, **model chip with cloud ☁ or on-device icon and reasoning level** ("GLM 5.2 High ⌃⌄"), **microphone** (local Voxtral dictation), send |
| Footer under composer | `project • git branch • agent role` (e.g. *git • master • Bionic Coder*, *My First Project • Bionic Researcher*) and **Context: 9.3K** token count |
| Right sidebar | **Files** tree of the working directory (and a globe tab for web), branch shown at the bottom (`git:master`); **Project files** vs **External files** |
| Model picker | grouped Cloud (GLM 5.2, Kimi K2.6) and Local (Qwen3.6 27B, Gemma 4 12B) with a **Reasoning: High ›** submenu |
| Coding projects | **Allow coding** toggle + "Choose a folder"; indexes the folder; inspect → confirm → edit → test → review **inline diffs**; **sub-sessions** investigate in parallel; automatic **checkpoints** with roll-back |
| Work projects | managed **sandbox**; makes decks, reports, spreadsheets; **file previews** with "Open with Microsoft PowerPoint"; web search toggle in Settings → General |
| Skills | standard `SKILL.md`; **`@` palette** to pick a file or skill; "Create a skill based on what we just did"; install from a URL; **use skills found in other apps** (Claude Code, Codex) with per-skill enable |
| Local models | Settings → Local Models → **Explore** (search, **format filters**, **device-fit** info) → choose **destination device** (LM Link) → variant → download with **pause / resume / cancel / retry**; **Library** lists indexed models |
| Defaults and usage | **Root model** for new sessions; usage view and credits for cloud models |

## 4. NEXUS today vs. these features

Checked against nexus-engine main on 2026-12-12 (`claude-ui/src/views/Models.tsx`, `components/DirectLoad.tsx`,
feature pages). "Partial" means a related piece exists but not the user-facing behaviour.

| Feature | NEXUS today | Gap | Row |
|---|---|---|---|
| In-app Hugging Face search | Models › "Search Hugging Face" lists title, description, downloads; **results open in the browser** | no in-app detail pane, no file/variant list, no download | `NTI-31` |
| Variant list with fit badge | "Will it fit?" calculator (`DR-06`), `nexus-fit` predictor (`RTM-1`) | not shown per variant in search results | `NTI-31` |
| Direct download from Hugging Face | only Ollama pull (with progress queue) | download with resume, pause, retry, SHA-256 check against the Hub's file hash, free-space check | `NTI-32` |
| Curated shelf ("New & Noteworthy") | none | a signed curated list + "recommended for this PC" from the fit predictor | `NTI-33` |
| Paste a Hugging Face URL | no | parse `huggingface.co/<owner>/<repo>[/blob/…/<file>]` strictly | `NTI-31` |
| My Models list with capability chips | Models view: Ollama + local scan with capability chips (`DR-02`) | Load/Eject buttons per row, size + format chips, sort, filter | `NTI-34` |
| Per-model default load settings | direct-load settings are global (policy, RAM cap) | per-model defaults (context, threads, residency pin) | `NTI-34` |
| Resource estimate before load | `nexus-fit` (separate binary) | show the estimate in the loader | `NTI-34` |
| Idle TTL / auto-evict | residency budget (`RTM-9`), idle suspension | per-model TTL in the UI | `NTI-34` |
| Split view chats | Develop panels side by side | same in plain Chat with two models | `NTI-35` |
| Message actions (stats, regenerate, branch, edit) | regenerate exists in Chat | branch and edit-and-continue, per-message stats | `NTI-35` |
| Presets (prompt + settings) | provider/studio presets | chat presets with import/export (share code via settings export) | `NTI-35` |
| Mode switch (User / Power / Developer) | none | three experience levels hiding advanced panels | `NTI-36` |
| Live RAM/CPU status bar | none in the shell | status bar readout | `NTI-36` |
| Anthropic `/v1/messages` + OpenAI `/v1/responses` | OpenAI-compatible proxy; router9 serves Claude Code | check what is missing for direct Claude Code use | `NTI-14` |
| LM Studio native REST + SDK compatibility | none | `NTI-14` |
| MCP one-click install link | MCP gateway configured by env/config | `nexus://add_mcp` link that always opens a confirmation card | `NTI-37` |
| Remote models from your other devices | peer swarm / P2P-AI | show remote models in the picker with a device chip | `NTI-15` |
| Projects → sessions sidebar with background/unread markers | Develop board + threads | unread dot and running spinner per thread | `NTI-38` |
| Footer: project · branch · role · context count | Develop context ring | branch + role in the footer | `NTI-38` |
| Skills `@` palette, "create skill from this session", use other apps' skills | skill library (`EMB-5`), Develop slash commands | `@` palette, skill-from-session, read `~/.claude/skills` with per-skill enable | `NTI-38`, `NTI-26` |
| Voice dictation | Develop dictation (2026-12-06) | — | done |
| Checkpoints / inline diffs | Develop Changes review / keep (2026-12-07) | — | done |
| File previews (pptx/docx/xlsx) | none | previews after `NTI-1` conversion | `NTI-38` |

## 5. Plan rows added by this review

| Row | What | Notes |
|---|---|---|
| `NTI-31` | **Model Discover page**: Hugging Face search inside the app (keyword, `owner/repo`, pasted URL), format filter (GGUF / safetensors / `.nxm`), sort, result cards with likes/downloads/updated, detail pane with variant list, per-variant fit badge from `nexus-fit`, recommended mark, model card rendered as text | Hugging Face public API through the runtime (one allow-listed host, no token needed for public repos; optional token from the OS keychain for gated repos) |
| `NTI-32` | **Download manager**: resumable HTTP range downloads, pause/resume/cancel/retry, per-file SHA-256 checked against the Hub's LFS hash, disk-space and drive-safeguard checks (`DRV`), writes into the NEXUS models folder; then optional "convert to `.nxm`" | runs in the runtime, not the UI; same confirmation + audit as other sensitive actions |
| `NTI-33` | **Curated shelf + recommendations**: a signed JSON list maintained in the repo, plus "Recommended for this PC" from `nexus-fit` | no network needed for the shelf itself |
| `NTI-34` | **My Models upgrade**: Load/Eject per row, size/format/capability chips, sort/filter, per-model default load settings, resource estimate before load, per-model TTL | builds on `DirectLoad`, residency budget |
| `NTI-35` | **Chat upgrades**: two-model split view, branch, edit-and-continue, per-message stats, chat presets with share codes | |
| `NTI-36` | **Experience levels + status bar**: Simple / Power / Developer, live RAM/CPU/GPU memory readout | |
| `NTI-37` | **"Add to NEXUS" MCP link** (`nexus://add_mcp?…`) that always shows the full server command and asks before saving | protects against drive-by MCP installs (CWE-94, CWE-352-style link abuse) |
| `NTI-38` | **Bionic-style project view**: running/unread markers, footer with branch + role + context, `@` skill/file palette, skill-from-session, other apps' skills, file previews | most pieces sit in the Develop tab |

Suggested order: `NTI-31` + `NTI-32` together (the owner's first ask), then `NTI-34`, `NTI-33`, `NTI-37`, `NTI-35`,
`NTI-36`, `NTI-38`.

## 6. Security notes for the model search and download rows

- One allow-listed host (`huggingface.co` and its LFS CDN redirect targets, checked after each redirect) — SSRF
  guard (CWE-918). Repo ids and file names validated with an allow-list pattern; no path from the network is used
  as a file path (CWE-22).
- Downloads verified by SHA-256 before the file is moved into the models folder; partial files live in a temp
  folder and are deleted on cancel (CWE-494).
- Model cards and READMEs are rendered as plain text/sanitised Markdown, never as HTML (CWE-79).
- Pickle-based files (`.bin`, `.pt`, `.ckpt`) are listed but marked "not loadable" — NEXUS never unpickles (CWE-502).
- Gated-repo tokens, if used, come from the OS keychain, are never logged and are sent only to `huggingface.co`
  (CWE-522, CWE-532).

## 7. Sources (read 2026-12-12)

LM Studio docs bundle `https://www.lmstudio.ai/llms-full.txt`; Discover screenshots
`/assets/marketing/docs/discover.png` and `search.webp`; LM Studio 0.4.0 blog (`app-screen.png`); Bionic launch post
and its five screenshots; Bionic docs (projects, sessions, coding, documents, skills, models, voice); GitHub
licences of `lmstudio-ai/lms`, `lmstudio-js`, `lmstudio-python`, `mlx-engine` (MIT).
