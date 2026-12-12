# Item 06: the video's ~150 repositories, group by group (second look)

Second pass, 2026-12-12. The first pass decided per group (plan §6); item 00 listed the repositories that change a
decision. This page adds the two things still missing: a **feature breakdown of the full apps** (owner: look at what
they visibly offer and how NEXUS can include it) and a **licence check of every repository** (the first pass named
only four AGPL projects; reading all 145 licence files found many more restrictions).

## 1. The four groups, in one line each

| Group | Count | Decision (unchanged unless noted) |
|---|---|---|
| 1. Free AI coding tools | 27 | Coding CLIs/IDEs = clients of NEXUS's OpenAI/Anthropic-compatible API (`NTI-28`); routers = study (`NTI-21`); usage/cost tools = `NTI-20`; LocalAI/vLLM/llama.cpp = reference engines. New: external CLIs as coordinator workers (`NTI-62`). |
| 2. Cinematic motion websites | 36 | Web libraries out of engine scope (`NTI-29`). Design/agent **skills** in this group (Anthropic skills, Impeccable, unslop, Stitch, Vercel, AntFu, awesome-design-md) go to skill import (`NTI-26`), licence permitting. `diffusers` = oracle (`NTI-50`). |
| 3. Free alternatives to paid AI tools | 38 | Full apps = Support as clients or separate programs; their best features are broken down in §2. Media models = `NTI-25`. |
| 4. 100x productivity | 45 | Method kits (superpowers, spec-kit, BMAD, Taskmaster, gstack, planning-with-files) = `NTI-13`/`NTI-49`; MCP servers (Context7, Playwright, Chrome DevTools, GitHub, n8n, Serena) = catalog + client matrix; skill libraries = `NTI-26`. |

## 2. What the full apps offer, and what NEXUS Desktop should take

Read from each project's README (features sections) on 2026-12-12. "NEXUS has" refers to NEXUS Desktop views and
engine features on main today.

| App | Standout features (as the project describes them) | NEXUS has | Take |
|---|---|---|---|
| **Jan** | Download and run HF models; cloud providers; custom assistants; OpenAI-compatible server on localhost; MCP | all of these (Models, router9, proxy, MCP gateway); assistants via `NTI-56` | — |
| **AnythingLLM** | Built-in local engine; **dynamic model routing by rules**; automatic + user-managed memories; **scheduled tasks on a cron schedule with full agent abilities**; skill selection | routing (router9), memories (catdb/LRN), skills (EMB-5); **no scheduled agent tasks** | `NTI-63` scheduled agent tasks |
| **LibreChat** | ChatGPT-like UI; many providers and custom endpoints; **sandboxed code interpreter** (Python, Node, Go, C/C++ ...) in chat | providers yes; the `nexus` CLI sandbox (`jail`) exists, but chat has no "run this code" | `NTI-64` chat code runner on the CLI sandbox, with approval |
| **LobeHub** | Agent marketplace, multi-provider chat, plugins (Community License, not OSI) | Agents library planned (`NTI-56`) | — (licence: ideas only) |
| **NextChat** | Light web chat client (MIT) | — | client via the API |
| **Open Notebook** | NotebookLM alternative: sources → cited Q&A → **podcast-style audio overview** | Research + catdb + native voice exist separately | `NTI-65` notebook view: sources, cited answers, audio overview on native TTS (study) |
| **Khoj** | "AI second brain": chat over personal notes and docs, reachable from browser, Obsidian, Emacs, desktop, phone and WhatsApp (AGPL) | catdb, site learning, documents | ideas only (AGPL); covered by `NTI-65` |
| **Odysseus** | Chat + agents; **Cookbook: hardware-aware model recommendations, downloads, serving**; deep research reports; **Compare: blind side-by-side model testing**; documents editor; email; notes/tasks/calendar; 2FA (AGPL) | model fit + downloads (`NTI-31`..`NTI-33`), research; **no blind compare** | `NTI-66` blind model compare feeding local scores; Cookbook idea folded into `NTI-33` |
| **Strata** | One-click model **packs sized to the graphics card** (Compact 12 GiB, Balanced 24 GiB, Ultra 32 GiB); recommends ISTA-DASLab, then Unsloth quantizations | `nexus-fit` fit checks | fold into `NTI-33` (shelf grouped by memory size) |
| **LocalAI** | OpenAI + Anthropic API, chat/images/speech/video, agents with MCP, Projects, users/roles/quotas, **distributed mode over several machines** | API, swarm and P2P (`SWM`), projects (Develop) | — (reference engine) |
| **Stable Diffusion WebUI / InvokeAI** | Image generation studios (AGPL / Apache) | Studio, native SD | ideas only |
| **n8n / Activepieces / Flowise / Dify** | Visual workflow builders with AI nodes (source-available or open-core) | Workflows (missions, macros), coordinator | Support via MCP (`n8n-mcp`); no code reuse |
| **AppFlowy / EdgeEver** | Notion/Evernote-style workspaces (AGPL) | — | Support as separate programs |
| **Cap** | Loom-style screen recorder (AGPL + commercial parts) | screen atlas (EMB-1) | Support |
| **Yogurt** | Meeting notes with no bot in the call | ASR + catdb | Support |
| **Onlook / Bolt.diy / screenshot-to-code** | Visual web-app editing; prompt-to-app; **screenshot → UI code** with a vision model | Develop tab, native vision | `NTI-67` screenshot-to-code study on native vision models |

## 3. Licence check of every repository (145 licence files read; 13 without a root LICENSE)

Permissive (MIT, Apache-2.0, BSD) unless listed here. The rule for everything below: **ideas only or a separate
program; no code copied or linked** (same rule as AGPL in plan §1).

| Kind | Repositories |
|---|---|
| AGPL-3.0 | Firecrawl, Odysseus, EdgeEver, ChatTTS (first pass) **plus** Stable Diffusion WebUI, Khoj, Skyvern, AppFlowy, Cap (with commercial parts), free-claude-code, dashi-ppt-skill |
| Source-available / not OSI | n8n (Sustainable Use License + enterprise parts), Dify (modified Apache-2.0 with extra conditions), LobeHub (LobeHub Community License), Remotion (Remotion License: companies need a paid licence), Fish Speech (Fish Audio community licence) |
| Open-core (enterprise directories under a commercial licence) | LiteLLM, Activepieces, Flowise, Cap |
| Commons Clause (no selling) | React Bits, claude-task-master |
| Non-commercial (CC-BY-NC) | awesome-claude-code (hesreallyhim), academic-research-skills: **do not import their text** into NEXUS, link only |
| Share-alike (CC-BY-SA-3.0) | awesome-selfhosted (import with attribution and same licence for the derived list, `NTI-61`) |
| GPL-2.0 / LGPL | the Lahi demo website |
| No root LICENSE file found | anthropics/skills (licences are per skill), vercel-labs/agent-skills, GSAP (its own no-charge "Standard" licence, not OSI), motion-primitives, karpathy/autoresearch, OpenManus, claude-code-proxy, andrej-karpathy-skills, unslop, agentic-flow (MIT in `package.json`), two awesome-claude-skills lists, claude-deep-research-skill: **treat as all rights reserved** until a licence is confirmed |

This changes `NTI-26` (skill import) and `NTI-22` (catalog): each imported item must carry a detected licence
(the licence detector from the `LIC` plan), and non-commercial, unlicensed or AGPL text is linked, not imported.

## 4. New plan rows

`NTI-63` scheduled agent tasks, `NTI-64` chat code runner on the CLI sandbox, `NTI-65` notebook view with audio
overview (study), `NTI-66` blind model compare, `NTI-67` screenshot-to-code study; `NTI-33` gains memory-sized packs.
