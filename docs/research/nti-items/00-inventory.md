# Item 00: inventory of every ask, link and idea (second pass)

Second pass, 2026-12-12, after the owner re-sent the whole `Additionals.txt` and asked to look again "with full
context" for anything the first pass missed. This page lists every ask in the file, where the plan answers it, and
what the first pass missed. Plan: [`NATIVE-TOOLS-INTEGRATION-PLAN.md`](../../roadmap/NATIVE-TOOLS-INTEGRATION-PLAN.md).
READMEs and LICENSE files of all 158 repositories were read from `raw.githubusercontent.com` on 2026-12-12.

## 1. The asks in the file

| # | Ask (owner's words, shortened) | Answered where | Status |
|---|---|---|---|
| A1 | Decide what is worth including natively and what only supported | plan §0, §10 | done; revisited per item |
| A2 | "Supported" may mean port or recreate, using the REA MCP tool to reverse engineer | plan §7, rule in §1 | REA only on open source or own builds; closed apps are looked at visually (item 01) |
| A3 | LLMLingua, Repomix, MarkItDown, browser-use, awesome lists, llama.cpp, REA, Caveman, TokenSave, agentic-flow, oh-my-claudecode, fast-anything | plan §5; items 02 onward | fast-anything built (item 02); the rest are the next items |
| A4 | ~150 repositories from a video, in four groups | plan §6; §3 below | group-level in pass 1; per-item misses below |
| A5 | The math breakthrough "and how we need to properly ensure it can be utilized here today" | plan §3; item 03 (next) | claims checked in pass 1; deep dive next |
| A6 | The LLM debate "worth noting and contexting" | plan §3 | lessons item later this pass |
| A7 | agency-agents: "building and including all the things this has into nexus-engine is important" | plan §5 (native-import) | own item later this pass, full roster |
| A8 | Inkling 2 Mini is notable | plan §5.12, `NTI-17` | handed to the native runtime work |
| A9 | LM Studio Bionic: use REA to see what to include from LM Studio and Bionic | item 01, `NTI-31`..`NTI-38` | done (visual breakdown; REA not used on closed apps) |
| A10 | Brainstorm how all of this evolves "this newly found and created database LLM" | plan §8, §9; NXDB thread | tie-ins item later this pass |
| A11 (follow-up) | Look at apps physically (buttons, layouts, features); HF model search and download | item 01 | done |
| A12 (follow-up) | One item at a time; fully grasp the math; fast-anything natively, with a constant fork | this folder; item 02 | fast-anything done |
| A13 (follow-up, 12:37Z) | After the pass, start implementing | plan §10 order | queued after this pass |

## 2. Headline list (13 entries)

All 13 are covered by plan rows (`NTI-1`..`NTI-23`). Changes in this pass: fast-anything moved to Native and was
built (item 02). Two links in the file are unofficial sites (`llama-cpp.com`, `markitdown.online`); the
TokenSave link was truncated in the file and was completed to `aovestdipaperino/tokensave`.

## 3. The video list: what the first pass missed

The first pass decided per group. Reading every README turned up these items that change a decision or add work:

| Repo (licence) | What it is | Why it matters | Decision |
|---|---|---|---|
| `firecrawl/anydoc` (MIT) | Rust library: Word, PowerPoint, Excel, OpenDocument, RTF, EPUB, CSV and **PDF** to Markdown; on crates.io (0.2.5, fuzzed, ~1.9 M downloads); PDF via `pdf-inspector` (MIT) | NEXUS's biggest document gap (`NTI-1`/`NTI-2`) can use a vetted Rust crate instead of a new parser; same author org as Firecrawl, but this crate is MIT, not AGPL | **Native via dependency** (`NTI-45`): use `anydoc` for `NTI-1`/`NTI-2`, after CVE check, fuzz run on NEXUS's caps, and recall vs MarkItDown on fixtures |
| `vshulcz/deja-vu` (MIT) | Local memory for 53 coding agents from their session logs on disk; SQLite FTS5; no LLM calls | Feeds experience memory (LRN) and the embodied task ledger with what other agents already did on this machine | **Study → native-import** (`NTI-46`): opt-in importer of local agent session logs into catdb lessons, secrets scrubbed |
| `browser-use/jev-ultrafast` (MIT) | Browser agent where a planner picks an operation and an element from a table; a small LLM writes text only for typing | A cheap pattern for the CAP-306 browser broker with small local models | fold into `NTI-10` design |
| `baidu/Unlimited-OCR` (MIT code) | One-shot long-document OCR model (tested on an A800 80 GB) | Scanned PDFs, which no text-layer extractor reads | **Study** (`NTI-47`): GPU work, so only under the GPU safety rule and on the owner's yes; weights licence checked separately |
| `yusufkaraaslan/Skill_Seekers` (MIT) | Turns documentation sites, repos and PDFs into agent skills | Matches site learning (SL) + skill import | **Study** (`NTI-48`): "learn this site as a skill" on top of site learning |
| `OthmanAdi/planning-with-files` (MIT) | Three Markdown files that let an agent resume after a context reset | Same need as `nexus` sessions and the coordinator workflow | native-import as a `nexus` CLI option (`NTI-49`) |
| `niko1221/strata` (MIT) | Local AI desktop app (chat, code, images) recommending ISTA-DASLab quantized models | A direct competitor to NEXUS Desktop; its model advice touches GPTQ/AWQ loading (NFL) | visual breakdown in the video-list item; no code |
| `yetone/magpie`, `omniroute`, `freellmapi` (MIT) | Pool paid plans or free tiers behind one `/v1` | Covered by `NTI-21` (study, not shipped) | unchanged: pooling other people's or several accounts' keys can break provider terms |
| `huggingface/diffusers` (Apache-2.0) | Reference diffusion library | Correctness oracle for the native diffusion runtime, like llama.cpp is for text | **Support (oracle)** (`NTI-50`) |
| `Edge0-AI/Audio8_TTS` (Apache-2.0) | 0.6 B TTS family | Candidate for the native `nexus voice` path | hand to the native runtime work (noted on `NTI-50`) |
| `bytedance/Bernini` | Video diffusion with an MLLM planner | Research input for the OGEC thread | note only |
| `FrigadeHQ/yogurt` | Meeting notes without a bot in the call (Granola alternative) | Local transcription + notes = WhisperX + catdb | Support (client app) |
| `ItzCrazyKns/Vane` | Self-hosted answer engine | Overlaps site learning and research | Support (client app over the OpenAI-compatible API) |
| `neuregex/freefield` | ComfyUI studio on rented GPUs (Modal) | Cloud GPU, not local | Skip |
| `Jakeschincariol/replica-skill` | Skills that "reverse-engineer the app you want to clone" | Same rule as REA: only apps whose terms allow it | Support as a pattern only |
| `tianma-if/edgeever` (AGPL) | Note app with MCP | AGPL: separate program only | Support |

Unchanged from the first pass: the motion/web libraries (Skip for the engine; the website already has its own
stack), the coding-agent CLIs (Support as clients, `NTI-28`), the skills/awesome catalogs (native-import as text,
never granting tools), the workflow tools n8n/Activepieces/Flowise/Dify (Support), and the image/video apps
(Support; native generation is the runtime's job).

**Product websites** in the file (browser-use cloud, glama.ai registry, context-awesome, caveman.so, agencyagents.app)
get their visual breakdowns with their items. `orgs/PodcastAPI/repositories` is an organisation page, not one
repository; `LAHI-RU/Premium_Car_Rental_Website` is a demo website.

## 4. New plan rows from this page

`NTI-45` anydoc for `NTI-1`/`NTI-2`, `NTI-46` agent session-log import (deja-vu), `NTI-47` OCR study, `NTI-48`
site-to-skill, `NTI-49` plan files for `nexus` resume, `NTI-50` diffusers oracle (+ Audio8 note). The suggested
build order now starts with `NTI-45` → `NTI-1`/`NTI-2`.
