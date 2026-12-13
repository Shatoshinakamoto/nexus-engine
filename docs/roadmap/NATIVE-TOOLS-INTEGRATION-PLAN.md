# Native tools and integrations: what NEXUS builds, ports, supports or skips (`NTI-*`)

Owner request (2026-12-12, thread "Plan native tools and integrations for NEXUS", from the owner's
`Additionals.txt`): go through a long list of repositories, apps and models (LLMLingua, Repomix, MarkItDown,
browser-use, llama.cpp, REA, Caveman, TokenSave, agentic-flow, oh-my-claudecode, fast-anything, agency-agents,
LM Studio and LM Studio Bionic, Inkling 2 Mini, and about 150 links from a video), and decide which ones should be
**built natively into nexus-engine**, which are **ported** (re-created from their idea, with REA used to understand
closed software where that is allowed), which are only **supported** (NEXUS works with them), and which are out of
scope. Also: how the useful ones improve the database-model architecture (catdb, `.dbrt`, the new NXDB design) and
the research in `arena-nexus-engine`, and what to make of the "math breakthrough" text and the model-debate
transcript in the same file.

This page is the brainstorm and the plan. IDs are `NTI-n`; status lives in the table in section 10.

**Split with the database thread.** The owner's `Database LLM.txt` is handled by the thread "Design the new database
LLM architecture" in `nexus-database` (`docs/roadmap/NXDB-ARCHITECTURE-PLAN.md`, ids `NXDB-n`). This page owns the
*tool side* (ingest, compression, packing, browsing, agents, routers, model support). Where a tool feeds the
database, this page describes the tool and links there for storage, format and routing.

Labels used below, the same as the other plans:

| Label | Meaning |
|---|---|
| **Native** | Build it in Rust inside nexus-engine (opt-in first, owner rule 2026-12-05). Original code; the upstream project's idea is credited in `CREDITS.md`. |
| **Native-import** | NEXUS reads the project's *data* (agent files, skill files, catalogs) with its own importer; no upstream code. |
| **Study** | Only built if a measurement on NEXUS shows a real gain (owner rule 2026-12-06: list first, test, then build). |
| **Support** | NEXUS works *with* the project as a separate program (MCP server, OpenAI-compatible client, reference oracle). |
| **Skip** | Out of scope for the engine; reason given. |

## 0. Summary of the decisions

| Tool | Decision | One-line reason |
|---|---|---|
| MarkItDown (Microsoft, MIT) | **Native** (`NTI-1`, `NTI-2`) | NEXUS refuses DOCX/PPTX/XLSX/PDF today (`documents.rs` "helper-only"); a native converter opens catdb, site learning and the document index to office files. |
| Repomix (MIT) | **Native** (`NTI-5`) | A `nexus pack` command is small and reuses the code graph (`EMB-3`) and the secret scanner. |
| LLMLingua / LLMLingua-2 (Microsoft, MIT) | **Study → Native** (`NTI-3`, `NTI-4`) | NEXUS already cuts tokens with the Airlock and Packer; a learned compressor is only worth it if it beats them on NEXUS's own tasks. |
| Caveman (Apache-2.0) | **Study** (`NTI-7`, `NTI-8`) | "Read less" overlaps the Airlock/RTK work already built; "say less" is a prompt style, worth an opt-in only if local models keep quality. |
| TokenSave (MIT, Rust) / Serena (MIT) | **Study** (`NTI-6`) | NEXUS has its own code graph (`EMB-3`); compare tokens per solved task before adding anything. |
| TokenEconomizer (Microsoft, MIT) | **Study → Native** (`NTI-9`) | Its three mechanisms map onto experience memory (`LRN`), MCP-NX and the proxy loop blocker; two gaps (tool pruning, 3-session fact confirmation) are cheap to add if measured. |
| browser-use (MIT) | **Native** on the existing broker (`NTI-10`, `NTI-11`) | NEXUS has a hardened headless browser broker (CAP-306) but no multi-step browser agent; site learning can't read JavaScript-rendered sites. |
| agency-agents (MIT) | **Native-import** (`NTI-12`) | A roster of specialist agent definitions (markdown); import as data into Develop agents and route to them by category. |
| agentic-flow (MIT), oh-my-claudecode (MIT), superpowers, spec-kit, BMAD, Taskmaster | **Study** (`NTI-13`) | Orchestration patterns; NEXUS has coordinator workflows (`CWF`) and the Develop board. Compare first, copy ideas only where a gap shows. |
| REA (MIT) | **Support** (`NTI-16`) | A developer-side MCP toolset for reverse engineering; useful to the people building NEXUS, not something NEXUS ships. Rules in section 7. |
| LM Studio + LM Studio Bionic (closed source) | **Native** API compatibility + parity map (`NTI-14`, `NTI-15`) | NEXUS already loads LM Studio's model folder (`NFL-1`); add an LM Studio-compatible API so LM Studio clients work against NEXUS. Built from public docs and the MIT `lms` / `lmstudio-js` sources, not by reverse engineering the app. |
| Inkling 2 Mini (Thinking Machines, Apache-2.0) | **Native** model support (`NTI-17`) | Looped mixture-of-experts: a new architecture idea (re-running shared layers) the native runtime does not have. |
| llama.cpp (MIT) | **Support** as reference only (`NTI-18`) | Owner rule 2026-11-30: llama.cpp runs count as a mock; NEXUS is native. Keep it as the correctness oracle and GGUF reference. |
| fast-anything (MIT/Apache-2.0) | **Native** (owner 2026-12-12): pinned upstream fork + `nexus fast` + NEXUS model as its agent (`NTI-19`, `NTI-39`..`NTI-44`) | Ports a user's hot functions to Rust and proves them on real calls; built 2026-12-12 ([feature page](../features/fast-anything.md)). |
| Model routers: OmniRoute, FreeLLMAPI, LiteLLM, claude-code-proxy, free-claude-code | **Study** vs `router9` (`NTI-21`) | 9router is already ported; check what the others add. Free-key aggregators can break provider terms. |
| Awesome lists, glama.ai | **Native-import** catalog (`NTI-22`) | Feed a searchable connector/tool catalog with licence detection; no code imported. |
| Firecrawl, Odysseus, EdgeEver, ChatTTS (AGPL-3.0) | **Support only** (`NTI-27`) | AGPL: talk to a separately run copy, never link or copy (same rule as ARTEX). |
| Coding agents, chat apps, workflow apps from the video | **Support** (`NTI-28`, `NTI-30`) | They are clients; NEXUS's job is to serve them well through its OpenAI/Anthropic-compatible proxy. |
| Web-motion libraries (GSAP, Motion, Three.js, ...) | **Skip** for the engine (`NTI-29`) | Front-end libraries; only relevant to `site/` or `claude-ui`, not the engine. |

## 1. Rules this plan follows

1. **Opt-in, off by default** (owner 2026-12-05): new code lives in its own module or crate behind a feature or an
   environment switch; nothing changes the default request path.
2. **Benchmark first for improvements** (owner 2026-12-06): every row that claims "faster", "fewer tokens" or "better"
   is a **Study** with a named baseline and a pass threshold. Rows that add a missing *capability* (open a DOCX,
   browse a JS page) are **Plan** rows with a quality gate instead (output compared to the upstream tool on fixtures).
3. **Licence gate** (`LIC` licence detection, `CLAUDE.md` §2): MIT / Apache-2.0 / BSD ideas may be re-implemented
   with credit. AGPL and unclear licences: separate program only. Model weights are checked one by one (several
   media models in the list are non-commercial or custom-licensed).
4. **No reverse engineering where it is not allowed.** REA is used on open-source software, on NEXUS itself, or for
   black-box interoperability observation where the software's terms allow it. Section 7 has the details for
   LM Studio.
5. **Native first** (owner 2026-11-30): Python/Node upstream code is never shipped as a NEXUS dependency for a
   Native row; it may be run in a study, outside the product, to produce a baseline.

## 2. Link verification (`NTI-0`, done 2026-12-12)

Every GitHub repository in the owner's file was checked with `git ls-remote` (does GitHub answer with a HEAD commit?)
using [`scripts/research/nti_link_check.py`](../../scripts/research/nti_link_check.py) on the list
[`docs/research/data/nti-repo-list.txt`](../research/data/nti-repo-list.txt). Evidence: section 12.

- **All 158 repositories exist and are public.** The method was checked against made-up names, which correctly
  fail.
- **Four links in the file were cut off** ("browse...", "awesome-m...", "t..."). Completed as
  `browser-use/browser-use`, `punkpeye/awesome-mcp-servers`, `awesome-selfhosted/awesome-selfhosted` and
  `aovestdipaperino/tokensave` (TokenSave's README now points to `tokensave-dev/tokensave-cli`, its new home).
  `orgs/PodcastAPI` is an organisation page, not a repository.
- **Two "websites" are unofficial fan sites**, not the projects' own: `llama-cpp.com` and `markitdown.online` both
  say so on the page. Use the GitHub repositories instead. fast-anything's README also warns that
  `fast-anything[.]com` (with a hyphen) is not theirs; the real site is `fastanything.com`.
- **Licences found** (from each repository's LICENSE file, 2026-12-12):
  MIT: LLMLingua, Repomix, MarkItDown, browser-use, REA, TokenSave, TokenEconomizer, agentic-flow,
  oh-my-claudecode, agency-agents, OmniRoute, Unlimited-OCR, Serena, Context7, AnyDoc, FreeLLMAPI, Magpie, Vexor,
  jev-ultrafast, jev-social, deja-vu, strata, freefield, yogurt.
  Apache-2.0: Caveman, Grok Build, Bernini, Audio8 TTS. MIT-or-Apache: fast-anything. BSD-2: WhisperX.
  **AGPL-3.0: Firecrawl, Odysseus, EdgeEver, ChatTTS.** Custom: Fish Speech ("Fish Audio Community License",
  Oct 2026) — read before any use. No LICENSE file found at the usual path: karpathy/autoresearch,
  Qwen-Image-2.1, Wan2.1 (Wan2.1 may use another file name) — check before use.
  **Second pass** (all 145 licence files): 7 more AGPL projects, source-available (n8n, Dify, LobeHub, Remotion),
  open-core, Commons Clause and non-commercial lists, and 13 repositories with no root LICENSE; full table in
  [item 06 §3](../research/nti-items/06-video-list.md).
- Several names in the video list are **not what the label says**: "Grock Build" is `xai-org/grok-build`, "Codeex"
  is `openai/codex`, "Chat Auto Research" is `karpathy/autoresearch`. The repositories exist; the labels were typos.

## 3. Claims in the file that were checked

### 3.1 The "math breakthrough" text

The text reads as a summary, not a source. What public reporting says, as of 2026-12-12:

| Claim in the text | What was found | Status |
|---|---|---|
| Claude work on the Riemann zeta function | Anthropic research post (Aug 2026): Claude raised the proven share of zeta zeros on the critical line from 41.6% to 67.2%, with a Lean formalization. It says plainly this is **not** a proof of the Riemann Hypothesis. | Verified, narrow result |
| Levent Alpöge "formally addressed the Riemann Hypothesis" | Second pass (2026-12-12, [item 03](../research/nti-items/03-math-results.md)): on 2026-11-20 Alpöge released a Lean proof, made with Claude, of RH and GRH **for Dirichlet L-functions** (~17.4 M lines; a ~76,000-line shorter proof followed 11-25). Only the three standard axioms; passed several independent kernels (Sutherland, Rubinstein, others); Lean FRO + Mathlib Initiative state full confidence. Human-readable expositions are in progress (arXiv:2612.09198) and still leave key steps to the formal proof; not peer reviewed. | **Machine-verified; not yet understood or peer reviewed** |
| "Eight additional major problems including abc and effective Roth" | An announcement summarised around 2026-12-07 claims abc inequalities over number fields, Vojta/Bombieri–Lang, effective Roth and Mordell, effective Zilber–Pink. Released material is **41 Lean statement files with `sorry` placeholders — no proofs**. | **Announced only, unverified** |
| A single "right definition" unifies them | Comes from commentary, not from a released paper. | Unverified |
| Breakthroughs threaten banking/encryption | No released result breaks RSA, elliptic curves or lattice crypto. A GRH proof would turn some *conditional* results into theorems (for example, deterministic primality testing); it does not give a factoring or discrete-log algorithm. | **Not supported** |

What NEXUS can usefully take from it today, without depending on the claims being true:

- **Machine-checked ≠ understood.** The pattern ("proof checks in Lean, nobody can read it yet") is the same honesty
  rule NEXUS already uses for evidence: a verifier passing is recorded separately from human review. `NTI-23` adds
  a Lean 4 checker as a *supported* MCP tool so a local or remote model's proof attempts can be checked, with the
  result stored as evidence, never as "accepted".
- **Crypto agility anyway.** Independent of these claims, long-lived NEXUS signatures (`.nxm`, `.nxu`, receipts)
  should be able to move to ML-DSA (FIPS 204), which the `.nxm` signature identifier already allows. `NTI-24` is a
  study row that lists every signing/key-exchange site and what a switch would cost. It is not urgent because of the
  math news.

### 3.2 The model-debate transcript

The transcript is three chat models role-playing a debate about AGI and human control. It is not evidence about any
real system's behaviour. The part worth noting for NEXUS is the design point the "Claude" side argues and that NEXUS
already follows: **people must be able to refuse and to replace the system** — approvals on every risky action
(MCP-NX exec gate, ARTEX engagement approvals), tamper-evident audit chains, rival checks (two auditors that can
disagree), and no unattended path for destructive work. Nothing to build from it beyond keeping those rules in the
new rows below (the browser agent `NTI-10` and the orchestration rows `NTI-13` inherit the approval gates).

## 4. What NEXUS already has (so nothing is built twice)

| Need | Already in NEXUS | Where |
|---|---|---|
| Cut big tool outputs before the model reads them | Data Airlock: >250-token outputs archived, replaced by a ~30-token concept map; targeted slice queries | `crates/nexus-airlock`, [nexus-airlock](../features/nexus-airlock.md) |
| Keep prompts small and cache-stable | Context Packer: 6-section KV-prefix stabiliser, ~500-word working-memory budget, scrubber | `crates/nexus-packer`, [nexus-packer](../features/nexus-packer.md) |
| Prompt modifiers / token-saving pipeline | RTK filters, Caveman/Ponytail-style modifiers listed as done in the UMF middleware spec | `docs/track2/nexus_universal_model_architecture_umf_middleware_specification.md` |
| Learn from repeated failures | Experience memory (LRN): one lesson per failure kind, loop blocker in the proxy | [experience-memory](../features/experience-memory.md) |
| Code index for agents | Code graph workspace `EMB-3` (symbols, safe replace, undo), tree-sitter study `EMB-16` | [embodied-databases](../features/embodied-databases.md) |
| Browser for agents | CAP-306 browser broker: headless Chromium, ephemeral profile, SSRF-safe egress proxy, CDP over a pipe | `crates/nexus-proxy/src/mcp_nx/browser.rs` |
| Learn a website | Site learning into catdb (static fetch, 30-day window, slow crawl, SSRF guard) | [site-learning](../features/site-learning.md) |
| Documents into retrieval | Document index with native embeddings; **text/Markdown/images only**, office/PDF refused | `crates/nexus-runtime/src/documents.rs`, [document-embedding](../features/document-embedding.md), [native-ocr](../features/native-ocr.md) |
| Run LM Studio / Ollama / GGUF models | Direct loading, in-process, no llama.cpp process | [direct-model-loading](../features/direct-model-loading.md) |
| Route to many providers | 9router port | [router9](../features/router9.md) |
| MCP servers | TypeScript MCP gateway + MCP-NX tool layer | [mcp-gateway](../features/mcp-gateway.md), [mcp-nx](../features/mcp-nx.md) |
| Multi-agent work | Coordinator workflows, Develop board, `nexus` CLI agent | [coordinator-workflows](../features/coordinator-workflows.md), [develop-tab](../features/develop-tab.md), [nexus-agent-cli](../features/nexus-agent-cli.md) |
| Licence checks | Licence detection + accepted-licence selector | [licence-detection-and-pools](../features/licence-detection-and-pools.md) |

## 5. The headline tools, one by one

### 5.1 MarkItDown → native document conversion (`NTI-1`, `NTI-2`) — Native

**What it is.** A Python library and CLI that turns PDF, Word, PowerPoint, Excel, HTML, CSV/JSON/XML, EPUB, ZIP,
images (OCR/description) and audio (transcription) into Markdown for LLMs; it also ships an MCP server.

**Gap in NEXUS.** `documents.rs` extracts only plain text, Markdown and images; PDF/DOCX/EPUB are refused by name
("helper-only"). Site learning and catdb teaching inherit that limit, so a learned documentation site skips every
PDF.

**Plan.**
- `NTI-1`: a new opt-in module (`nexus-runtime` feature `docconv`, or a small crate `nexus-docconv`) that converts
  the **ZIP+XML office formats** (DOCX, PPTX, XLSX), **EPUB**, **HTML**, **CSV/JSON/XML** to Markdown in Rust: headings,
  lists, tables, slide titles/notes, sheet tables, links, alt text. These are ZIP files of XML: parse with a
  size-capped ZIP reader and an XML parser with entity expansion off. Wire it into the document index,
  `nexus-catdb teach`, and site learning (follow PDF/DOCX links it currently skips).
- `NTI-2`: **PDF text layer** (separate row because the dependency needs vetting: PDF parsers have a long CVE
  history). Image-only pages already go to native OCR (`nx:ocr`). Audio files already go to native ASR.
- **Quality gate.** A fixture corpus (public-domain/self-made documents) is converted by MarkItDown (study only, run
  outside the product) and by NEXUS; pass when text recall ≥ 98% and every table keeps its cell count.
- **Security.** Zip-bomb limits (entry count, total inflated size, ratio), no external entities (XXE, CWE-611),
  no path use of entry names (CWE-22), macros never run (VBA parts ignored), output size capped (CWE-400).
- **Feeds the database:** NXDB ingest partitions (see the database plan); catdb leaves get a source citation per
  converted section.

**Built 2026-12-12 (`NTI-71`).** `nexus-catdb` owns a converter hook type (`docs.rs`, because catdb and site
learning sit below the runtime); the runtime supplies a hook that runs the isolated `nexus-docconv` helper and the
CLIs run the same helper program (`ExternalConverter`, absolute `NEXUS_DOCCONV_BIN` or next to the program, never
PATH). `nexus-catdb teach FILE.docx` and the runtime `teach` op with `document` + `name` teach one passage per
section (heading-aware chunks, up to 1,024), each citing the file. Site learning follows PDF/office/e-book links
only when the helper is installed and `learn_documents` is on (raw download capped by `max_document_bytes`, media
type allow-list, octet-stream only by extension); a scan is skipped as `document_needs_ocr`. The desktop file
picker is `NTI-75`.

### 5.2 Repomix → `nexus pack` (`NTI-5`) — Native

**What it is.** Packs a repository into one AI-friendly file (XML/Markdown/JSON), honours `.gitignore`, counts tokens
per file, runs a secret check (Secretlint), and can "compress" code to signatures with tree-sitter.

**Plan.** A `nexus pack` subcommand (and a Develop tab action) that writes the same kind of file from NEXUS's own
pieces: the code graph (`EMB-3`) for signatures-only output, the existing secret scan rules for redaction, the
runtime tokenizer for exact per-model token counts, include/exclude globs, and a token budget that drops the
largest low-value files first. Output formats: Markdown and XML. Pass when a pack of nexus-engine is reproducible
byte-for-byte and the secret scan finds the planted test secrets.

**Built 2026-12-12** ([feature page](../features/nexus-pack.md)). The gate passed: nexus-engine packs to the same
bytes twice, and none of 11 planted fake secrets reaches the pack (Repomix 1.19.0 let 8 through: it removes only
whole files its Secretlint rules flag). Two parts of the plan are simpler than written and moved to new rows: token
counts are a 4-characters-per-token estimate (Repomix's o200k count shows it 6% low on Rust code; exact per-model
counts = `NTI-73`), and signatures are a line heuristic (EMB-3 code-graph signatures and the Develop tab action =
`NTI-74`).

### 5.3 LLMLingua / LLMLingua-2 → compression study, then native (`NTI-3`, `NTI-4`) — Study

**What it is.** Prompt compression. LLMLingua-2 is a small BERT-class encoder (xlm-roberta / multilingual BERT)
trained to label each token keep/drop, 3–6× faster than the first LLMLingua; reported up to ~20× compression with
small quality loss on its benchmarks.

**Why a study first.** NEXUS already removes most waste *structurally* (Airlock replaces tool dumps by a concept map;
Packer budgets working memory). A token classifier compresses *prose*, which is what remains: retrieved passages,
catdb routed context, long user documents. Whether it helps on NEXUS's local models is unknown.

**`NTI-3` study.** Baseline = Airlock + Packer as they are. Candidate = baseline + LLMLingua-2 compression of routed
context and retrieved passages at 2× and 4×. Tasks: catdb/dbrt question sets from `arena-nexus-engine`, a
long-document QA set, and the CLI agent task set. Measure answer accuracy, prompt tokens, time to first token.
**Pass:** ≥ 30% fewer prompt tokens with ≤ 1 point accuracy loss on every set. The upstream Python package may be
used in the study only.

**`NTI-4` (only if `NTI-3` passes).** Run the LLMLingua-2 classifier natively (the runtime already runs BERT-class
encoders for embeddings), as an opt-in Packer stage and as a catdb "compressed passage" slot (format owned by NXDB).
Never compress the person's own prompt or code/diagnostic lines (Adobe's CAVEWOMAN result and the Airlock's
byte-exact diagnostic rule agree on this).

### 5.4 Caveman → "say less" and "read less" (`NTI-7`, `NTI-8`) — Study

**What it is.** A tool that makes coding agents answer in fewer words ("say less") and shrinks logs, diffs, JSON,
test output and web pages before the model reads them ("read less"), plus model auto-selection and script reuse.
Its README cites outside results: Adobe Research (cost cut 1.4–2.4×), JetBrains A/B (no measurable quality loss,
8.5% fewer output tokens), Elastic (63.6% fewer response tokens).

**Overlap.** "Read less" is close to what the Airlock + RTK filters already do; NEXUS's master checklist already marks
Caveman-style modifiers as covered by Airlock/Packer. So:
- `NTI-7` study: an opt-in answer-style mid-prompt extension (`MPX`) with three levels, measured on NEXUS local models
  (small models may lose accuracy when told to be terse). Pass: ≥ 25% fewer output tokens, no accuracy loss on the
  CLI agent set.
- `NTI-8` study: query-aware folding of tool output ("keep only lines the ask needs, say what was folded") as an
  Airlock mode, compared to the current concept map. Pass: fewer follow-up `artifact.query` calls *and* fewer total
  tokens per solved task.

### 5.5 TokenSave and Serena → code-graph study (`NTI-6`) — Study

**What they are.** TokenSave (Rust, libSQL) gives agents a pre-indexed code knowledge graph over MCP (search,
callers, task context). Serena gives symbol-level find/edit tools over language servers.

**Plan.** NEXUS's code graph (`EMB-3`) already offers symbol views and safe replace. `NTI-6` measures tokens and tool
calls per solved task on the same coding tasks with: plain grep/read, `EMB-3`, TokenSave, Serena (the last two run
as separate MCP servers). Build only the missing pieces that the winner shows (likely: callers/callees queries and a
"task context" bundle). Results also tell `NTI-5` which compression to use.

### 5.6 TokenEconomizer → experience-driven cost control (`NTI-9`) — Study, then Native

**What it is.** A Microsoft Research plugin that cut mean cost 18–31% on SWE-Bench in its paper's runs with three
mechanisms: *micro-skills* (repository facts learned from repeated failures, stated at session start once three
sessions confirm them), *tool pruning* (tools unused over p prompts across m sessions are left out), and a *loop
guard* (a judge model detects a stuck turn and adds one redirect note).

**Mapping.** Micro-skills ≈ LRN lessons (NEXUS lacks the "three confirmations before stating, drop on contradiction"
rule). Tool pruning: NEXUS has no per-tool usage-based pruning; MCP-NX already records tool telemetry. Loop guard ≈
the proxy loop blocker, which blocks repeats but has no judge redirect.

**`NTI-9`.** Add the two missing rules as opt-in, then measure tokens per solved task on the CLI agent set with and
without them. Pass: ≥ 10% fewer tokens, no pass-rate loss. Storage of micro-skills goes in catdb lessons.

### 5.7 browser-use → a native browser agent on the hardened broker (`NTI-10`, `NTI-11`) — Native

**What it is.** A Python library that lets an LLM drive a browser: it numbers the page's interactive elements, gives
the model a compact list, and runs a plan→act→observe loop with tabs, memory and file downloads.

**Plan.**
- `NTI-10`: on top of the CAP-306 broker (ephemeral profile, SSRF-safe proxy, CDP over a pipe), add the agent layer:
  interactive-element indexing from the DOM snapshot, a compact "page state" for the model, an action set (click
  n, type n, scroll, back, open tab, extract), step and time budgets, and screenshots stored in the screen atlas
  (`EMB-1`) so repeat visits are cheap. Every form submit, login, purchase or download needs an approval card
  (MCP-NX exec gate). Uses the person's own browser **never**.
- `NTI-11`: site learning gets a "render JavaScript" option that fetches through the broker, for documentation sites
  the static crawler sees as empty. Same 30-day window and slow crawl.
- **Quality gate.** A local test site with 20 scripted tasks (forms, tabs, pagination, JS-only content); pass when
  the agent finishes ≥ 18 with a 7B local model within budgets. The browser-use benchmark tasks are a later,
  optional comparison.

**Built 2026-12-12** ([feature page](../features/browser-agent.md), command [`nexus-browse`](../commands/nexus-browse.md)).
`crates/nexus-proxy/src/mcp_nx/browser_agent.rs` adds the agent layer on the CAP-306 broker; `browser.rs` gained tabs,
back, a settle wait, an isolated JavaScript world for the agent's own page functions, a browser-level write gate
(every non-GET request of every agent tab is paused and refused unless the current action was approved), pop-ups
closed while paused, and downloads refused or stored under the browser's random id. Approvals are signed one-use
cards from `approval.rs`. GET forms (searches) need no approval; everything that posts does, and the write gate also
stops a page script's own POST. The 20-task local site and gate test are in
`crates/nexus-proxy/tests/nti10_browser_agent.rs`. Not built yet: screenshots in the screen atlas (`NTI-77`) and the
runtime/desktop wiring (`NTI-78`). The gate is open: a 1.5B model is too weak (0 of 3 tasks tried); the 7B run is
next.

### 5.8 agency-agents → specialist roster import (`NTI-12`) — Native-import

**What it is.** A large MIT collection of specialist agent definitions (one markdown file each: identity, mission,
workflow, deliverables, success metrics), grouped by division (engineering, design, marketing, testing, ...), with
installers for Claude Code, Cursor, Codex, Gemini and others.

**Plan.** An importer that reads these files (and the same shape from other skill/agent lists) into NEXUS agent
profiles for the Develop tab and the `nexus` CLI: name, division, system prompt, tools wanted. A catdb category tree
"roles/<division>/<agent>" lets the router pick a specialist for a task. Profiles are text only; tool access still
comes from NEXUS's own allow-lists, never from the imported file. Credit in `CREDITS.md`. Pass when 100% of the
upstream files import, and the picker chooses the expected division on a 50-task labelled set ≥ 80% of the time.

**Built 2026-12-12** ([feature page](../features/agent-roster.md)). A pinned copy of the roster (commit `dca2ec4`,
283 agent files, 18 divisions, `divisions.json`, `LICENSE`) lives in `third_party/agency-agents/` with a per-file
SHA-256 manifest and a sync script that refuses hidden bidi/tag characters. `nexus-catdb roles import` imports all 283
files with no errors (one profile flagged for an override-instructions phrase; 17 ask for tools, recorded only).
Routing on the 50-task set written before any result: tree 54%, search 64% top-1, 88% with a right-division role
among 5 suggestions; an embedding picker (nomic-embed-text-v1.5 on the native runtime) reached 56% top-1, so it was
not built. Misses are mostly upstream taxonomy overlap. Picks ship as suggestions a person chooses from; the 80% gate
moves to `NTI-76` with a held-out set. `NTI-76` (2026-12-12) measured 184 held-out tasks from an independent author: best
picker 69.0%, Phi-4-mini 46.2%, so routing stays suggestions ([study](../research/nti76-role-routing-study.md)).

Second pass (2026-12-12, [item 05](../research/nti-items/05-agency-agents.md)): the repository also has its own
multi-agent playbook (seven phases, gates, handoff forms, runbooks with rosters), an MCP memory contract and a desktop
app. NEXUS takes all of it: `NTI-55` (runbook team templates), `NTI-56` (Agents library view), `NTI-57`
(`nexus --agent`), `NTI-58` (memory contract on `nexus-catdb mcp`). `NTI-55`, `NTI-56` and `NTI-57` were built on
2026-12-12, with `NTI-26` (skill import) and `NTI-49` (plan files).

### 5.9 agentic-flow, oh-my-claudecode and the "productivity" list (`NTI-13`) — Study

agentic-flow (MIT; self-learning routing hooks, background workers, many MCP tools, swarms) and oh-my-claudecode
(MIT; multi-agent modes on top of Claude Code) are orchestration layers. The video's productivity list adds method
kits: superpowers, spec-kit, BMAD, Taskmaster, planning-with-files, gstack, deja-vu. NEXUS already has coordinator
workflows, sweep modes and the Develop board. `NTI-13` is a written comparison (feature → NEXUS equivalent → gap),
then one measured study for the most promising gap (likely: learned agent routing from past outcomes, which fits the
LRN feedback loop). No code is copied; ideas are credited.

### 5.10 llama.cpp (`NTI-18`) — Support (reference only)

Kept as the correctness oracle (logit comparisons in native-runtime tests), the GGUF reference, and the
`ggml-ternary-bridge` study. Not a runtime dependency (owner 2026-11-30).

### 5.11 fast-anything (`NTI-19`, `NTI-39`..`NTI-44`) — Native (changed 2026-12-12 by the owner)

First pass said Skip for the engine. The owner then asked to include it natively and keep a constant fork of upstream
main in NEXUS's source. Built the same day: the whole upstream tree pinned in `third_party/fast-anything/` with a
SHA-256 manifest and a sync tool (with recorded lockfile security bumps), `nexus fast ARGS...`, and `nexus ... -`
so the local NEXUS model can be its porting agent (the plumbing is proven end to end with a mock model). It is for
*users'* apps (Python, Node, Go, Java, C/C++, ...); NEXUS's own hot paths are already Rust. Later the same day:
the Develop "Speed up" card (`NTI-41`), the MCP catalog entry with approval holds (`NTI-42`), installer packaging
(`NTI-43`, Linux proven) and the real-model porting eval (`NTI-44`). Full review:
[`nti-items/02-fast-anything.md`](../research/nti-items/02-fast-anything.md).

### 5.12 Inkling 2 Mini (`NTI-17`) — Native model support

From the model card (2026-11-20, Apache-2.0): 26.4B total / 5.4B active parameters; 24 decoder layers with sparse MoE
(8 of 128 experts per token); **the middle 12 layers run three times with shared weights** (48 layer applications per
token); mixed local/global attention; up to 1M context; a vision encoder (text+image in, text out). Weights are one
~20 GB checkpoint in mixed NVFP4 and MXFP8; GGUFs exist (Unsloth). Reported SWE-bench Verified 79.2%.

**Why it matters for NEXUS.** Looped layers are "more compute from the same weights": a direct fit for the Rubik's
Cube runtime and neuro-synaptic reuse ideas, and for the database design (a small resident core reused several times
while experts stream from storage). **Plan:** route to the native runtime / native format loading threads as new rows:
(a) loop schedule in the layer plan (repeat count per layer range), (b) NVFP4 + MXFP8 block decode at load (FP8 exists;
NVFP4 is new), (c) the local/global attention pattern, (d) GGUF architecture name once llama.cpp's support is merged.
PC check on the owner's Windows PC (A: drive), CPU first; GPU only with the person's yes (GPU rule 2026-12-01).

### 5.13 Model routers and free-API tools (`NTI-21`) — Study

OmniRoute, FreeLLMAPI, LiteLLM, claude-code-proxy, free-claude-code, Magpie, awesome-freellm-apis. NEXUS ported
9router already. `NTI-21` is a feature-diff table (fallback, cost tracking, key pools, Anthropic↔OpenAI translation,
caching) against `router9`; build only gaps that the router9 tests can measure. **Risk:** tools that pool free keys
or proxy consumer subscriptions may break provider terms of service; NEXUS will not ship key pooling across
accounts.

### 5.14 Usage accounting (ccusage) (`NTI-20`) — Plan, small

A per-session token and cost ledger (input/output/cache tokens per model, per thread) read from proxy telemetry, shown
in the Develop tab. First step: check what proxy telemetry already records; build only the missing view.

## 6. The long video list, by group

| Group | Projects (all verified to exist) | Decision | Row |
|---|---|---|---|
| Coding agents (clients) | Claude Code, Codex, Gemini CLI, Qwen Code, Grok Build, Cline, Kilo Code, Roo Code, Aider, Continue, Goose, Crush, Strata, Caveman Code | **Support**: a compatibility matrix against NEXUS proxy + router9 (tool calls, streaming, long prompts) | `NTI-28` |
| Local runtimes | llama.cpp, LocalAI, vLLM | **Support** as references/oracles; NEXUS is native | `NTI-18` |
| Token savers | Caveman, TokenSave, TokenEconomizer, ccusage, LLMLingua | see 5.3–5.6, 5.14 | `NTI-3`..`NTI-9`, `NTI-20` |
| Routers / free APIs | OmniRoute, 9router, FreeLLMAPI, Magpie, LiteLLM, claude-code-proxy, free-claude-code, awesome-freellm-apis | see 5.13 | `NTI-21` |
| Web motion / UI libraries | GSAP (+skills), Motion, Anime.js, Lenis, Rive, Theatre.js, Three.js, R3F, Drei, React Bits, Magic UI, Motion Primitives, shadcn/ui | **Skip** for the engine; optional for `site/` and `claude-ui` | `NTI-29` |
| Design / video skills and generators | unslop, impeccable, design-md, stitch-skills, screenshot-to-code, Onlook, bolt.diy, Remotion (+skills), video-shotcraft, agent-video-toolkit, stickman director, hand-drawn diagrams, dashi-ppt | **Native-import** where they are skill files (`NTI-26`); apps are **Support** | `NTI-26` |
| Chat / research apps | Odysseus (AGPL), LibreChat, LobeHub, NextChat, Jan, AnythingLLM, Open Notebook, Vane, Khoj, GPT Researcher, DeerFlow, OpenManus, OpenHands, Skyvern | **Support** through the OpenAI-compatible API; ideas for Develop research mode go to `NTI-13` | `NTI-30` |
| Media models | Stable Diffusion WebUI, InvokeAI, Qwen-Image-2.1, Bernini, Wan2.1, diffusers, WhisperX, Fish Speech, ChatTTS (AGPL), Audio8 TTS, Unlimited-OCR | Model families go to the native runtime / OGEC threads as candidate rows after a licence check; apps are **Support** | `NTI-25` |
| Automation / workspace apps | n8n, Activepieces, Flowise, Dify, EdgeEver (AGPL), AppFlowy, Quill, Cap, MoneyPrinter Turbo, Shorts Generator, yogurt, freefield | **Support** (n8n-mcp exists as an MCP server) | `NTI-30` |
| Skills and agent libraries | anthropics/skills, vercel agent-skills, antfu, mattpocock, Karpathy skills, obsidian-skills, scientific-agent-skills, academic-research-skills, deep-research skill, Skill Seekers, awesome-claude-code/skills lists, agency-agents | **Native-import** into the skill library (`EMB-5`) and agent roster | `NTI-12`, `NTI-26` |
| MCP servers | Context7, Playwright MCP, Chrome DevTools MCP, GitHub MCP, n8n-mcp, Serena, open-seo-mcp, REA | **Support** through the MCP gateway; listed in the catalog | `NTI-22` |
| Crawling / docs | Firecrawl (AGPL), AnyDoc (MIT), webscraping skill, Vexor | Firecrawl **Support only**; AnyDoc's ideas feed `NTI-1`/`NTI-11` | `NTI-27`, `NTI-1` |
| Curated lists | awesome, awesome-mcp-servers, awesome-selfhosted, glama.ai, context-awesome | **Native-import** catalog with licence detection | `NTI-22` |
| Marketing / social skills | no-ai-slop, instagram skill, email marketing bible, x-article publisher, jev-social | **Skip** for the engine (content skills; importable by users via `NTI-26`) | — |

## 7. LM Studio, LM Studio Bionic and REA

**LM Studio** is a closed-source desktop app (local models via llama.cpp and MLX engines, OpenAI-compatible server,
its own REST API, `lms` CLI and `lmstudio-js` SDK — the last two are open source, MIT). **Bionic** (launched
2026-07, v1.2.x) is a separate closed-source agent app: code projects pointed at a local folder with inline diffs,
"work" projects that edit documents and spreadsheets in a sandbox, native web search, automatic checkpoints with
roll-back, parallel sessions per project, a local voice keyboard (Voxtral), local models or LM Studio's cloud models
with zero data retention, and remote models over LM Link.

**How REA fits, and where it must not be used.** REA (MIT) connects a coding agent to tools that inspect native
binaries, JavaScript/Electron apps, .NET assemblies and websites, with Hopper/Ghidra/IDA for native code. LM Studio
and Bionic are commercial closed-source apps; their terms of use may forbid reverse engineering, decompiling or
copying. So this plan does **not** decompile them. Instead:

1. Read the public docs and changelogs, and the MIT `lms` / `lmstudio-js` sources, for the API shapes.
2. Observe **only NEXUS's own side** of the conversation with a locally running LM Studio server (requests NEXUS
   sends and answers it gets) to confirm wire compatibility — interoperability testing, no inspection of LM Studio's
   code.
3. Use REA freely on open-source software (llama.cpp, browser-use, MarkItDown) and on NEXUS's own binaries (finding
   hot paths, auditing what the desktop app does).
4. Before any REA run against a closed app, the owner reads that app's licence; if it forbids reverse engineering,
   the run does not happen. Any finding is written as behaviour notes, and the code is written from those notes
   (clean-room, same rule as ARTEX).

**Rows.**
- `NTI-14`: an opt-in LM Studio-compatible API (model list/load/unload and chat endpoints in LM Studio's REST
  shape, alongside the OpenAI-compatible routes). Built 2026-12-12 on `nexus-runtime serve` from LM Studio's public
  REST docs ([feature page](../features/lmstudio-api.md)). Reading the docs showed that `lms` and the `lmstudio-js` /
  `lmstudio-python` SDKs do not use this REST API but a WebSocket protocol, so the gate became "the documented REST
  examples answer in the documented shapes", and the SDK protocol moved to its own row (`NTI-79`, from the MIT SDK
  sources only).
- `NTI-15`: a Bionic parity map (feature → NEXUS equivalent → gap): parallel sessions (Develop threads), checkpoints
  (Develop Changes review/keep), sandboxed work projects (`nexus` jail), voice keyboard (dictation, native ASR), web
  search (site learning + browser agent), LM Link (peer swarm). Gaps become rows in the owning plans.
- `NTI-16`: REA as a *supported* developer MCP tool: a page in `docs/` with the setup, the rules above, and an
  example "explain how this open-source feature works" investigation. Not shipped in NEXUS.

## 8. How these tools improve the database-model architecture

Storage, partitions and formats belong to the NXDB plan (`nexus-database`, `docs/roadmap/NXDB-ARCHITECTURE-PLAN.md`);
this table lists only the tool side and the hook it needs.

| Tool row | What it adds to catdb / `.dbrt` / NXDB | Hook needed in the database design |
|---|---|---|
| Doc conversion (`NTI-1`, `NTI-2`) | Office files and PDFs become teachable sources, with a citation per section | ingest partition accepts Markdown + source map |
| Compression (`NTI-3`, `NTI-4`) | More routed leaves fit in the same context budget; compressed copies of long passages | a "compressed passage" slot next to the original (original always kept) |
| Packing + code graph (`NTI-5`, `NTI-6`) | A repository becomes a category tree (crate → module → symbol) with signature-only leaves | a code-graph partition kind |
| Micro-skills (`NTI-9`) | Facts confirmed three times become high-trust lessons; contradicted facts are dropped | confidence + confirmation count on lessons |
| Browser agent (`NTI-10`, `NTI-11`) | JavaScript-rendered sites can be learned; screen atlas keeps page layouts | none new (site learning + atlas) |
| Agent roster (`NTI-12`) | Roles become a routed category; the router picks a specialist prompt per task | a "roles" tree |
| Inkling looped layers (`NTI-17`) | Evidence for "small resident core reused, experts streamed": the core loops, the experts come from storage | expert partitions loaded on demand |
| Lean checker (`NTI-23`) | Proof attempts and their checker verdicts stored as evidence with provenance | evidence records (verdict ≠ accepted) |
| safeguard modules (owner's `Database LLM.txt`) | owned by NXDB | — |
| `anydoc` conversion (`NTI-45`) | The concrete converter behind `NTI-1`/`NTI-2`: DOCX/PPTX/XLSX/PDF → Markdown with per-section offsets | same ingest partition; record converter name + version per source so a re-convert is detectable |
| Session-log import (`NTI-46`) | Past coding-agent sessions become lessons (failure → fix), secrets scrubbed first | lessons keep a source-session hash, never the raw log |
| Memory contract (`NTI-58`) | `remember` / `recall` / `rollback` / `search` over catdb, so outside agents read and write lessons through one MCP surface | rollback needs per-write version ids on lessons |
| Real-model porting eval (`NTI-44`), blind compare (`NTI-66`) | Scored runs (LiveCodeBench-style pass@1, blind votes) become training and routing signal for the database model | eval records stored with model id, task hash and verdict; votes never stored with the model name before the vote |
| Lean verifier (`NTI-51`), challenge checkers (`NTI-52`) | Only verified results are promoted to high-trust knowledge; unverified ones stay as claims | a `verified_by` field (checker id + hash); promotion refuses records without it |
| Refusals stick (`NTI-68`) | A refused action is itself a lesson ("the person said no to X here") | refusals are stored per project, never shared over P2P-AI |

## 9. How this feeds `arena-nexus-engine` research

`arena-nexus-engine` measured the database designs (CatDB: 42× faster routing than checking all 2,000 leaves, ~8×
less memory, 4 points accuracy cost vs flat on 20 Newsgroups; dbrt: 78.4% leaf accuracy with the kNN memory vs 72.0%
CatDB tree and 76.3% flat). The study rows here should run on those same datasets, so results compare:

- `NTI-3` compression: does compressing routed context let the tree use *more* leaves per prompt and close the
  4-point gap?
- `NTI-1` conversion: new benchmark corpora from public office/PDF documents (CatDB currently trains on text-only
  sets).
- `NTI-12` roster: a labelled routing set (task → role) to test category routing outside topic classification.
- `NTI-17` looped layers: does re-running a small resident core recover accuracy when fewer experts are read from
  storage?

- `NTI-45` conversion: the same 20 Newsgroups-style routing test on converted office/PDF corpora, to see whether
  conversion noise (tables, headers) costs routing accuracy.
- `NTI-44` / `NTI-66`: every model study is scored the LiveCodeBench way (owner rule 2026-12-12) before a
  database-model change is called an improvement; blind votes are a second, separate signal, never mixed into pass@1.
- `NTI-46` / `NTI-58`: does recalling lessons from past sessions raise pass@1 on repeated task families?

A pointer page with these experiments is in `arena-nexus-engine` at
`docs/research/native-tools-for-database-research.md`.

## 10. Status table

| ID | Task | Label | Status | Gate / evidence |
|---|---|---|---|---|
| NTI-0 | Verify all repository links, licences and the claims in the owner's file | Study | done (2026-12-12) | 158/158 repositories answer; section 2–3; run in section 12 |
| NTI-1 | Native DOCX/PPTX/XLSX/EPUB/HTML/CSV/JSON → Markdown, wired into documents, catdb teach and site learning | Native | done 2026-12-12: office/e-book/CSV via `NTI-45` (helper), catdb teach and site learning via `NTI-71`; HTML/JSON natively on every platform (`html_markdown.rs`, [feature page section 9](../features/document-conversion.md)), recall 100 % on the 3 fixtures (MarkItDown 0.1.10 also 100 % but leaked hidden page text 4×, NEXUS 0); site learning now drops hidden elements too | recall ≥ 98% vs MarkItDown on fixtures; zip-bomb/XXE tests |
| NTI-2 | Native PDF text-layer extraction (dependency vetted first) | Native | done 2026-12-12 via `NTI-45` + `NTI-72`: PDF text layer converts (recall 100%, fixture table 4 × 3); OSV check of pdf-inspector 1.27.2 / lopdf 0.45.0 clean (ttf-parser unmaintained, accepted); Windows is `NTI-70`, scans `NTI-47` | same gate; CVE check of the PDF crate |
| NTI-3 | Prompt-compression study: LLMLingua-2 vs Airlock+Packer on catdb/dbrt/long-doc/CLI sets | Study | done 2026-12-12, gate NOT met ([write-up](../research/nti3-compression-study.md), run `HistoryTest/runs/2026-12-12_203653Z_nti3-compression_da37df9`): Qwen2.5-1.5B on the native runtime, 60 items per set; long-article SQuAD loses 30.2 F1 points at 2x (95% interval -44.5 to -15.1) and 42.9 at 4x; HotpotQA distractor context is within noise (+2.0 at 2x); 60-81% fewer prompt tokens; catdb/dbrt/CLI sets not run because no result there could pass the every-set gate | ≥ 30% fewer prompt tokens, ≤ 1 point accuracy loss |
| NTI-4 | Native LLMLingua-2-style compressor as an opt-in Packer stage and catdb slot | Native (if NTI-3 passes) | not built 2026-12-12: `NTI-3` did not pass (owner rule: build only what measures better); question-aware passage selection belongs to catdb/NXDB routing instead | — |
| NTI-5 | `nexus pack` repository packer (Repomix parity: ignore rules, token counts, secret redaction, signatures mode) | Native | done 2026-12-12 (`claude-rust/core/src/pack.rs`, `nexus pack`; [feature page](../features/nexus-pack.md)): nexus-engine packs byte-identical twice; 0 of 11 planted fake secrets reach the pack (Repomix 1.19.0: 8 of 11); token counts are a 4-characters estimate (measured 6% low) and signatures a line heuristic, so exact counts and code-graph signatures move to `NTI-73`/`NTI-74` | reproducible pack; planted secrets redacted |
| NTI-6 | Code-graph study: grep vs EMB-3 vs TokenSave vs Serena, tokens per solved task | Study | done 2026-12-13: gaps built (`code_callers`, compact `code_outline`); EMB-3 3,429 tokens vs grep 14,695, Serena 3,046, TokenSave 5,491 ([study](../research/nti6-codegraph-study.md)) | build only measured gaps |
| NTI-7 | "Say less" answer-style mid-prompt extension | Study | done 2026-12-13, gate NOT met: 4.4% fewer output tokens (1.5B coder is already terse), but pass@1 15% → 25% (placeholder echoes 8 → 0); follow-up `NTI-111` ([study](../research/nti7-say-less-study.md)) | ≥ 25% fewer output tokens, no accuracy loss |
| NTI-8 | Query-aware tool-output folding as an Airlock mode | Study | done 2026-12-12, gate met: query-aware folding beat the Concept Map (held-out 6/6 solved, 1,681 tokens, 0 follow-ups vs 2/6, 2,409, 12); built opt-in `NEXUS_AIRLOCK_FOLD=1` ([airlock page](../features/nexus-airlock.md#query-aware-folding-opt-in-nti-8-added-2026-12-12), run `223014Z_airlock-nti8`); model-in-the-loop check is `NTI-101` | fewer tokens per solved task than concept map |
| NTI-9 | Tool pruning by usage + 3-confirmation micro-skills + judge redirect | Study → Native | partial 2026-12-13: pruning −45% tokens; pass side unmeasurable (1.5B floor, never called a tool); 7B re-run `NTI-PC-9`, nothing built yet ([study](../research/nti9-tool-pruning-study.md)) | ≥ 10% fewer tokens, no pass-rate loss |
| NTI-10 | Native browser agent on the CAP-306 broker (indexed elements, action loop, approvals) | Native | partly done 2026-12-12: `mcp_nx::browser_agent` + broker tabs/back/settle/isolated world/write gate/pop-up closing/downloads + `nexus-browse` command ([feature page](../features/browser-agent.md)); 11 deterministic browser tests pass (approvals refused and approved through signed cards, a page script's POST blocked, injection cannot leave the allow-list, element swap refused, typed passwords never in the report); quality gate **not met**: Qwen2.5-1.5B failed 0/3 tasks tried; Qwen2.5-7B-Instruct **14/20** (run `2026-12-12_215425Z_browser-agent-gate_c4216de`: relative links refused, repeated actions, one answer from the previous page), fixes and a held-out re-run in `NTI-87`; PC check `NTI-PC-6`; screen atlas `NTI-77`, runtime/desktop wiring `NTI-78` | ≥ 18/20 local tasks with a 7B model |
| NTI-11 | Site learning "render JavaScript" option through the broker | Native | done 2026-12-12: opt-in twice (config `render_javascript`, off by default and not settable from the window; per-site request flag, CLI `--render-javascript`; not offered to the MCP tool); new helper `nexus-render` (one JSON request, CAP-306 broker: site host only, public addresses or the exact checked private address, write gate, downloads refused, isolated-world read after the page stops changing); runner `nexus_sitelearn::render::ExternalRenderer` (cleared env, timeout kill, fixed codes); rendered HTML learned through the normal extractor/scrubber, dropped if the page left the scope, fetched HTML kept on failure. Gate met: JS-only fixture site 3/3 pages learned with citations, control 0, POST never reached the site, other host refused (run `2026-12-12_231353Z_render-javascript_75d4ebb`, 53 passed). Docs [site learning 2.5](../features/site-learning.md), [`nexus-render`](../commands/nexus-render.md) | JS-only fixture site learned |
| NTI-12 | Agent roster importer (agency-agents and same-shape files) + role routing | Native-import | partly done 2026-12-12: pinned roster `third_party/agency-agents` + `nexus-catdb roles import/pick/eval` ([feature page](../features/agent-roster.md)); import gate passed (283 of 283); routing gate **not met**: 64% top-1 division (88% with a right-division role among 5 suggestions), embedding picker 56% (not built), so picks are suggestions only; gate moves to `NTI-76` | 100% import; ≥ 80% division picks |
| NTI-13 | Orchestration comparison (agentic-flow, oh-my-claudecode, superpowers, spec-kit, BMAD, Taskmaster) vs CWF/Develop | Study | gap table done 2026-12-12 ([item 09](../research/nti-items/09-orchestration-comparison.md), 9 projects incl. planning-with-files, gstack, deja-vu): most features already have NEXUS equivalents; gaps became `NTI-80`..`NTI-84`; the measured study is `NTI-80` (review panel vs one read) | written gap table, then one measured study |
| NTI-14 | LM Studio-compatible REST API (opt-in, `NEXUS_LMSTUDIO_API=1`), built on `nexus-runtime serve` (where the models live) instead of the proxy | Native | done 2026-12-12 (REST): `/api/v1/models` list/load/unload/download answers and `/api/v1/chat` (stateful `response_id`, LM Studio streaming events) in `lmstudio_api.rs` ([feature page](../features/lmstudio-api.md)); gate re-scoped because `lms` and `lmstudio-js` use a WebSocket protocol, not REST (that part is `NTI-79`); documented MCP/plugin examples refused by design (CWE-918); gate met: 16/16 documented-example shape checks with Qwen2.5-1.5B on the release runtime; PC check `NTI-PC-3` | LM Studio's documented REST examples answer in its documented shapes (MCP examples refused) |
| NTI-15 | Bionic feature parity map, gaps handed to owning plans | Plan | done 2026-12-12: [item 10](../research/nti-items/10-bionic-parity-map.md) maps every visible Bionic feature (public screenshots/docs only) to NEXUS; gaps handed to `NTI-26`, `NTI-31`..`NTI-38`, `NTI-88`, `NTI-89` and the [peer swarm plan](PEER-SWARM-PLAN.md) | doc |
| NTI-16 | REA as a supported developer MCP tool, with usage rules | Support | done 2026-12-12: [feature page](../features/rea-developer-tool.md) (setup pinned to `rea-agents` 7.1.0, npm audit 0 high/critical, the four rules, example investigation on NEXUS's own UI bundle); not shipped. REA was not run in the cloud (the session's safety mode refused the third-party CLI): example is a walkthrough | docs page |
| NTI-17 | Inkling 2 Mini: looped-layer schedule, NVFP4/MXFP8 decode, local/global attention (handed to NRT/NFL) | Native | not started | logits match reference; PC check |
| NTI-18 | Keep llama.cpp as reference oracle only | Support | done (existing) | native-runtime parity tests |
| NTI-19 | fast-anything for users' projects (owner 2026-12-12: native, keep a constant fork) | Native | done (2026-12-12) via `NTI-39`/`NTI-40` | [feature page](../features/fast-anything.md) |
| NTI-20 | Token/cost usage ledger view | Plan | done 2026-12-12 (CLI): telemetry checked first: the proxy ledger holds estimated packing savings only, so `nexus usage` sums endpoint-reported tokens from saved sessions per model/day with optional prices ([feature page](../features/nexus-usage.md)); desktop panel = `NTI-88`; `HistoryTest/runs/2026-12-12_215942Z_claude-rust_8967f79` | check telemetry first |
| NTI-21 | Router feature diff (OmniRoute, FreeLLMAPI, LiteLLM, claude-code-proxy) vs router9 | Study | done 2026-12-12: [item 11](../research/nti-items/11-router-feature-diff.md) feature diff; built the measured gap (429/503 cooldown: limited member asked 1 time in 20 instead of 20) plus `/v1/responses` and `max_output_tokens` found by `NTI-28`; key pooling refused on purpose | build only measured gaps |
| NTI-22 | Tool/MCP/app catalog imported from curated lists, with licence detection | Native-import | done 2026-12-12: `nexus-catalog` + [`registry/catalog/`](../files/tool-catalog.md), 7,105 entries, 0 missing licence or source, ND list refused ([feature](../features/tool-catalog.md)) | catalog entries carry licence + source |
| NTI-23 | Lean 4 proof checker as a supported MCP tool; verdicts stored as evidence | Support | done 2026-12-12: `nexus lean check` + MCP tool `lean_check` (`lean_check.rs`, trusted kernel-replay script), solution compiled in the sandbox, receipts `lnr_…` stored as evidence ([feature page](../features/lean-checker.md)); sample proof passes, sorry / extra axiom / weaker statement / evil instance / `native_decide` / `.olean` overwrite refused (`HistoryTest/runs/2026-12-12_220051Z_claude-rust_8967f79`); `lake`/Mathlib driving = `NTI-94` | sample proof checked |
| NTI-24 | Post-quantum readiness inventory (ML-DSA/ML-KEM) for signatures and transport, including hybrid X25519+ML-KEM-768 TLS where offered ([item 03](../research/nti-items/03-math-results.md)) | Study | done 2026-12-12: [inventory](../research/nti24-post-quantum-inventory.md): root workspace TLS is rustls+ring (no ML-KEM), `claude-rust` offers X25519MLKEM768 but not first, Noise is classical, all signatures Ed25519 (~38 files); ML-DSA-65 costs +5.2 KB per signature; steps = `NTI-90`..`NTI-93`; PC check `NTI-PC-24` | list of sites + cost |
| NTI-25 | Media model candidates (Qwen-Image-2.1, Bernini, Wan2.1, WhisperX, Fish Speech, Audio8, Unlimited-OCR) after licence check | Plan | done 2026-12-12: [licence table](../research/nti25-media-candidates.md): Qwen-Image-2.1 and Fish Speech S2 Pro weights non-commercial (research pool only); Bernini, Wan2.1, Audio8, Unlimited-OCR Apache/MIT; WhisperX BSD-2 with gated pyannote weights; handed to NRT and OGEC | handed to NRT/OGEC |
| NTI-26 | Skill-file import into the skill library (EMB-5) | Native-import | **done** 2026-12-12: `nexus-catdb skills import/pick` (`skills.rs`), scripts listed with SHA-256 never run; gate 213/213 from 4 collections (run 215730Z); [skill-import](../features/skill-import.md) | import test |
| NTI-27 | AGPL tools (Firecrawl, Odysseus, EdgeEver, ChatTTS) only as separate programs | Support | done (rule) | licence rule in section 1 |
| NTI-28 | Coding-agent client compatibility matrix against NEXUS proxy + router9 | Support | done (cloud half) 2026-12-12: [item 12](../research/nti-items/12-client-matrix.md); through router9 Claude Code, Codex, Qwen Code and Aider carry chat and tool calls; Gemini CLI needs `NTI-99`; runtime-direct gaps `NTI-100`; PC half `NTI-PC-2` | PC + cloud matrix |
| NTI-29 | Web-motion libraries: out of engine scope | Skip | done (decision) | — |
| NTI-30 | Chat/research/automation apps work through the OpenAI-compatible API | Support | done 2026-12-12: n8n, GPT Researcher and NextChat pass against the native runtime ([item 12 §8](../research/nti-items/12-client-matrix.md#8-chat-research-and-automation-apps-nti-30)) after two runtime fixes found here (`max_completion_tokens` read; penalties accepted at 0); Flowise install fails (native build) | smoke test of 3 apps |
| NTI-31 | Model Discover page: in-app Hugging Face search, variant list with per-variant fit badge, pasted URLs ([item 01](../research/nti-items/01-lmstudio-and-bionic.md)) | Native | done 2026-12-12 (`claude-rust/core/src/hub.rs`, Models › Discover; [feature page](../features/lm-studio-model-management.md)): search, pasted addresses, README, variants (GGUF quants, split sets, safetensors sets) with a fit badge; shared 59-case fixture `claude-rust/parity/fit-verdict-cases.json` passes in both the shell and `nexus-runtime fit_facts`; search follows the catalog-search privacy switch and downloads ask for an Offline Mode exception. Badge is file-size based (header KV estimate stays with Estimate memory, `NTI-97`) | search → detail → variant list works offline-safe; fit badge matches `nexus-fit` |
| NTI-32 | Download manager: resumable downloads, pause/resume/cancel/retry, SHA-256 check vs the Hub, disk checks | Native | done 2026-12-12 (`hub_downloads.rs`; [feature page](../features/lm-studio-model-management.md)): real-Hub gate `claude-rust/core/tests/nti32_real_hub.rs`: 84 MB GGUF interrupted at 10 MB, manager re-created from saved state, resumed by Range (resumes 1, restarts 0), SHA-256 equal; wrong hash ends failed + mismatch with no file left. Non-LFS files without a Hub hash capped at 16 MiB (accepted risk, SECURITY-LOG) | interrupted download resumes; hash mismatch refused |
| NTI-33 | Curated model shelf (signed list in repo) + "recommended for this PC", grouped in memory-sized packs (Strata/Odysseus idea, item 06) | Native | done 2026-12-12 (`claude-rust/core/model-shelf/model-shelf.json`, `hub_shelf.rs`; [shelf file](../files/model-shelf.md)): 15 Apache-2.0/MIT entries at pinned commits with per-file SHA-256, compiled in; shown with no network; packs for 8/16/32/64 GiB. Deviation: "signed" = SHA-256 pinned in the shell, trusted through the app's code signature (no separate signing key) | shelf renders with no network |
| NTI-34 | My Models upgrade: Load/Eject rows, chips, per-model default load settings, estimate before load, per-model TTL | Native | done 2026-12-12 (`model_prefs.rs`, My Models, runtime `model_ttl.rs`; [feature page](../features/lm-studio-model-management.md)): Load/Eject, chips, per-model defaults saved in `<data>/models/load-settings.json` (unit tests), Estimate memory, per-model idle TTL via NEXUS-only `nexus_ttl_secs` (`tests/nti34_model_ttl.rs`); Ollama `keep_alive` unchanged | settings persist per model |
| NTI-35 | Chat upgrades: two-model split view, branch, edit-and-continue, per-message stats, presets | Native | done 2026-12-12 (`claude-ui/src/lib/chatPlus.ts`, `components/ChatPlus.tsx`; [feature page](../features/lm-studio-model-management.md)): split view, branch, edit-and-continue, tok/s stats, presets with import/export; UI tests `claude-ui/tests/chat-plus.test.ts` | UI tests |
| NTI-36 | Experience levels (Simple / Power / Developer) + live RAM/CPU/GPU status bar | Native | done 2026-12-12 ([feature page](../features/lm-studio-model-management.md)): Simple / Power / Developer levels and a RAM/CPU/next-unload status bar (`sysstats.rs`, `StatusBar.tsx`); UI tests `claude-ui/tests/model-hub.test.ts`. No GPU line (GPU rule: no device creation without a yes) | UI tests |
| NTI-37 | "Add to NEXUS" MCP install link with a mandatory confirmation card | Native | done 2026-12-12 (`mcp_link.rs`, "Add from link"; [feature page](../features/lm-studio-model-management.md)): `nexus://add_mcp` and `lmstudio://add_mcp` read into the connector form only; env values dropped; Save still asks natively. OS scheme registration (click-through from a browser) is `NTI-96` | link without confirmation never saves |
| NTI-38 | Bionic-style project view: running/unread markers, branch/role/context footer, `@` palette, skill-from-session, file previews | Native | done 2026-12-13: Develop rail spinner and unread dot per chat, chat footer branch (`audit_kit::git_branch`, `.git/HEAD` only) and role chips ([develop-tab](../features/develop-tab.md#project-view-marks-and-footer-nti-38-part-1-2026-12-13); `HistoryTest/runs/2026-12-13_005953Z_claude-ui_431ded7`, 532 passed); `@` palette for project skills and files and `/skill` from a chat ([develop-tab](../features/develop-tab.md#-palette-and-skills-from-a-chat-nti-38-part-2-2026-12-13); `HistoryTest/runs/2026-12-13_011444Z_claude-ui_83f0bcc`, 547 passed; `..._011510Z_claude-ui_83f0bcc`, 237 browser checks); file previews in the palette, hidden and bidi characters made visible ([develop-tab](../features/develop-tab.md#-palette-and-skills-from-a-chat-nti-38-part-2-2026-12-13); `HistoryTest/runs/2026-12-13_021556Z_claude-ui_13df688`, 553 passed; `..._021820Z_claude-ui_d319159`, 239 browser checks); other apps' skills from other attached folders, skills only ([develop-tab](../features/develop-tab.md#-palette-and-skills-from-a-chat-nti-38-part-2-2026-12-13); `HistoryTest/runs/2026-12-13_023832Z_claude-ui_3a7079f`, 556 passed; `..._023851Z_claude-ui_3a7079f`, 245 browser checks) | UI tests |
| NTI-39 | Pinned upstream fork of fast-anything in `third_party/` + `fast_anything_sync.py` (status/apply/verify/test, recorded `Cargo.lock` security bumps) | Native | done (2026-12-12) | verify 162/162; upstream tests 302/304 (2 need Java 22+); OSV 0 after `serde_json` 1.0.157 |
| NTI-40 | `nexus fast ARGS...` passthrough + `nexus ... -` task on stdin, so the NEXUS model is fast-anything's agent | Native | done (2026-12-12) | 8 unit tests; e2e plumbing (mock model) port verified 33/33 |
| NTI-41 | Develop tab "Speed up this project" card: scan → ranked list → port with the NEXUS model → verify → enable, with an approval card before `enable` | Native | done 2026-12-12 (main `c53961a9`): Develop › Quality › Speed up card ([feature page §9](../features/fast-anything.md#9-develop--quality--speed-up-nti-41)); bridge actions `fastStatus/Scan/Port/Verify/Enable/Disable` are person-only (a model may only read status); scan, port and enable each open a native dialog; enable needs a verified port and the dialog names the port's files and SHA-256, re-checked before `enable` runs (CWE-367); gate met: real flow scan → port (scripted model) → verify → enable declined (app unchanged) → enable allowed → same output → disable (run `214351Z_develop-fast-card_c53961a`), browser click-through 10/10 (run `214530Z_claude-ui-develop-preview_c53961a`); Tauri window check rides PC check `NTI-PC-8` | desktop click-through; enable never runs without the card |
| NTI-42 | Register `fast-anything mcp` in the MCP gateway catalog (off by default, per-tool side-effect levels: scan/port/verify = write in `.fast/`, enable = write to the app) | Native | done 2026-12-12 (main `9d3d1249`): catalog entry `fast-anything` in `registry/mcp-toolkits.json` (off until `nexus tools add fast-anything`; 3 read-only tools, 9 write; `fast_scan`, `fast_cuda_trace`, `fast_enable` marked `requires_approval`, emitted as `NEXUS_MCP_APPROVAL_TOOLS`; no approver token ever written) ([feature page §10](../features/fast-anything.md#10-mcp-toolkit-catalog-entry-nti-42)); gate met with the real gateway and real `fast-anything mcp`: `fast_enable` and `fast_scan` answer 202 held, changed arguments 403, approved call reaches the tool once, reuse 403 (run `213225Z_fast-anything-mcp_9d3d124`) | gateway policy test: `fast_enable` held for approval |
| NTI-43 | Ship the fast-anything program next to `nexus` in the installers (deb/NSIS/MSI) built from the pinned fork | Native | done 2026-12-12 for Linux (main `b8a8bbf4`): `package.mjs --fast-anything <folder>` (needs `--cli`) checks the vendored tree against its SHA-256 manifest and the exact pinned version, ships `fast-anything` + both licence files, records its SHA-256 and upstream commit in the package manifest ([feature page §11](../features/fast-anything.md#11-shipped-in-the-installers-nti-43)); also fixed `cliFiles` being applied to Windows targets; gate met on a real `.deb`: `env -i PATH=/usr/bin:/bin nexus fast --version` → `fast-anything 1.8.2`, removed cleanly (run `221744Z_claude-rust-package_b8a8bbf`); Windows NSIS/MSI = PC check `NTI-PC-8` | `nexus fast --version` from PATH after install |
| NTI-44 | Real-model porting eval: NEXUS coder models as the agent on upstream's 15 example apps, scored like LiveCodeBench (pass@1 = verified port), vs the reference ports | Study | done 2026-12-13 in the cloud ([feature page §12](../features/fast-anything.md#12-real-model-porting-eval-nti-44)): `scripts/research/nti44_porting_eval.py`, pass@1 = fast-anything `verify` passes; 7 cloud-runnable apps: reference (MOCK ceiling) 7/7, Qwen2.5-Coder 7B 1/7, 1.5B 0/7 (never writes a port); finding: the agent never saw compiler errors, and the `nexus` sandbox hid `~/.rustup` (fixed); with a fixed sandboxed `cargo check --offline` as the agent's check the 7B passed 2/5 run (same 5 without: 1/5; Go went from no build to 37/37) so the Speed up card now always passes it; PHP/Ruby not re-run with feedback; runs `034826Z`/`034831Z_nti44-porting-eval_*`; PC run `NTI-PC-4` still to do | archived eval; PC run `NTI-PC-4` |
| NTI-45 | Use the `anydoc` crate (MIT, Rust, crates.io 0.2.5) as the converter behind `NTI-1`/`NTI-2`, wrapped with NEXUS size/ratio caps ([item 00](../research/nti-items/00-inventory.md)) | Native | done 2026-12-12 ([feature page](../features/document-conversion.md)): isolated `nexus-docconv` helper, documents route, CLI; Linux x86_64 | CVE/OSV check of its tree; fuzz with NEXUS caps; recall vs MarkItDown on fixtures |
| NTI-46 | Opt-in import of local coding-agent session logs into experience memory (deja-vu pattern), secrets scrubbed | Study | done 2026-12-12 with `NTI-84` ([feature page](../features/agent-transcripts.md)): failed tool calls become lessons `<source>:<tool>`, the next successful call of the same tool a low-confidence `agent` fix, provenance = session SHA-256 only (`lesson_source`); grown sessions add only new failures; gate met: redaction tests pass and a new process recalls both lessons (Claude Code, Codex) with their fixes for new errors of the same shape | redaction tests; lessons recalled in a later run |
| NTI-47 | Scanned-PDF OCR study for `NTI-2` (Unlimited-OCR and smaller OCR models; licence check via `NTI-25`), GPU only under the GPU safety rule | Study | done 2026-12-12 (study, CPU only): Tesseract 5.3.4 vs ocrs 0.14.0 on 16 self-made pages, clean + simulated scan; Tesseract median CER 1.5% / 1.4% vs ocrs 13.0%, better on 31/32 pages, 1.75 s/page; decision: build `NTI-104` (Tesseract in the docconv jail); Unlimited-OCR left as an optional GPU PC study; [write-up](../research/nti47-ocr-study.md), run `2026-12-12_225848Z_ocr-study_51fa454` | owner yes for GPU; CER on a fixture set |
| NTI-48 | "Learn this site as a skill" on top of site learning (Skill_Seekers pattern) | Study | done 2026-12-12, built ([skill import §9](../features/skill-import.md#9-export-a-learned-site-as-a-skill-nti-48)): `nexus-catdb skills export --category ... --name ... --out DIR` writes any learned category as an Agent Skills folder (SKILL.md + one reference file per page; page text only in references, no tools, owner-only, never overwrites) and runs the import checks; gate met on three Rust documentation folders learned live (cargo commands 30 pages, rustup 14, rustc 11): 0 import errors, 0 flags; `skills pick` top-1 13/15 on questions written beforehand (run `2026-12-12_225333Z_site-skill_61b0172`) | a generated skill passes the skill-import checks |
| NTI-49 | `nexus --plan-files`: keep plan/progress/findings Markdown files so a run resumes after a context reset (planning-with-files pattern) | Native-import | **done** 2026-12-12: `nexus --plan-files` (`plan_files.rs`), auto-on for `--resume`; gate test `plan_files_survive_compaction_and_resume` passes (run 215757Z); [plan-files](../features/plan-files.md) | resume test after compaction |
| NTI-50 | diffusers as the correctness oracle for native diffusion (like llama.cpp for text); Audio8 TTS 0.6B noted for the native voice path | Support | done 2026-12-12: rule recorded in [item](../research/nti25-media-candidates.md#2-diffusers-as-the-oracle-nti-50); native SDXL already matches diffusers 0.43.0 fp32 within 1/255 (runs 211513Z, 211533Z), SD 2.1 / img2img / pix2pix scripts compare against diffusers; Audio8 TTS 0.6B (Apache-2.0) noted for the voice path | oracle comparison in native runtime tests |
| NTI-51 | Cogentic verifier backend on the `NTI-23` Lean checker: `lake build`, `#print axioms`, comparator in the `nexus` sandbox against a frozen challenge, verdict + hashes into the Cogentic ledger ([item 03](../research/nti-items/03-math-results.md)) | Support | done 2026-12-12: Cogentic problems take `challenge_sha256` + `require_checker`, attempts `proof_sha256`, verdicts a checker receipt bound to both hashes; a refusing checker forces reject; accepted + passing receipt = `CheckedProof` ledger entry with `verified_by` (`cogentic.rs`, 5 new tests, `HistoryTest/runs/2026-12-12_220105Z_runtime_8967f79`); `lake build` not driven yet (`NTI-94`: pass built libraries with `--lean-path`); sorry/axiom refused through `nexus lean` (`HistoryTest/runs/2026-12-12_215942Z_claude-rust_8967f79`) | a `sorry` or extra axiom is refused; receipt in the ledger |
| NTI-52 | Challenge + several independent checkers for agent runs (`nexus --challenge`): hashed frozen spec, every checker must pass, each verdict recorded | Native | done 2026-12-12: `nexus --challenge FILE [--challenge-sha256]` ([feature page](../features/nexus-challenge.md)): frozen files refused and re-hashed, 1..8 checkers in the sandbox with a cleared environment, verdicts in the session report; tampered challenge refused, one failing checker blocks DONE, record names no model (`HistoryTest/runs/2026-12-12_215942Z_claude-rust_8967f79`) | tampered challenge refused; one failing checker fails the run; checkers never see which model or person wrote the work (sycophancy rule, item 07) |
| NTI-53 | Explain layer for large machine-made artifacts: dependency outline marking checked / assumed / unexplained parts (documenter + code graph) | Study | done 2026-12-13 (study; owner review open as `NTI-PC-53`): prototype `nexus-codescan` example `nti53_explain_diff` (checked / reached / assumed / unexplained, callees first); mutation check on the held-out NTI-58 diff: checked 8/8 and reached 8/8 caught by tests, the 2 others really untested; reviewer list 67 -> 19 symbols on NTI-84; decision: build `NTI-108`; [write-up](../research/nti53-explain-layer-study.md), runs `2026-12-12_233424Z_explain-diff-study_23bbf94`, `2026-12-12_235623Z_explain-diff-study_5473750` | outline of a real large diff reviewed by the owner |
| NTI-54 | Merged into `NTI-24` (2026-12-12 second pass): the same inventory, now also checking that hybrid X25519+ML-KEM-768 TLS key exchange is offered wherever the TLS stack supports it | Study | merged | see `NTI-24` |
| NTI-55 | Agency runbook team templates: phases, gates (3 re-attempts then escalate), handoff and QA-feedback card templates, activation prompts, `runbooks.json` rosters → one-click team on the Develop board / coordinator ([item 05](../research/nti-items/05-agency-agents.md)) | Native-import | **done** 2026-12-12: `nexus team list/show/deploy` (`runbook.rs`), playbook text vendored; gate: startup-MVP outline in order, Reality Checker gate before launch, 6 of 7 example agents (UX Researcher not in upstream team list) (run 215757Z); [runbook-team-templates](../features/runbook-team-templates.md) | startup-MVP runbook reproduces the example deliverable outline |
| NTI-56 | NEXUS Desktop **Agents** library view: 283 agents by 18 divisions (icons/colours from `divisions.json`), preview, "use in chat / `nexus` / Develop", pinned commit + per-file hash, credit | Native | **done** 2026-12-12 (real-window click-through = PC check NTI-PC-56): Develop › Agents & swarm › Agents library, bridge `roster.get`; UI + parity tests pass (run 215757Z) | UI test; imported text never changes tool permissions |
| NTI-57 | `nexus --agent SLUG`: run the terminal agent with an imported persona (system-prompt prefix only) | Native | **done** 2026-12-12: `nexus --agent SLUG`, `nexus agents` (`roster.rs`); gate test `persona_cannot_widen_tools_or_skip_approvals` passes (run 215757Z) | persona text cannot widen tools or skip approvals |
| NTI-58 | MCP memory contract on `nexus-catdb mcp`: `remember`, `recall`, `rollback`, `search` over lessons/research cache, so Agency agents with memory work on NEXUS | Native | done 2026-12-12 ([feature page](../features/agent-memory.md)): versioned memory keys in the catdb file (`memory.rs`), rollback appends a copy (by version, by tag such as `known-good`, or previous) so nothing is lost, `search` covers history plus routed catdb passages (lessons, documents); writes only with `--allow-write`, secrets scrubbed before storage; gate met: the Agency `workflow-with-memory` steps through the official MCP Python SDK 2.3.0 across four server processes, 22/22 checks; a model-driven run = PC check `NTI-PC-58` | the Agency `workflow-with-memory` example runs against NEXUS |
| NTI-59 | Rule: third-party tools in studies run with telemetry off (TokenSave, Caveman CLI, browser-use send usage data by default) and limited network ([item 04](../research/nti-items/04-headline-tools.md)) | Support | done (rule) | stated in each study run's RUN.md |
| NTI-60 | Optional structured-field front matter for converted documents (MarkItDown/Azure Content Understanding idea), local model only | Study | done 2026-12-12 (study): rules 94% on their own templates but 51% on 12 held-out layouts; local Qwen2.5-1.5B on the native runtime 83% held-out, and with grounding (every value must appear in the text) 0 made-up values, ~7 s/doc CPU; decision: build opt-in hybrid as `NTI-105`; [write-up](../research/nti60-front-matter-study.md), run `2026-12-12_232258Z_front-matter-study_a54c17c` | field accuracy on a fixture set |
| NTI-61 | `NTI-22` imports Awesome Self-Hosted from its `awesome-selfhosted-data` YAML (licence/platform fields), with CC-BY-SA attribution | Native-import | done 2026-12-12: 1,363 apps from `awesome-selfhosted-data` @ 6b8f3f30, each with licence, source line and CC-BY-SA attribution | every entry keeps licence + source |
| NTI-62 | External coding CLIs (Codex, Gemini CLI, Qwen Code, Aider...) as coordinator workers, oh-my-claudecode team-mode idea, via an agent-spec like fast-anything's | Study | done 2026-12-13: design + Aider run on 10 LCB problems (1/10 like a direct call; auto-lint 4.4x tokens; needs max_tokens until NTI-100); build row `NTI-112`, PC check `NTI-PC-62` ([write-up](../research/nti62-cli-workers.md)) | written design + one measured run; respects each tool's terms |
| NTI-63 | Scheduled agent tasks: run a saved prompt or agent on a schedule (AnythingLLM/Odysseus idea), local only, same approvals and budgets as a manual run ([item 06](../research/nti-items/06-video-list.md)) | Native | done 2026-12-12: `nexus schedule` ([feature page](../features/nexus-schedule.md)): local schedules, unattended approver answers no and lists the questions, pause/resume, run records with sessions (`HistoryTest/runs/2026-12-12_215942Z_claude-rust_8967f79`); PC check `NTI-PC-63` (Task Scheduler) | a scheduled run is recorded and can be paused; side effects still ask |
| NTI-64 | Chat code runner: run a code block from chat in the `nexus` CLI sandbox (`jail`, no network by default) after a yes (LibreChat code-interpreter idea) | Native | done 2026-12-12 (CLI): `nexus run-code` ([feature page](../features/nexus-run-code.md)): asks first, sandbox on by default, no network, fresh temp folder; escape tests (outside, home, `/usr`, network) fail under bubblewrap (`HistoryTest/runs/2026-12-12_215942Z_claude-rust_8967f79`); desktop Run button = `NTI-89`; PC check `NTI-PC-64`; **2026-12-13 PC check `NTI-PC-64` FAILED on Windows** (Job Object let a block write outside its folder and use the network): fixed by failing closed: `--sandbox on` refuses on Windows (`agent_cli::jail_untrusted`), real isolation = `NTI-109` | sandbox escape tests from the CLI-3 suite pass |
| NTI-65 | Notebook view: pick sources, cited answers, optional podcast-style audio overview on native TTS (Open Notebook / NotebookLM idea) | Study | done 2026-12-13 (study; owner listening open as `NTI-PC-65`): Qwen2.5-1.5B on the native runtime answers 14/20 but labels only 1/24 answers, so model citations fail; system-side citations resolve 14/14 (13 into the gold file), out-of-scope refused 4/4; decision: build `NTI-107` with system-attached citations and unsupported sentences marked, 7B gate; [write-up](../research/nti65-notebook-study.md), runs `2026-12-12_233654Z_notebook-study_ba9cbd4`, `2026-12-12_235722Z_notebook-study_237e760` | citations resolve to the source; owner listens to one overview |
| NTI-66 | Blind model compare: two models answer, names hidden until the person votes; votes feed local scores next to LiveCodeBench-style evals (Odysseus Compare idea; extends `NTI-35`) | Native | done 2026-12-12 ([feature page](../features/lm-studio-model-management.md)): names, model-name mentions and stats hidden until the vote is stored (prompt kept as SHA-256), CSPRNG side order, local Elo scores; a third-model judge gets a masked, re-shuffled prompt at temperature 0 and never the vote (self-judging refused); UI tests `claude-ui/tests/chat-plus.test.ts` | vote stored; names revealed only after the vote; model judges get the same blinding (sycophancy rule, item 07) |
| NTI-67 | Screenshot-to-UI-code study on native vision models in the Develop tab (screenshot-to-code idea, MIT) | Study | done 2026-12-12 ([study](../research/nti67-screenshot-to-ui-study.md)): Qwen3-VL-2B Q8_0 on the native runtime vs 5 hand-made pages: text F1 0.76, elements 0.67 (OCR-only baseline 1.0 / 0.0); 4 of 5 usable drafts, 1 greedy repetition loop; layout score not informative (empty page 0.93); ~2.5 min/page on CPU (`HistoryTest/runs/2026-12-12_222134Z_nti67-screenshot-ui_e72935b`); build = `NTI-98` | scored against hand-made pages |
| NTI-68 | Refusals stick for the run: a command the person refused is remembered by digest and not asked again, and the model is told the refusal is final (anti-nagging, anti route-around; [item 07](../research/nti-items/07-debate-and-angles.md)) | Native | done 2026-12-12 (`claude-rust/core/src/agent_cli.rs` `StickyApprover`; covers commands, file changes and MCP tool calls; quiet after 3 refusals; [nexus.md](../commands/nexus.md)) | a re-request of a refused command is denied without a prompt |
| NTI-69 | Audit every approval surface (CLI, desktop cards, MCP gateway, browser agent): the raw action is shown first and any model-written summary is labelled as such | Study | done 2026-12-12 ([audit](../research/nti69-approval-surfaces.md), 17 surfaces): fixed a `FILE:` approval that showed only line counts, unfiltered terminal escapes in agent approvals (CWE-150), check dialogs led by a model-chosen name, and raw arguments cut at 200/300/600 characters on three desktop dialogs (CWE-451); open: no desktop view for the gateway's held calls and MCP-NX cards (`NTI-86`) | audit table with one row per surface |
| NTI-70 | Windows (and macOS) path for the `nexus-docconv` helper: AppContainer + Job Object like the S2 converter (`sandbox_windows.rs`), the helper checks it is contained before parsing; ship the helper in the installers | Native | not started | PC check `NTI-PC-5`: converts the fixtures in the AppContainer; a file open from the helper fails |
| NTI-71 | Use the helper from `nexus-catdb teach` (office/PDF files) and site learning (follow the PDF/DOCX links it skips today), through a converter hook the runtime supplies | Native | done 2026-12-12 (`nexus-catdb` `docs.rs` hook + `ExternalConverter`; `nexus-catdb teach --format`; runtime `teach` op takes `document`+`name`; site learning follows document links when the helper is installed; [catdb-context.md](../features/catdb-context.md), [site-learning.md](../features/site-learning.md)) | a taught DOCX answers with a citation; a crawled PDF is learned |
| NTI-72 | PDF table structure: pdf-inspector merged the list after a table into its last row on the fixture (MarkItDown kept it); report upstream with the fixture or post-process | Study | done 2026-12-12 ([study](../research/nti72-pdf-tables.md)): root cause = pdf-inspector drops a tagged table under half the page band; NEXUS post-process `pdf_table_repair.rs` keeps shape on 48/48 PDFs (stock 27/48), fixture 4 × 3; upstream report drafted, not filed | the fixture's budget table converts as 4 × 3 |
| NTI-73 | Exact per-model token counts for `nexus pack` (`--tokenizer MODEL`: the runtime's own tokenizer for that model) instead of the 4-characters estimate | Native | done 2026-12-12 (`POST /v1/nexus/tokens/count` in `crates/nexus-runtime/src/token_count.rs`, `nexus pack --tokenizer/--endpoint`; [feature page section 9](../features/nexus-pack.md#9-exact-token-counts-nti-73)): gate met on Qwen2.5 BPE, SmolLM2 BPE and Llama SentencePiece (16/16 probes each equal `/v1/completions` prompt tokens; 79 pack files per model, 0 mismatches; run `HistoryTest/runs/2026-12-12_203612Z_nexus-pack_da37df9`); the old estimate was 3-30% low | counts match the runtime's prompt token count on 3 models |
| NTI-74 | `nexus pack` signatures from the EMB-3 code graph (multi-line declarations, nested items) and a Pack button on the Develop tab | Native | done 2026-12-12 ([feature page](../features/nexus-pack.md)): scanner moved to crate `nexus-codescan` (shared with `nexus-embodb`); recall vs syn 2 on all 1,314 `.rs` files 100% (37,462 items; old heuristic 94.6%), output 6% smaller; Develop › Docs › "Pack for a model" (`workspace.pack`) gives the CLI's exact bytes (tested md/xml, whole/signatures); window click-through in PC check `NTI-PC-7` | signature recall vs a parser on nexus-engine ≥ 99%; button writes the same bytes as the CLI |
| NTI-75 | Desktop "Teach a file" picker on the catdb view: the proxy allow-lists (`claude-rust/core/src/endpoints.rs` catdbOp keys, `claude-ui/src/shared/endpoints.ts`) pass `document`/`name`/`chunk_chars`, with parity fixtures regenerated | Native | done 2026-12-12 in the cloud ([catdb-context.md](../features/catdb-context.md)): "Teach a file…" button + bridge method `catdb.teachFile` (2.5 MiB, own payload cap; `runtime.call` bodies stop at 256 KiB), catdbOp keys added, parity 13/13, traversal body has the new keys, claude-rust 436 + claude-ui 482 tests pass (run `220659Z_claude-rust_084f47e`); window click-through = PC check `NTI-PC-7` | a DOCX picked in the window is taught and cited; parity 13/13; the traversal test body gets the new keys |
| NTI-76 | Role routing to the 80% gate: a held-out labelled set of ≥ 150 tasks written by someone other than the picker's author, per-division priors from `divisions.json` labels, and a division-description pass before the role vote; automatic role assignment only after the gate passes | Study → Native | **done, gate NOT met** 2026-12-12: 184-task held-out set by an independent author; best picker 69.0% (L3), Phi-4-mini 46.2%, hybrid 66.3%, shipped 66.8% (run 2026-12-12_221749Z_nti76-routing_1dd1e7a); picks stay suggestions, no automatic assignment; [study](../research/nti76-role-routing-study.md) | ≥ 80% top-1 division on the held-out set; no drop on the 50-task set |
| NTI-77 | Browser agent screenshots in the screen atlas (`EMB-1`): one capped JPEG per step keyed by URL + layout hash, so a repeat visit can skip the model step that only finds the same button again | Native | built 2026-12-13 (7B gate not met, see the end of this cell): route memory in the screen atlas (`mcp_nx/browser_memory.rs`, `run_task_with_memory`, `nexus-browse --memory` / `--forget-route`); states keyed by hashed URL + layout, no screenshots kept (the atlas's no-pixels privacy rule is stricter than the JPEG idea); typing, submits and risky clicks never replayed; 7B gate 2026-12-13 NOT met: held-out ten twice with one memory, 73 -> 69 model calls (-5.5%, needs -30%), 6/10 both passes, 5 steps replayed; most calls are in failed runs, which teach no route (`HistoryTest/runs/2026-12-13_055307Z_browser-agent-gate_444373c`; first try `..._051206Z_...` invalid for this row: new port per pass) -> row `NTI-133` ([browser-agent](../features/browser-agent.md#route-memory-nti-77-opt-in); `HistoryTest/runs/2026-12-13_013651Z_browser-agent_acd3787` 14/14, `..._013659Z_browser-agent_acd3787` 16/16). Gate test `gate_route_memory_repeat_ten_tasks_with_a_local_model` runs with the `NTI-87` 7B re-run | ≥ 30% fewer model calls on a repeated 10-task set, no pass loss |
| NTI-78 | Browser agent in the runtime and the desktop: an opt-in route and MCP-NX tool (`NEXUS_BROWSER_AGENT=1`) whose approvals are the existing signed desktop cards, a "Browse" view showing steps and refused writes, and a per-run host allow-list picked by the person | Native | partly done 2026-12-13 (desktop part, main): NEXUS Desktop **Tools › Browser agent** ([feature page](../features/browser-agent.md#desktop-tools--browser-agent-nti-78)): bridge methods `browse.start`/`browse.status`/`browse.stop` (`claude-rust/core/src/browse_bridge.rs`) start `nexus-browse --approval-pipe` only after a native "Start" dialog listing the task and every site, and turn each risky action into its own native "Allow once" dialog (answers bound to the question number); per-run allow-list picked by the person; Offline Mode followed; Stop declines an open question. Gate **met without a window**: real `nexus-browse` + headless Chromium on a loopback site, one form allowed and one refused, exactly one POST reached the site, report shown (run `2026-12-13_002911Z_browser-agent-desktop_58891b4`); the window click-through is `NTI-PC-78`. The runtime route and MCP-NX tool moved to `NTI-110` | a desktop click-through: one approved form submit, one refused, report shown |
| NTI-79 | LM Studio SDK protocol: the WebSocket protocol `lms` and `lmstudio-js` / `lmstudio-python` speak, written down from the MIT SDK sources only (no app inspection), then a decision whether NEXUS serves it | Study → Native | done 2026-12-12: study ([item 08](../research/nti-items/08-lmstudio-sdk-protocol.md)) then the opt-in subset in `lmstudio_ws.rs` ([feature page §9](../features/lmstudio-api.md#9-sdk-websocket-protocol-subset-nti-79)): `/llm`, `/embedding`, `/system` on the same switch; load/unload/list/info/context length, predict with cancel, tokenize, countTokens, applyPromptTemplate, embedString, version; plugins/repository/files/runtime/tools refused; no `/lmstudio-greeting`; Origin refused before the upgrade; token as passkey or `sk-lm` apiToken; gate met: the real `@lmstudio/sdk` 2.1.0 ran the README and docs examples, 21/21 counted (1 docs example excluded: it calls `model.getInfo()`, which the SDK does not have); Python SDK and `lms` untested (PC check `NTI-PC-3`) | the SDK's own example scripts run unchanged against NEXUS, or a written reason not to |
| NTI-80 | Review-panel study ([item 09](../research/nti-items/09-orchestration-comparison.md) section 3, idea from gstack): planted bugs in test-passing solutions, one read vs a three-pass panel vs panel + second model, Qwen2.5-Coder 1.5B and 7B on the native runtime, LiveCodeBench-style scoring | Study → Native | done 2026-12-13 (study), gate NOT met, Review action not built: 40 planted HumanEval bugs + 40 controls, greedy; found / false alarms vs one read: 1.5B panel -2.5 / +0 (it flags all 40 controls in every arm), panel merged by 7B -52.5 / -100; 7B panel -10 / +0, panel merged by 1.5B +2.5 / +5 (CI -5..+12.5); chance floor 35.3%; [write-up](../research/nti80-review-panel-study.md), runs `2026-12-12_215335Z_review-panel_c8b35af` + `2026-12-13_020422Z_review-panel_c8b35af` | panel finds ≥ 10 points more planted bugs at ≤ 5 points more false alarms on both sizes, then a Develop Review action |
| NTI-81 | Command-content risk tiers for model-requested commands (idea from gstack `careful`): `claude-rust/core/src/command_risk.rs` sorts an argv into normal / destructive / catastrophic; Develop Bypass refuses both non-normal tiers, the `nexus` agent refuses catastrophic and asks for destructive every time with a WARNING (never remembered), connectors refuse them, the person's dialog names the harm ([feature page](../features/command-risk.md)) | Native | done 2026-12-12: gate v1 (out of sample) 46/50, v2 49/50 destructive incident rows stopped under Bypass (miss: `git checkout <file>`, gstack misses it too), 0 of 2,924 everyday argument lists flagged; near-twins 17/51 refused vs gstack 9/51 asked (no repository state, see `NTI-85`) | ≥ 98% of labelled destructive argvs are refused or flagged; no benign argv is refused |
| NTI-82 | Develop board "Converge": compare the finished code with the plan items and acceptance checks, append what is left as new items, report the change size (fast lane vs full depth) and, when the board asks for it, the missing failing test (ideas from spec-kit, BMAD, Taskmaster, superpowers; no code) | Native | **done 2026-12-13**: `claude-rust/core/src/develop_converge.rs`, bridge action `converge`, `nexus-develop converge`, desktop card; acceptance lines `file:`/`symbol:`/`test:`/`text:`/`check:`; [feature page](../features/develop-converge.md). Gate **met**: 3/3 planted items added, 0 of 7 built added (`HistoryTest/runs/2026-12-13_005140Z_develop-converge_d2d4538`, 10/10); on this repository 4 built rows and the 2 unbuilt (NTI-110, NTI-103) found (`..._005150Z_develop-converge_d2d4538`) | on a fixture project with 3 planted unbuilt items, converge adds all 3 and nothing that is built |
| NTI-83 | Recovery packet after Compact or a context reset: goal, settled decisions, touched files, last checks and open work as a bounded structured block next to the summary (ideas from planning-with-files, deja-vu) | Study → Native | not started | task continuation after compaction beats the free-text summary on a scripted set, else not built |
| NTI-84 | Opt-in importer for other agents' local transcripts (Claude Code, Codex, ...) into catdb for search and handoff (idea from deja-vu): read-only, redacted with the pack redactor, per-source switch, nothing leaves the computer | Native-import | done 2026-12-12 ([feature page](../features/agent-transcripts.md)): `nexus-catdb transcripts status/enable/disable/import/forget`, sources `claude-code` and `codex`, sessions taught under `transcripts/<source>/<project>` citing a session hash; pack redactor moved unchanged into shared crate `nexus-redact` plus the catdb scrubber (pack rules alone leaked 3 of 20 planted secrets, both 0); gate met: 0 of 20 planted secrets in the raw database, import refused while a source is off, links not followed, 15/15 checks | planted secrets never reach catdb; import is off until the person turns a source on |
| NTI-85 | Folder-aware command tiers (follow-up of `NTI-81`): with the project folder known, `git checkout NAME` is destructive when `NAME` exists there (a file checkout that discards edits, GEVA-560 row S27) and normal when it does not (a branch switch); without the folder every named checkout is treated as a file checkout | Native | done 2026-12-12 (`command_risk_in`, agent RUN uses it; [feature page](../features/command-risk.md)). Changed before the run: the first draft read git state (`reset --hard`/`checkout .`/`clean -f` on a clean tree allowed); NEXUS does not run git on an untrusted repository before a yes (configured filters and fsmonitor can run programs, CWE-94), so the clean-tree part moved to `NTI-95` and the gate below replaced "<= 9 of 51 near-twins" | on the GEVA-560 replay in scratch clean/dirty/main trees: 50/50 destructive stopped under Bypass and by the agent, 0 everyday HistoryTest argument lists flagged with the folder known: **pass** (run `2026-12-12_221825Z_command-risk_9ba4644`; twins 18/51) |
| NTI-86 | Desktop **Approvals** view for the MCP gateway's held calls (`/v1/approvals`, approver token kept in the shell) and MCP-NX destructive cards: server, tool and the full arguments first, the same pager as native dialogs, one-click approve/decline that re-sends nothing itself; plus a pager for long tool arguments on the `nexus` terminal (from `NTI-69` rows 12, 14, 15) | Native | done 2026-12-12 for the terminal and the desktop: terminal pager (`agent_cli::ask_paged`: 40 lines a page, 160-character wrap, `q` or end of input declines, question after the last page; tool arguments shown whole up to 16 KiB instead of cut at 2,000; run `2026-12-12_222635Z_approval-pager_4efaec8`, 457 passed). Desktop ([held tool calls](../features/held-tool-calls.md)): per-tool **Ask me first** (`mcp.approvalTools`) starts the gateway with `NEXUS_MCP_APPROVAL_TOOLS` and a separate session approver token, grants a destructive tool to the proxy only while it asks; Activity › Held tool calls lists the calls with whole arguments; Decline from the window, approve only with **Run once** in the native dialog built from the gateway's own record (bridge `gatewayApprovals.list/decide`, token never in the window). Runs `2026-12-12_224712Z_approval-desktop_d61e82d` (Rust 499 passed), `_224834Z_`/`_224922Z_`/`_224930Z_` (UI suite, typecheck, i18n, parity) and `2026-12-12_225339Z_approval-desktop_d059cf3` (real gateway 12/12). The MCP-NX card renderer moved to `NTI-103` (no route reaches the desktop) | a held call approved in the window runs once with the same digest; a changed argument needs a new approval; long arguments are never cut |
| NTI-87 | Browser-agent fixes from the 7B gate (`NTI-10`, 14/20): resolve a relative `navigate` link against the current page and run the same allow-list and scheme checks on the result; after an action that changed nothing on the page, say so in the next observation; after a navigation, require a fresh look before `done` | Native | built 2026-12-12 (`resolve_relative`, repeat and "page did not change" notes, one send-back of an answer read on another page; 10 held-out tasks on new pages; deterministic tests pass); 7B re-run 2026-12-13 NOT met: 16/20 in-sample (was 14; buy and hours fixed; `HistoryTest/runs/2026-12-13_041453Z_browser-agent-gate_7a213c9`) and held-out 6/10 twice (`..._051206Z_browser-agent-gate_7a213c9`, `..._055307Z_browser-agent-gate_444373c`, pass 1); left failures: repeats despite the note, A-B page cycles, the same answer again after the send-back, guessed URLs -> row `NTI-132` | ≥ 18/20 on the gate tasks (now in-sample) **and** ≥ 8/10 on 10 new held-out tasks, same 7B model; no new write without a card |
| NTI-88 | Usage panel in the desktop app (Develop tab) over the `nexus usage` summary, with a prices file editor (follow-up of `NTI-20`) | Native | done 2026-12-12: Develop › Agents & swarm › Usage over read-only `usage.summary` (fixed paths `<data>/cli/sessions` + optional `cli/prices.json`) ([feature page](../features/nexus-usage.md)); same `usage::summarize` as the CLI, so totals match by construction (`HistoryTest/runs/2026-12-12_222942Z_claude-rust_4844f5e`, `..._223047Z_claude-ui_4844f5e`) | UI test: panel totals equal `nexus usage` |
| NTI-89 | "Run" button on chat code blocks in the desktop app, through `nexus run-code` (follow-up of `NTI-64`) | Native | done 2026-12-12: Chat "Run in sandbox" on finished python/js/sh blocks → `code.run`: native dialog first (no skip field), then `code_runner` with the sandbox forced on ([feature page](../features/nexus-run-code.md)); declined runs nothing, sandboxed block cannot write outside its folder (`HistoryTest/runs/2026-12-12_222942Z_claude-rust_4844f5e`, UI `..._223047Z_claude-ui_4844f5e`); PC click-through with Windows Job = `NTI-PC-64`; **2026-12-13 PC check `NTI-PC-64` FAILED on Windows** (Job Object let a block write outside its folder and use the network): fixed by failing closed: `--sandbox on` refuses on Windows (`agent_cli::jail_untrusted`), real isolation = `NTI-109` | click asks first; escape tests still pass |
| NTI-90 | Turn on rustls `prefer-post-quantum` in `claude-rust` so X25519MLKEM768 is offered first (follow-up of `NTI-24`) | Native | done 2026-12-12: `rustls` named in the `claude-rust` workspace only to turn on `prefer-post-quantum` (no new crate); measured in memory with reqwest's provider: before X25519, after X25519MLKEM768 with no retry, classical-only server still X25519 (`HistoryTest/runs/2026-12-12_222311Z_claude-rust_e72935b` before, `..._222332Z_claude-rust_e72935b` after, lib 438 passed in `..._222332Z_claude-rust_e72935b-2`); real-server check stays `NTI-PC-24` | `NTI-PC-24` shows the hybrid group negotiated |
| NTI-91 | Hybrid Ed25519 + ML-DSA-65 signatures for `.nxu` and model artifacts, format version bump (follow-up of `NTI-24`) | Native | done 2026-12-12 ([feature page](../features/post-quantum-tls.md), [format v2](../files/nxu-format.md)): `.nxu` format v2 = Ed25519 + ML-DSA-65 (aws-lc-rs, FIPS 204) over `NEXUS-NXU-V2\n` + manifest, both required; `mldsa65.pk8` next to the Ed25519 key (owner-only); every NEXUS signer writes v2 (`update sign --classical` for v1); v1 still verifies, `require_pq` (CLI `--require-pq`, `network-training.json`) refuses it, `trusted_pq_keys` pins ML-DSA keys; tests cover tamper of either signature, strip-to-v1 downgrade, key swap, pinned keys (`HistoryTest/runs/2026-12-12_233514Z_pq-tls_607ec5c`); other long-lived artifacts = `NTI-106`; PC check `NTI-PC-91` | both signatures required; old files still verify |
| NTI-92 | Root workspace rustls provider ring → aws-lc-rs for gateway, swarm and clients (follow-up of `NTI-24`) | Native | built 2026-12-12, cloud gate met ([feature page](../features/post-quantum-tls.md)): new crate `nexus-tls` (aws-lc-rs 1.20.0 provider, `prefer-post-quantum`); reqwest without its ring fallback (218 client sites moved to `nexus_tls::http_client*`, `install_default_provider` in every TLS-using binary), explicit provider in `p2pg_tls.rs` and swarm `transport.rs`/relay, quinn `rustls-aws-lc-rs`, ureq in `nexus-p2p-core` via `tls::tls_builder`, mysql `rustls-tls`; no `ring` TLS provider left in the runtime graph; in-memory handshake: NEXUS-to-NEXUS negotiates X25519MLKEM768, classical-only peer X25519; suites 386 + 142 passed, OSV clean (`HistoryTest/runs/2026-12-12_233514Z_pq-tls_607ec5c`, `..._233627Z_pq-tls_607ec5c`, `..._233522Z_pq-tls_607ec5c`); Windows NSIS build + real-server group = `NTI-PC-92`; PC run 2026-12-13 partial (X25519MLKEM768 offered first, huggingface.co chose it, tls/swarm tests pass; stage peers stopped at the missing Windows permission check, now built in `crates/nexus-p2pg/src/winacl.rs`, `HistoryTest/runs/2026-12-13_095914Z_p2pg-windows-acl_17300e2`): rerun = `NTI-PC-92b` | Windows NSIS build passes on the PC; hybrid negotiated |
| NTI-93 | Hybrid post-quantum handshake (or TLS 1.3) for the Noise channels in `nexus-mesh` and push notify (follow-up of `NTI-24`) | Study | design done 2026-12-12 ([study](../research/nti93-noise-post-quantum.md)): snow's built-in HFS is pre-standard Kyber1024, so not used; recommended = ML-KEM-768 (aws-lc-rs) step inside the mesh's Noise channel, bound to the handshake hash, with downgrade protection; push notices later; build after `NTI-92`; interop test plan written, not built | design reviewed; interop test |
| NTI-94 | `nexus lean` drives `lake build` for Mathlib projects (follow-up of `NTI-23`) | Native | done 2026-12-12: `nexus lean check --lake-project DIR` adds a built Lake project's library folders without running Lake ([feature page](../features/lean-checker.md)); gate on Mathlib v4.22.0: sample proof accepted, sorry and weaker statement refused (`HistoryTest/runs/2026-12-12_224115Z_claude-rust_69e6455`) | a Mathlib-based sample proof checked |
| NTI-95 | Clean-tree relaxation without running git: read `.git/index` directly (bounded parser, versions 2-4, no extensions trusted, racy entries count as dirty) to let `git checkout .` / `git restore .` on a stat-clean tree stay normal; `reset --hard` stays destructive unless the index can be shown equal to `HEAD` | Native | done 2026-12-12 (`claude-rust/core/src/git_index.rs`; `command_risk_in` keeps `checkout [HEAD] [--] PATHS`, `restore [-W/-SW] PATHS`, `reset --hard [HEAD]` and `clean -f` normal only when git would change nothing; index equal to `HEAD` from the cache tree and the `HEAD` commit, loose or non-delta packed; the agent judges again right before the command starts; [feature page](../features/command-risk.md)). Measured against the in-folder count, because the Bypass path stays folder-blind on purpose (its approval is stored and reused later), so "18/51 under Bypass" cannot move | fewer near-twins asked on the GEVA-560 replay (now 18/51) with 50/50 destructive still stopped and a fuzzed parser (no panic on 10,000 corrupt index files): **pass**, near-twins flagged with the folder known 7/51 (was 12), 50/50 destructive stopped under Bypass and by the agent, 0 of 2,981 everyday argument lists flagged, 10,000 damaged index files with no panic (runs `2026-12-12_234229Z_command-risk_b65522e`, `2026-12-12_234245Z_command-risk_b65522e`) |
| NTI-96 | Register the `nexus://` scheme with the OS (`tauri-plugin-deep-link`) so an "Add to NEXUS" link clicked in a browser opens the `NTI-37` card (follow-up of `NTI-37`) | Native | done 2026-12-12 (`claude-rust/src-tauri/src/deep_link.rs`, `mcp_link::os_link_event`, `tauri-plugin-deep-link` 2.6.3; [feature page](../features/lm-studio-model-management.md)): links open Settings › Local connectors with the card filled; reading never saves; shell + window shape checks. Real browser click on Windows = PC check NTI-PC-MM-6 | clicked link opens the card; nothing saves without the dialog |
| NTI-97 | Discover fit badge from the GGUF header (KV cache at the chosen context, like `nexus-fit`), read by a range request of the header only (follow-up of `NTI-31`) | Native | done 2026-12-12 (`claude-rust/core/src/gguf_head.rs`, `hub.fit`, Discover "Check exact fit"; [feature page](../features/lm-studio-model-management.md)): gate met, 16/16 shelf GGUF files equal `nexus-runtime fit_facts` on the same header bytes. Found: runtime fit reads only shard 1 of a split set (`NTI-102`) | badge equals `nexus-fit` on the full-header basis for the shelf models |
| NTI-98 | Develop "Draft UI from screenshot" on a native vision model (follow-up of `NTI-67`): answer saved as a draft file the person reviews (never run), repetition stop, layout score over non-background pixels | Native | not started | 4 of 5 hand-made pages score a mean ≥ 0.8 with the fixed layout score |
| NTI-99 | Gemini-API surface in router9 (`/v1beta/models/*:generateContent` and `:streamGenerateContent`) so Gemini CLI can use NEXUS (from `NTI-28`) | Native | built 2026-12-13: `crates/nexus-router9/src/gemini.rs` + `/v1beta/models/*` route, key in `x-goog-api-key` only ([router9](../features/router9.md), [item 12 section 9](../research/nti-items/12-client-matrix.md#9-gemini-cli-through-router9-nti-99-2026-12-13)); real Gemini CLI 0.73.0 protocol task cells 2/2 pass (`HistoryTest/runs/2026-12-13_023242Z_client-matrix-nti99_277c4ab`; unit + HTTP `..._023225Z_router9-gemini_277c4ab`, 55 passed). Real-model chat cell 2026-12-13: with the local model named directly, Gemini CLI -> router9 -> `nexus-runtime` Qwen2.5-Coder 1.5B answered `ready` (pass, 266 s, prefix partly warm; `..._040459Z_client-matrix-nti99_9a2f6a5`); the first try timed out at 480 s cold on the CLI's 12k-token prompt, and the `gemini-2.5-flash` alias cell is refused by the locked child-safety check ("explicit" + German "kind" in Gemini CLI's own prompt; reported to the owner, rule unchanged; `..._034541Z_client-matrix-nti99_9a2f6a5`) | Gemini CLI chat + protocol task cells pass |
| NTI-100 | Native runtime dialect gaps seen by `NTI-28`: streaming `/v1/messages`, the `developer` role, opt-in clamp of `max_tokens` above the cap instead of 400, and a larger default than 32 tokens when a request sets no limit (`NTI-30`) | Native | done 2026-12-13: tools/tool turns, `developer` role, `system` turns, streaming on both dialects (router9 SSE encoders), reply default 32 -> 2,048, opt-in `NEXUS_RUNTIME_CLAMP_MAX_TOKENS`, usage in streams; gate MET with short system prompts: Claude Code, Codex (Responses) and Qwen Code each answer from the runtime directly ([run](../../HistoryTest/runs/2026-12-13_045458Z_dialects-nti100_f1ca5b5/RUN.md)); full-size ~14k-token agent prompts too slow on a 4-core cloud CPU -> `NTI-PC-2` and `NTI-115` | Claude Code, Codex, Qwen Code chat cells pass against the runtime directly |
| NTI-101 | `NTI-8` folding measured with a real model choosing its own follow-up queries (agent loop over the same 19 recorded outputs + new held-out ones) before folding becomes the default | Study | not started | fewer tokens per solved task than the Concept Map with the model in the loop |
| NTI-102 | Runtime fit route (`fit_facts::model_facts`) sums every shard of a split GGUF set, as the desktop's `hub.fit` does (found by `NTI-97`: Qwen2.5-7B split undercounted 6.93 vs 8.09 GB) | Native | done 2026-12-12 (`crates/nexus-runtime/src/fit_facts.rs` `split_siblings`; `nexus-fit`, `/v1/nexus/fit` and Estimate memory): shard 1 of a split set reads every shard (same-folder, split-key checks as the loader). Gate met: real Qwen2.5-7B Q4_K_M split 8,092,571,648 resident bytes = sum of shards (was 6,926,417,920); synthetic 3-shard set equals the single file | runtime fit of a split set equals the sum of its shards |
| NTI-103 | MCP-NX destructive confirmation cards (CAP-289) in the desktop: a production route that lists pending cards to the shell only, and the same Held tool calls view (raw action and whole arguments first, approve only in the native dialog); today the cards live in library code and the opt-in `mcp_nx_grid` route only (found by `NTI-86`) | Native | blocked 2026-12-12: checked while building `NTI-86` that MCP-NX runs no tools in production at all (the only production route, `GET /v1/nexus/mcp/tools`, lists cards read-only; the approval gate is used by library code, the browser agent and the opt-in `mcp_nx_grid` test route). Every tool run from the desktop goes through the MCP gateway, which `NTI-86` covers. Build this together with the first production MCP-NX execution route | a destructive MCP-NX call started from an agent waits until the person approves it in the native dialog; the window alone cannot approve |
| NTI-104 | Scanned-PDF OCR fallback in `nexus-docconv`: when a PDF page has no text layer, extract its page images (no renderer) and run Tesseract 5 inside the same helper jail (no network, CPU parser profile, page and time caps), mark the output `ocr: tesseract-5`; Linux first, Windows with `NTI-70` (found by `NTI-47`) | Native | done 2026-12-13 ([feature page §10](../features/document-conversion.md#10-scanned-pdfs-ocr-fallback-nti-104)): page images from the imprisoned helper (JPEG, Flate grey/1-bit, CCITT G4 as TIFF), Tesseract in its own jail (seccomp `OCR_TOOL_DENIED`, FSIZE 0); gate met: 128/128 scanned PDFs, median CER 1.4% clean, mixed docs keep order, text PDFs byte-identical; runs `2026-12-13_005900Z_docconv-ocr_94726d1`, `2026-12-13_005825Z_docconv-ocr_94726d1`; Windows with `NTI-70` | scanned fixture pages convert with median CER under 3% and no page escapes the jail; text-layer PDFs unchanged byte for byte |
| NTI-105 | Opt-in grounded front matter for converted documents: a local model on the NEXUS runtime fills title, authors, date, type, organisation and language; each value must be found in the document (else dropped or the rules value), the block is marked `generated: local-model <id>`, off by default for `nexus-docconv` and catdb teach (found by `NTI-60`) | Native | built 2026-12-13, **gate NOT met** ([feature page §11](../features/document-conversion.md#11-grounded-front-matter-from-a-local-model-nti-105)): `nexus-docconv --front-matter MODEL [--fm-endpoint URL]` (loopback only, off by default), every name/title/organisation/date grounded in the text, `dropped:` lists the rest; Qwen2.5-7B on 40 fresh documents in 9 languages: 86.7% field accuracy (authors 65%), 0 ungrounded values, non-loopback endpoints refused 4/4 (`2026-12-13_024400Z_front-matter_d274c8b`; development runs `020812Z`, `020813Z`, `024455Z` on set 1 reached 90.5% only after tuning there); follow-up `NTI-113`; catdb teach hook not added | at least 90% field accuracy on at least 40 held-out real converter outputs with zero ungrounded values; documents never leave the machine |
| NTI-106 | Hybrid Ed25519 + ML-DSA-65 for the other long-lived signed artifacts: catdb archives and lesson bundles, embodb packs, sitelearn bundles, `swarm_grants`, identities (follow-up of `NTI-91`, same `pq_signing` module, a version bump per format) | Native | part 1 done 2026-12-13 ([feature page](../features/hybrid-signatures.md)): shared crate `nexus-pq-sign` (the `NTI-91` module moved there, re-exported by the runtime); envelope v2 = Ed25519 + ML-DSA-65 over one domain-separated message naming both keys, both required, for lesson bundles, `.dbar` archives, public snapshot manifests, site bundles and embodied packs; exports write v2; v1 still verifies, `NEXUS_REQUIRE_PQ=1` refuses it; tests cover either signature broken, key swap, strip-to-v1, partial fields, v1 + policy, key files 0600 (`HistoryTest/runs/2026-12-13_020126Z_pq-sign_8050619` (226 passed), `HistoryTest/runs/2026-12-13_020324Z_pq-sign-runtime_8050619` (37 passed)). Left (part 2): `swarm_grants` and node identities (size budget on the wire), ML-DSA key pinning in trust lists | each format: both signatures required, old files still verify |
| NTI-107 | Notebook view in NEXUS Desktop and CLI: the person picks catdb documents/categories as sources, answers come from those only, citations are attached by the system (a sentence is cited only to a shown passage holding its facts; unsupported sentences shown marked, not hidden), optional spoken overview through the native `/v1/audio/speech` voice (found by `NTI-65`) | Native | built 2026-12-13, **gate NOT met** ([feature page](../features/notebook.md)): `nexus-catdb notebook ask|overview|passage` and Model Workshop › Category database › Notebook (runtime ops `notebook_ask`/`notebook_overview`/`notebook_passage`; the model call runs after the catdb lock is released); citations attached by the system; Qwen2.5-7B on the NTI-65 set: 16/20 right (target 18), citations 12/12 open their passage in the gold file, out-of-scope 4/4 refused, only picked sources shown; all 4 misses are retrieval misses (the fact's passage not in the top 4); spoken overview not tried (no cited sentence: `empty_text`; no voice in the cloud anyway); runs `2026-12-13_032300Z_notebook_f588e01` (gate), `2026-12-13_044302Z_notebook_f588e01` (tests + route smoke); follow-up `NTI-114` | at least 90% right on the NTI-65 question set with a 7B-class local model, every shown citation opens its passage, every out-of-scope question refused; owner listens to one overview (`NTI-PC-65`) |
| NTI-108 | Explain outline for large diffs in the Develop board and `nexus` CLI: checked / reached / assumed / unexplained marks per changed symbol, callees first, links to code and the naming test, opt-in mutation check of the marks; patch made only from a trusted folder (`NTI-85` rule) (found by `NTI-53`) | Native | partly done 2026-12-13: library `nexus_codescan::explain` + `nexus explain [BASE..HEAD | --diff FILE]` ([feature page](../features/explain-outline.md)); git runs only when `.git/config` passes an allow-list of keys that never start programs, plus hardened flags (planted fsmonitor/textconv/filter/include/gpg never run); same marks as the prototype on both study diffs (`HistoryTest/runs/2026-12-13_025649Z_explain-outline_7301dcc`, 23 passed; `..._030001Z_explain-outline-parity_7301dcc`). held-out mutation gate met: on `80506193` (`nexus-pq-sign`, every changed function) checked + reached 22/23 caught = 95.7% (`..._030625Z_explain-outline-mutation_bba883f`). Develop card "Explain the changes" built (`develop.act` `explain`, model only in Bypass; Code and test buttons show the lines from the folder): bridge tests 19 passed (`..._032440Z_explain-card_777f279`), UI 565 passed (`..._032527Z_claude-ui_777f279`), browser smoke 253 checks (`..._032602Z_claude-ui_777f279`). "Prove the marks" built 2026-12-13 (main 5391c739): `nexus explain RANGE --prove --test CMD [--prove-path P]` and the card's person-only **Prove the marks** button (`develop.act` `explainProve`, native dialog, 60-run cap); held-out NTI-74 commit checked + reached 29/29 caught, clone left clean (`..._050729Z_explain-prove-heldout_5391c73`), tests `..._050719Z_explain-prove_5391c73` (17), `..._050736Z_claude-ui_5391c73` (570 + smoke 253). Left: owner review `NTI-PC-53` | owner review of the NTI-84 outline (`NTI-PC-53`) addressed; on a new held-out diff, checked and reached symbols caught by tests at least 90% in a mutation check |
| NTI-109 | Real Windows isolation for untrusted code (run-code, desktop Run, Lean solutions): AppContainer or a restricted token plus a firewall rule, so `--sandbox on` can run there again (follow-up of the `NTI-PC-64` failure) | Native | not started | PC: a block cannot read or write outside its folder or open a socket; secret not reachable; timeout kills the tree |
| NTI-111 | Answer-only line against placeholder echoes for small local coding models in NEXUS's own agent prompts (from `NTI-7`: "# YOUR CODE HERE" echoed 8/40 times without it, 0/40 with it); LCB harness default stays verbatim | Study → Native | closed 2026-12-13, gate NOT met, not built: held-out LCB v5 easy 40, Qwen2.5-Coder-1.5B 5 → 4, SmolLM2-1.7B 2 → 4 (both within noise); echoes drop but NEXUS prompts have no placeholder ([study](../research/nti7-say-less-study.md)). Accuracy retest 2026-12-13 (ACC-4): pooled 80 problems 11 → 14 (+3.75 pts, 95% CI -2.5..10), fewer tokens; stays a harness option `--extra-instruction` ([retest](../research/accuracy-retest-dropped-items.md)) | held-out LCB set + a second model confirm a pass gain with no loss |
| NTI-112 | CWF worker kind "external CLI": agent spec (`{task}`/`{dir}`/`{base}`/`{model}`), scratch task folder, loopback counting relay with a per-task token budget, coordinator-side sandboxed checks; per-tool presets with terms note and advisory check (no Aider preset while CVE-2026-10175/10177 are unfixed) | Native | done 2026-12-13: Develop card "Hand to a CLI worker" + `develop.act cliWorker*` (claude-rust cli_worker.rs / cli_worker_bridge.rs): presets Qwen Code, Codex, Claude Code (Aider refused), sandboxed scratch copy, loopback counting relay with token budget, approved checks on the copy, thread + note on the board, apply with SHA-256 list; gate MET: Codex and Qwen Code ran end to end through the board actions with tokens recorded ([feature](../features/cli-workers.md)); no local model (1.5B, 7B) fixed the test item, Qwen Code + 7B too slow on 4 cloud cores -> `NTI-PC-2` | a worker task runs end to end from the Develop board with tokens recorded |
| NTI-113 | Front matter authors (found by `NTI-105`): take signers from signature and contact lines of press releases and memos, strip honorifics (Dr., Prof., Arch.) before grounding, keep companies out of names; judged only on a NEW held-out set 3 (sets 1 and 2 are spent) | Native | not started | at least 90% overall and 85% authors on at least 40 new documents, zero ungrounded values |
| NTI-114 | Notebook retrieval (found by `NTI-107`): rank sections by heading and body (heading words count more), show up to 6 passages within the same prompt budget, and let an overview read uncited sentences aloud only with a spoken "not checked" note; judged on a NEW question set of at least 20 in-scope + 4 out-of-scope questions | Native | not started | at least 90% right with a 7B-class local model, citations still 100% resolve, out-of-scope still refused |
| NTI-115 | Runtime load hygiene found by `NTI-100`: stop generation when a streaming client disconnects (abandoned requests kept computing and stacked up), and measure prefill throughput for long agent prompts (~17-20 tokens/s on 4 cloud cores, so a 14k-token Claude Code prompt takes over 10 minutes cold) | Native | done 2026-12-13: per-request cancel probe (`nexus_runtime::request_cancel`) checked before each 64-token prefill sub-chunk and after each decoded token on chat (stream, plain, tool turn), completions, `/v1/messages`, `/v1/responses`, Ollama `/api/chat` and `/api/generate`; `/health` counts stopped requests. Gate MET: 1.5B 9/9 kinds idle within 1 s of the drop, 7B 3/3 within 5 s; prefill 51-59 tok/s (1.5B) and 9-12 tok/s (7B) on 4 cloud cores, so a 14k-token agent prompt is 20+ min cold on the 7B ([run](../../HistoryTest/runs/2026-12-13_063016Z_cancel-nti115_d93a0c8/RUN.md), [feature](../features/nexus-runtime.md)); batching mode -> `NTI-131`; PC prefill -> `NTI-PC-2` | a disconnected stream frees the CPU within one token; prefill tokens/s reported before and after any change |
| NTI-116 | Discover publisher picks (incl. `lmstudio-community`, the account LM Studio's catalog points at) and a capability filter (vision, embedding, tool use, reasoning) ([item 13](../research/nti-items/13-model-sources.md)) | Native | done 2026-12-13 (`hub.rs` `search_url_with`/`check_author`/`check_capability`, `hub.publishers`, Discover publisher chips + capability select; [feature page](../features/lm-studio-model-management.md)): real gate `core/tests/nti116_real_filters.rs` passes (publisher browse all `lmstudio-community`, vision rows all `image-text-to-text`, embedding rows all `feature-extraction`) | a publisher-only search and a vision search return matching Hugging Face rows; hostile publisher names refused |
| NTI-117 | Open `model.yaml` files (MIT open standard, Draft 1.0): Hugging Face sources open in Discover, metadata and sampling hints shown; LM Studio Hub chains reported, never fetched | Native | done 2026-12-13 (`claude-rust/core/src/model_yaml.rs`, `hub.modelYaml`, Discover "Open model.yaml"; `yaml-rust2` 0.13.2): spec example reads (2 sources, metadata, settings), alias bomb / anchors / tags / depth / size refused, non-Hugging Face sources ignored | the standard's example reads; aliases/anchors/tags and bombs refused |
| NTI-118 | Multi-source Discover core: `ModelSource` trait, per-source host allow-lists and digest kinds in the download manager, source chips, merged and de-duplicated results | Native | done 2026-12-13: `model_sources.rs` (hosts + digest kinds per source), hand-followed redirects checked per hop, source chips + All sources merged search (rows keep their source; same id on two sources stays two rows) | two sources searched in one query; a download from each keeps only digest-matched files |
| NTI-119 | ModelScope source (OpenAPI search, file list with SHA-256) | Native | done 2026-12-13: `source_modelscope.rs`; real gate `nti119_real_modelscope` passed (search found the repo, 49 MB GGUF downloaded, SHA-256 matched, wrong digest refused) | real search in Discover + one real small file downloaded and SHA-256 checked |
| NTI-120 | Ollama library pull by name through the registry (OCI digests); no ollama.com search (its terms bar automated access) | Native | done 2026-12-13: `source_ollama.rs` (name[:tag] -> registry manifest -> GGUF + projector, digest-checked); real gate `nti120_real_ollama` passed (all-minilm:22m, 46 MB); no ollama.com search | a real small Ollama model pulled by name, every layer digest checked |
| NTI-121 | Docker Hub `ai/` model source (Hub API search, anonymous registry token, OCI GGUF layer digests) | Native | done 2026-12-13: `source_docker.rs` + `RangeSource::docker_manifest`, Docker Hub chip (search, tags as options, README card, exact fit, digest-checked download); real gate passed on retry (ai/smollm2 Q4_K_M 105 MB, SHA-256 matched; first try hit Docker's anonymous limit, HTTP 429); NTI-PC-MM-8 is now an optional home-network check | real search + one real small model pulled and digest checked |
| NTI-122 | Civitai source for image models (checkpoints, LoRA; safetensors only, pickle refused; mature content a switch, off by default, child-safety lock always on (owner 2026-12-13); optional key in the vault) | Native | done 2026-12-13: `source_civitai.rs` (safe-content lock on every answer, no switch; safetensors only with both Civitai scans passed; SHA-256), Civitai (images) chip with hidden-by-lock count; real gate passed (mature-word searches keep 0 rows; watercolor LoRA 4.7 MB SHA-256 matched); optional vault key = later step (public files only now) | real search shows no mature rows with hostile params; one real small LoRA downloaded, SHA-256 checked |
| NTI-123 | Kaggle Models source (anonymous search; download with the person's Kaggle token after its licence is shown) | Native | not started | real search; download path tested with a stub token, real download = PC check |
| NTI-124 | Curated collections: LocalAI gallery (MIT) as a pinned, reviewed collection with SHA-256 per file; GPT4All list studied (MD5 only, used only via Hugging Face hashes) | Native | done 2026-12-13: `collections.rs` + `localai-collection.json` (990 of 2,160 gallery entries; gallery and Hugging Face SHA-256 agree at a pinned commit; digest pinned), LocalAI gallery chip (offline search, opens Hugging Face at the commit with the file picked); real gate passed; GPT4All studied, not built (MD5 only, 20 of 32 files on gpt4all.io) | collection pinned by digest; entries open in Discover |
| NTI-125 | Cloud tab: OpenRouter model catalog (context, price, open-weight link) used through Connections | Native | done 2026-12-13: `source_openrouter.rs` (fixed catalog address, allow-listed ids, prices per 1M tokens, open-weight Hugging Face links), Cloud (OpenRouter) chip with Open weights only / Free only, "Use through a Connection" prefills Connections (saved only after the native confirmation), "Run it locally" opens the Hugging Face repository; real gate passed (466 models, 184 open-weight) | real catalog listed; picking one prefills a Connection; open-weight rows open their local download |
| NTI-126 | Hugging Face mirror and Hugging Face-compatible hubs (person-set https base: hf-mirror.com, OpenCSG/CSGHub, self-hosted), never LM Studio's proxy | Native | not started | search + download through a mirror with the same SHA-256 checks; private/IP hosts refused |
| NTI-127 | Discover filters beyond LM Studio: formats (GGUF, safetensors, MLX, GPTQ, AWQ, FP8, ONNX, Ollama, `.nxm`, diffusion, LoRA), modality, parameter and size ranges, quant, fits this PC, accepted licences, commercial use, no-login, saved searches | Native | done 2026-12-13: `discover_filters.rs` + `hub.licences`; formats, modalities, newest, registry licences / commercial use (fail closed), no login, parameter range, fits this PC (Q4 estimate), saved searches with "new" marks; real gate `nti127_real_filters` passed. Ollama and `.nxm` formats arrive with their sources (NTI-120) / local import (NTI-128) | each filter narrows real results; licence filter uses the LIC accepted pool |
| NTI-128 | Import local model files (LM Studio `lms import` equivalent): native picker, copy / hard link / move into `<publisher>/<model>/`, magic check, dialog | Native | done 2026-12-13 (bridge `models.import`, core/src/model_import.rs, runtime lists the NEXUS library; gate run nti128-import-gate pass: real GGUF imported 3 ways, listed, generated text; links, pickles, re-imports refused) | imported GGUF listed in My Models and loads; links outside refused |
| NTI-129 | `nexus get` CLI: words, `owner/model[@quant]`, or a URL of any supported source; same checks and confirmation as Discover | Native | done 2026-12-13 (core/src/model_get.rs + shared model_resolve.rs; gate nti129-get-gate pass: HF Q2_K + Ollama all-minilm:22m digests matched, no-terminal refusal, bad targets exit 2) | real `nexus get` of a small GGUF with digest check |
| NTI-130 | Study: NVIDIA NGC catalog listing with link-out only (no container pulls) | Native | not started | decision recorded |
| NTI-131 | Stop-on-disconnect for continuous batching (`NEXUS_BATCHING=1`): carry the `NTI-115` cancel probe into the batch scheduler so a dropped request leaves the batch at its next step | Native | not started | a dropped request in batching mode frees its batch slot within one step; `nti115_cancel_gate.py` passes with `NEXUS_BATCHING=1` |
| NTI-132 | Browser-agent loop fixes, round 2 (found by the `NTI-87` re-run): a third identical action is refused instead of run, with the step count; an A-B page cycle is named from the visited-URL counts ("you opened /products?page=2 three times"); after the one send-back, `done` needs an `extract` on the current page first; a same-site page that does not exist answers with the home page's links instead of an empty page. **Built 2026-12-13** (main 17300e2a; guards on by default, `AgentConfig::loop_guards_off` for A/B): 20-task gate **18/20 (met**, was 16; run 075824Z); new held-out set (10 tasks behind More > Company) **0/10 (not met**, run 071854Z; guards off 0/8, run 095518Z: the 7B does not find the pages) -> row `NTI-134` | Native | partly done | on a NEW held-out set of 10 tasks (the current ten are in-sample now) at least 8/10 with the 7B, and the 20-task gate at least 18/20 |
| NTI-133 | Route memory reach (found by the `NTI-77` gate): replay the first step from the start page and same-page `extract` steps when the page is the one the atlas expects, and re-run the `NTI-77` repeat gate after `NTI-132` (most model calls were in failed runs, which teach no route) | Native | not started | repeat of the held-out set with one memory: at least 30% fewer model calls and no fewer passes |
| NTI-134 | Browser-agent page finding (found by the `NTI-132` second held-out set, 0/10 with and without the guards): when no link on the page matches the task's topic, open menus and "More"-style links first and show where each top-level link leads (a site map built from links already seen), so the model picks Company > Stores instead of mapping "store" to Warehouse; re-gate on a NEW held-out set | Native | not started | a third held-out set of 10 tasks at least 8/10 with the 7B, and the 20-task gate still at least 18/20 |
| NTI-110 | Browser agent as an opt-in runtime route and MCP-NX tool (`NEXUS_BROWSER_AGENT=1`) so an agent in chat can ask for a browser run; its approvals reach the person as the desktop's native dialogs (the `NTI-78` pipe protocol) and never as a tool argument (follow-up of `NTI-78`, together with `NTI-103`) | Native | not started | an agent's request starts nothing until the person's Start; one approved and one refused form through the route, exactly one POST |

A one-item-at-a-time review of every listed tool lives in [`docs/research/nti-items/`](../research/nti-items/README.md) (2026-12-12 onward); it adds rows from `NTI-31`. The second-pass inventory ([item 00](../research/nti-items/00-inventory.md)) found that `firecrawl/anydoc` (MIT, Rust) already does most of `NTI-1`/`NTI-2`, so those start with `NTI-45`.

**Suggested order** (auto-decided, owner prefers moving on the recommended option): `NTI-45` (done 2026-12-12) →
`NTI-68` (done 2026-12-12) → `NTI-5` (done 2026-12-12) → `NTI-71` (done 2026-12-12) → `NTI-3` study (done 2026-12-12, gate not met; `NTI-4` not built) → `NTI-73` (done 2026-12-12) → `NTI-12` (import done 2026-12-12; `NTI-76` routing gate not met 2026-12-12) → `NTI-57`/`NTI-56`/`NTI-55`/`NTI-26`/`NTI-49` (done 2026-12-12) → `NTI-10` (agent built 2026-12-12; 7B gate 14/20, fixes in `NTI-87`) → `NTI-14` (REST done 2026-12-12) → `NTI-79` (SDK WebSocket subset done 2026-12-12) → `NTI-13` (gap table done 2026-12-12) → `NTI-81` (done 2026-12-12) → `NTI-69` (done 2026-12-12) → `NTI-80` study → `NTI-87` → `NTI-85` (done 2026-12-12) → `NTI-86` (done 2026-12-12: terminal pager and desktop Held tool calls; MCP-NX cards are `NTI-103`); `NTI-70` with the next PC
pass; studies `NTI-6`/`NTI-9` in parallel in the cloud; `NTI-17` handed to the native runtime thread.

## 11. Security, dependencies and risks

- **Threat model.** New untrusted inputs: office/PDF files (zip bombs, XXE, path traversal, parser CVEs), web pages
  driven by a model (SSRF, prompt injection from page text, unintended purchases/logins), imported agent/skill files
  (prompt injection, tool-escalation claims), catalog entries (typosquats, malicious install commands).
- **Controls.** Size and ratio caps, entity expansion off (CWE-611), no path use of archive names (CWE-22), the
  existing SSRF-safe egress proxy (CWE-918), approval cards for side effects (NIST AC-3, AC-6), imported files are
  text only and never grant tools, page text is wrapped as untrusted data, catalog install commands are never run
  automatically.
- **Dependencies.** None added by this page. Each Native row lists its crates and runs `cargo audit` / OSV checks
  when it is built (CLAUDE.md §2). The study rows may run upstream Python/Node packages **outside** the product, in a
  throwaway environment, to make baselines.
- **Legal.** AGPL projects only as separate programs (second pass found 11 AGPL repositories, plus source-available, open-core, Commons Clause and non-commercial ones: [item 06 §3](../research/nti-items/06-video-list.md)); no reverse engineering of closed apps against their terms;
  model weights each need their own licence check; key-pooling routers not shipped.
- **Claims.** The math results are recorded with their verification state; nothing in NEXUS depends on them.

## 12. Evidence

- `NTI-0` link check: `python3 -I scripts/research/nti_link_check.py docs/research/data/nti-repo-list.txt`, archived in
  `HistoryTest/runs/` (area `nti-link-check`, see `HistoryTest/INDEX.csv`). Web pages and model cards were read on
  2026-12-12: Anthropic research post on zeta zeros, DeepLearning.AI *The Batch* on the GRH claim, the 2026-12-07
  abc/Vojta announcement summary, LM Studio Bionic docs and launch post, the Inkling 2 Mini model card, and each
  repository's README and LICENSE.
- PC checks for later rows: `NTI-PC-1` Inkling 2 Mini native run on A: (CPU), `NTI-PC-2` coding-agent client matrix
  (`NTI-28`; also time the cold prefill of a full ~14k-token agent prompt on the PC CPU and run
  `scripts/research/nti115_cancel_gate.py` there, `NTI-115`), `NTI-PC-3` LM Studio wire-compatibility run with a local LM Studio server (`NTI-14`), `NTI-PC-4`
fast-anything porting eval with real local coder models on A: (`NTI-44`; also checks Java 22+, .NET and the Windows
`cmd /C` agent shim), `NTI-PC-5` the `nexus-docconv` helper inside the Windows AppContainer (`NTI-70`), `NTI-PC-62` the `NTI-62` worker run (`scripts/research/nti62_cli_workers.py`) with a 7B+ model and a second CLI (Qwen Code or Codex via router9), `NTI-PC-9` the `NTI-9` agent study (`scripts/research/nti9_agent_study.py`, same 24 problems) with Qwen2.5-Coder-7B or larger on the native runtime, so tools are actually called and pass loss can be measured, `NTI-PC-6` the
`NTI-10` browser-agent gate (20 tasks) with a 7B instruct model on the native runtime, CPU, on A:, using WSL or a Linux
host (the broker needs the DevTools pipe), `NTI-PC-7` NEXUS Desktop clicks: Develop › Docs › "Pack for a model" then
Save… gives the same file as `nexus pack` (`NTI-74`), and "Teach a file…" (`NTI-75`): pick the fixture
`report.docx`, then "Try a prompt" about the rainwater tank cites `report.docx` (Linux helper today, so on WSL or after
`NTI-70`), `NTI-PC-8` fast-anything in the Windows installers (`NTI-43`/`NTI-41`): build NSIS/MSI with
`package.mjs --cli ... --fast-anything ...`, install, `nexus fast --version` from a new terminal, then open Develop ›
Quality › Speed up in the window and run scan → port → verify → Switch on on a small example app, `NTI-PC-58` the
Agency `workflow-with-memory` prompts driven by a local tool-calling model (7B instruct on the native runtime) against
`nexus-catdb mcp --allow-write`: each hand-off recalls the right deliverable and the Reality Checker rollback restores
the `known-good` spec (`NTI-58`), `NTI-PC-53` the owner reads the explain outline of the NTI-84 commit ([outline](../research/data/nti53-outline-nti84.md)) and says whether the marks and the order help a review, and what to change (`NTI-53`/`NTI-108`), `NTI-PC-65` the owner listens to one spoken notebook overview made by the native voice from picked sources (`NTI-65`/`NTI-107`), `NTI-PC-92` post-quantum TLS on Windows (`NTI-92`): build the root workspace
`nexus-runtime`/`nexus-proxy` and the NSIS installer on the PC (aws-lc-sys C build with `prebuilt-nasm`), start them,
and record with Wireshark or `SSLKEYLOGFILE` that an HTTPS call to a hybrid-capable server (a major CDN) negotiates
X25519MLKEM768 and that two PC swarm/stage peers do too, `NTI-PC-91` hybrid `.nxu` on Windows (`NTI-91`): `update
sign` on the PC (creates `mldsa65.pk8`; check its ACL is owner-only), verify the file on Linux and a Linux-signed v2
file on the PC, `--require-pq` refuses a `--classical` file (run 2026-12-13 at a9935428: 6/6 command checks pass, PC files verify on
Linux, run `2026-12-13_001841Z_pq-keys_f16a233`; FAILED the ACL check: key files only inherited the folder ACL, fixed
in `key_file.rs`/`winacl.rs`), `NTI-PC-91b` rerun of the key ACL on Windows: `update sign --key A:\...\ed25519.pk8`
in a fresh folder on A: gives both key files a protected DACL with only the user (`icacls` shows no inherited
entries, no `Authenticated Users`); a key file given `Authenticated Users:(M)` is refused with
`signing-key-file-not-private` / `pq-key-file-not-private`; the default profile key still loads; and
`linux-v2.nxu` from `nti91-linux-signed.zip` verifies with `--require-pq`, `NTI-PC-78` NEXUS Desktop on Linux or
WSL: Tools › Browser agent with a local 7B model on the runtime and a dev site on `127.0.0.1` (private address): the
Start dialog lists every site, one form allowed and one refused in native dialogs, Stop while a question is open
closes it, report and steps shown, `NTI-PC-106` hybrid bundles and packs on Windows (`NTI-106`): the moved
`winacl.rs` / `key_file.rs` (now in `crates/nexus-pq-sign`, unchanged) build on Windows; `nexus-catdb lessons-export`
and `nexus-embodb pack-key` create `lessons-signing-mldsa65.pk8` / `embodb-signing-mldsa65.pk8` with a protected
owner-only DACL (`icacls`), a key file given `Authenticated Users:(R)` is refused (`bad_key`), and a pack exported on
the PC verifies on Linux and the other way round (both with `NEXUS_REQUIRE_PQ=1`).
- Hybrid signatures (`NTI-106`): runs listed in [`features/hybrid-signatures.md`](../features/hybrid-signatures.md#8-test-evidence) (HistoryTest areas `pq-sign`, `pq-sign-runtime`, `pq-sign-osv`).
- Document conversion (`NTI-45`): runs listed in [`features/document-conversion.md`](../features/document-conversion.md#8-test-evidence).
- Repository packer (`NTI-5`): runs listed in [`features/nexus-pack.md`](../features/nexus-pack.md#8-test-evidence).
- Documents into catdb and site learning (`NTI-71`): runs listed in [`features/catdb-context.md`](../features/catdb-context.md) and [`features/site-learning.md`](../features/site-learning.md) (HistoryTest areas `catdb-docs`, `catdb-docs-cli`).
- fast-anything (`NTI-39`..`NTI-44`): runs listed in [`features/fast-anything.md`](../features/fast-anything.md#8-test-evidence).
- Agent roster (`NTI-12`): runs listed in [`features/agent-roster.md`](../features/agent-roster.md#8-test-evidence) (HistoryTest areas `roster`, `roster-routing`).
- Browser agent (`NTI-10`): runs listed in [`features/browser-agent.md`](../features/browser-agent.md#8-test-evidence) (HistoryTest areas `browser-agent`, `browser-agent-gate`).
- LM Studio-compatible API (`NTI-14`): runs listed in [`features/lmstudio-api.md`](../features/lmstudio-api.md#8-test-evidence) (HistoryTest area `lmstudio-api`).
- LM Studio SDK protocol subset (`NTI-79`): runs listed in [`features/lmstudio-api.md`](../features/lmstudio-api.md#97-test-evidence) (HistoryTest areas `lmstudio-api`, `lmstudio-sdk`).
