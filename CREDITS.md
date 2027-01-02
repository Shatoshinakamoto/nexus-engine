# Credits and Acknowledgments

NEXUS Engine is built on the work of many people and projects. This file names
them: the tools that helped write it, the research and designs it follows, the
code whose algorithms it reimplements, and the ecosystems it works with.

- Licence texts that must travel with this project are in [`NOTICE`](NOTICE) and
  [`third_party/`](third_party/README.md).
- How to cite NEXUS Engine is in [`CITATION.cff`](CITATION.cff); every work cited
  here is also in [`docs/references/references.bib`](docs/references/references.bib).
- How this file is kept up to date: [`docs/files/credits-and-citations.md`](docs/files/credits-and-citations.md).

Every licence and URL below was checked against the upstream source on
2026-11-30. Names of products and companies are trademarks of their owners.
Being credited here does not mean that any of them endorses, sponsors or is
affiliated with NEXUS Engine.

---

## 1. AI development tools

Much of this codebase was written with AI coding assistants, directed and
reviewed by the project owner.

| Tool | Maker | How it was used | Link |
|---|---|---|---|
| **Claude** (Claude Code; Claude Opus and Claude Sonnet models) | Anthropic | The main coding assistant across the repository: most commits carry a `Co-Authored-By: Claude …` trailer. Code, tests, documentation and the `HistoryTest/` evidence were written with it. | <https://www.anthropic.com/claude>, <https://claude.com/claude-code> |
| **Google Antigravity** | Google | Agentic development platform used for earlier development and end-to-end test runs (see `scripts/fix-e2e-paths.py`, which replaced paths from Antigravity workspaces). | <https://antigravity.google/> |
| **Arena** (arena.ai, formerly LMArena / Chatbot Arena) | Arena | Used to compare models and to review and diagnose validation runs (the evidence ZIP made by `scripts/validate-all.py` is meant to be attached to an Arena conversation). Its research workspace `arena-nexus-engine` (a private repository, so it is named here without a link) proposed the model-load singleflight (`AR-01`), the late prefix-cache lookup (`AR-02`) and the field-split + rANS exact weight codec that `crates/nexus-weightpack` implements natively (`AR-C2`); audit in `docs/research/arena-suggestions-audit.md`. | <https://arena.ai/> |

Output of these tools is part of this project and is licensed under this
project's licence (MIT OR Apache-2.0). No source code of the tools themselves is
included.

## 2. Research and designs followed

### Cogentic (Google Research)

`crates/nexus-runtime/src/cogentic.rs` and its route implement the orchestration
*harness* described in:

> Yang Cai, Vineet Gupta, Yanchen Jiang, Christopher Liaw, Aranyak Mehta,
> Grigoris Velegkas, Di Wang. *Cogentic: Multi-Agent Orchestration for Automated
> Proof Discovery.* arXiv:2609.40324, 2026. <https://arxiv.org/abs/2609.40324>

The papers Cogentic produced are published in the Google Research repository at
<https://github.com/google-research/google-research/tree/master/cogentic_research_papers>
(Apache-2.0 unless a subdirectory says otherwise). NEXUS reimplements the design
from the paper (directions, rounds, prove/verify consensus, the verified ledger,
advisor notes). No code or paper text from that repository is copied here.
See [`docs/features/nexus-cogentic.md`](docs/features/nexus-cogentic.md).

### Sandbox design: OpenAI Codex and OpenCode

The process isolation of NEXUS (`crates/nexus-runtime/src/isolation.rs`,
`sandboxed_converter.rs`, `sandbox_windows.rs`) and the agent workflow used to
build it were informed by two open-source coding agents:

| Project | Licence | What informed NEXUS | Link |
|---|---|---|---|
| **OpenAI Codex** (`codex-rs`) | Apache-2.0, Copyright 2025 OpenAI | The Rust sandbox design: a separate helper per platform, `PR_SET_NO_NEW_PRIVS` plus a seccomp filter on Linux, a dedicated sandbox on Windows, deny-by-default policy, and the Codex agent workflow (plan, act in a sandbox, review); Codex task cards (changed files as a diff to keep or undo, checks before done) inspired Develop's Changes card (`DEV-19`, `claude-ui/src/lib/fileChanges.ts`). | <https://github.com/openai/codex> |
| **OpenCode** | MIT, Copyright (c) 2025 opencode | Terminal coding-agent workflow and tool permission model. | <https://github.com/anomalyco/opencode> (formerly `sst/opencode`) |

No Codex or OpenCode source code is copied into this repository (searched
2026-11-30). The sister project **P2P-AI** does include unchanged copies of the
Codex Windows sandbox runner and setup programs, with Codex's `LICENSE` and
`NOTICE` beside them (`P2P-AI-Nodes/winbox-codex/vendor/codex/`, tag
`rust-v0.172.0`).

### Develop tab and NEXUS CLI plan (designs followed, 2026-12-05)

The Develop tab of NEXUS Desktop (`claude-rust/core/src/develop.rs`, `claude-ui/src/views/Develop.tsx`) and the
terminal CLI plan (`docs/roadmap/DEVELOP-TAB-AND-NEXUS-CLI-PLAN.md`) follow the layout or workflow of these
projects. Only ideas were taken; no source code was copied (checked 2026-12-05).

| Project | Licence (as stated by the source, 2026-12-05) | What informed NEXUS | Link |
|---|---|---|---|
| **Claude desktop** (Projects, sidebar, artifacts) and **Claude Code** (Anthropic) | Proprietary | The Develop tab layout: sidebar with New chat, Starred, projects above Recents, Archived; mode switcher at the top; project page with instructions, knowledge (folders and links) and chats; artifacts pane beside the chat; the "context shrank" notice; (2026-12-06) the warm dark colour scheme, several side panes at once, response styles, extended thinking display, attachments, slash commands, keyboard shortcuts, and Claude Code's permission modes including *bypass permissions* (ours is time-limited and still refuses shells). (2026-12-06, DEV-25..28) the connectors menu, "Add from GitHub", web search and Research with citations, and share; ours uses the person's own services and saves a file instead of a cloud link. Ideas and look only; no code or assets copied. Also the terminal agent `nexus` (CLI-2, 2026-12-07): ask / auto-edit / plan permission modes and `@file` mentions | <https://claude.ai/>, <https://claude.com/docs/cowork/guide/projects>, <https://claude.com/claude-code> |
| **SearXNG** (AGPL-3.0 project) and **Brave Search API** (Brave Software) | Service APIs | Develop web search calls a SearXNG instance's documented JSON search (`/search?format=json`) or the Brave Web Search API the person configures; no code from either is included | <https://docs.searxng.org/dev/search_api.html>, <https://api-dashboard.search.brave.com/app/documentation/web-search/get-started> |
| **GitHub REST API** (GitHub) | Service API | Develop reads repositories through the documented `repos`, `git/trees` and `contents` endpoints | <https://docs.github.com/en/rest/repos/contents> |
| **Google Antigravity** (already listed above) | Proprietary | Agent manager view of orchestrators with their subagents, reused for the Agents & swarm sub-tab | <https://antigravity.google/> |
| **FocusQueue** (haelyra) | No licence stated on the repository page | "Today's focus" (first five tasks) and one ordered queue for Plan · Todos | <https://github.com/haelyra/FocusQueue> |
| **Hermes Agent Kanban** (Nous Research) | Hermes Agent is MIT | Model-driven board: item states (triage, todo, ready, running, blocked, review, done) and board tools a model calls, mirrored by `develop_read` / `develop_act` | <https://hermes-agent.nousresearch.com/docs/user-guide/features/kanban> |
| **ChatGPT** (OpenAI) | Proprietary | Edit and resend a sent message | <https://chatgpt.com/> |
| **Google AI Studio** (Google) | Proprietary | Run settings in the composer; compare mode (`DEV-17`, `claude-ui/src/lib/compare.ts`: same prompt to two models side by side, keep one) | <https://aistudio.google.com/>, <https://developers.googleblog.com/en/compare-mode-in-google-ai-studio/> |
| **Grok** (xAI) | Proprietary | Think and DeepSearch toggles, planned as Think / Research for `DEV-18` | <https://grok.com/> |
| **OpenClaw** (OpenClaw Foundation) | MIT | Reaching an assistant from chat channels, planned for `DEV-20` | <https://openclaw.ai/>, <https://github.com/openclaw/openclaw> |
| **Kimi Code CLI** (Moonshot AI) | MIT | Terminal coding agent: `nexus` (CLI-2, 2026-12-07) follows its read / edit / search / run-with-feedback loop; CLI-3..CLI-8 planned | <https://github.com/MoonshotAI/kimi-code> |
| **GitHub Actions** workflow syntax | GitHub docs | `run:` steps imported as local checks | <https://docs.github.com/actions/writing-workflows/workflow-syntax-for-github-actions> |
| **Model Context Protocol** (already listed below) | MIT / Apache-2.0 | `nexus-develop mcp` speaks protocol revision 2025-06-18 | <https://modelcontextprotocol.io/specification/2025-06-18> |
| **Claude connectors** (Anthropic) | Proprietary | The list of Claude's default connectors offered first in Browse connectors; ideas only | <https://claude.com/connectors> |
| **MCP Registry** (Model Context Protocol) | MIT / Apache-2.0 | Vendors' own remote MCP server addresses for Browse connectors; Connections speak streamable HTTP and the MCP authorization spec (OAuth 2.1) | <https://registry.modelcontextprotocol.io/>, <https://modelcontextprotocol.io/specification/2025-06-18/basic/authorization> |
| **models.dev** (OpenCode) | MIT, (c) 2025 models.dev | Provider names, base URLs and key names for Browse providers. The data itself is in this repository: `scripts/gen-provider-catalog.py` wrote it into `claude-ui/src/lib/providerCatalog.ts` | <https://models.dev/> |
| **LM Studio, AnythingLLM, Google Antigravity** | Proprietary / MIT (AnythingLLM) | Which local servers and connectors to offer (their documented provider lists and MCP examples); ideas only | <https://lmstudio.ai/docs/integrations/mcp-remote/popular>, <https://docs.anythingllm.com/setup/llm-configuration/overview>, <https://antigravity.google/docs/mcp> |
| **GitLab REST API, Gitea / Forgejo REST API** | Service APIs | Develop reads repositories through their documented project, tree and file routes | <https://docs.gitlab.com/api/repositories/>, <https://forgejo.org/docs/latest/user/api-usage/> |
| **MCP reference servers** (Model Context Protocol) | MIT / Apache-2.0 (licence transition) | Local connector presets: server-filesystem, -memory, -sequential-thinking, -everything (npm), mcp-server-fetch, -git, -time (PyPI); started by the person, not bundled | <https://github.com/modelcontextprotocol/servers> |
| **Playwright MCP** (Microsoft), **Context7** (Upstash) | Apache-2.0, MIT | Local connector presets; not bundled | <https://github.com/microsoft/playwright-mcp>, <https://github.com/upstash/context7> |
| **bubblewrap** (containers project) | LGPL-2.0-or-later | Sandbox for local connectors on Linux, used from the system when installed; not bundled | <https://github.com/containers/bubblewrap> |
| **9router** (decolua) | MIT | Which providers Browse providers features first (its API-key provider list) | <https://github.com/decolua/9router> |

### Easy-to-use interfaces (ideas for the NEXUS Desktop screens, 2026-12-26)

The plan (`docs/roadmap/EASY-USE-INTERFACE-PLAN.md`, section 2) names what was studied: Justin Hartman's
[ui-ux-design-library](https://github.com/justinhartman/ui-ux-design-library), the W3C ARIA Authoring Practices, Nielsen Norman
Group, ComfyUI App Mode, goose recipes, LM Studio, AnythingLLM, OpenCode, Antigravity and Canva. Ideas only: no code, text or
pictures from them are included.

### Omasheet (ideas for `.nxs` sheets, 2026-12-21)

[librasteve/omasheet](https://github.com/librasteve/omasheet) by Stephen Roe (MIT), a plain-text spreadsheet
with SI units, exact arithmetic and typed columns. Its concepts (sheets of named typed columns with one formula
per column, dimension-checked units, exact numbers, propagated uncertainty, all errors at once with `help:` lines,
live Markdown reports, an agent check loop) shaped `crates/nexus-sheet` and the OMS plan
(`docs/roadmap/OMASHEET-CONCEPTS-PLAN.md`). No omasheet code is included; syntax and implementation are our own.

### Repomix (idea for `nexus pack`, 2026-12-12)

`nexus pack` (`claude-rust/core/src/pack.rs`, plan row `NTI-5`) follows the idea of
[Repomix](https://github.com/yamadashy/repomix) by Kazuki Yamada and contributors (MIT): one AI-friendly file of a
repository with a file list, token counts, `.gitignore` handling, a `repomix.config.json` and a "compress" mode.
NEXUS reads the same config keys. Only the idea and the config key names were taken; no Repomix code was read into
or copied into NEXUS. Repomix 1.19.0 was run once, outside the product, as a comparison tool
(`scripts/research/nti5_pack_compare.py`).

### Basalt (study and planned port, 2026-12-12)

The `BSL` speed plan ([`docs/roadmap/BASALT-OPTIMIZATIONS-PLAN.md`](docs/roadmap/BASALT-OPTIMIZATIONS-PLAN.md)) studies
[Basalt](https://github.com/jesdga95/basalt), a local LLM inference engine by Jesús Gulfo and contributors (MIT,
checked at commit `2b9ba7f` on 2026-12-12), and the projects it builds on: [Strata](https://github.com/Niko1221/Strata)
(MIT), which Basalt forks, and the Apache-2.0 kernels it adapts from Infernix, NInfer and ingine-batch. Ideas planned for
NEXUS include its suffix-lookup drafter, cost-aware draft policy, CPU expert pool, expert tier policy, direct expert
reads, conversation store and screened head argmax. On 2026-12-13 three designs were reimplemented in Rust (no code
copied): the suffix drafter and draft policy (`crates/nexus-runtime/src/spec_suffix.rs`, BSL-1/2) and the epoch-tagged
job claims with spin-then-yield waits (`crates/nexus-runtime/src/spin_pool_epoch.rs`, BSL-5). Basalt's MIT text is in
`third_party/licenses/basalt-MIT.txt`, with a `NOTICE` entry and an `Attribution:` header line in each file. Upstream pin and what was taken: [`third_party/basalt.UPSTREAM.json`](third_party/basalt.UPSTREAM.json).

### Sheprd (ideas for the SHP plan, 2026-12-21)

[Sheprd](https://github.com/sheprd-labs/sheprd), a native workspace for running coding agents in parallel, by Fabien
Penso and contributors (Apache-2.0; parts adapted from Herdr, also Apache-2.0). Its public design documents informed
the SHP plan ([`docs/roadmap/SHEPRD-CONCEPTS-PLAN.md`](docs/roadmap/SHEPRD-CONCEPTS-PLAN.md)): agent path locks with
deadlock refusal, turn checkpoints as hidden Git refs, review notes, durable turns, task budgets, machine leases with
the person first, and the personal-fleet rows for nexus-p2p-network. Ideas only, written clean-room; no Sheprd code is
copied.

### LTX Desktop and Lightricks open source (ideas for the LTX plan, 2026-12-22)

[LTX Desktop](https://github.com/Lightricks/LTX-Desktop) and [LTX-2](https://github.com/Lightricks/LTX-2) by
Lightricks (code Apache-2.0). Their public documents informed the LTX plan
([`docs/roadmap/LTX-CONCEPTS-PLAN.md`](docs/roadmap/LTX-CONCEPTS-PLAN.md)): pricing a media job in latent cells, a
memory law fitted to measured cells, Cautious and Brave modes, a proof frontier per device, a time estimate corrected
per stage, one generation queue with a local lane and a provider lane, the phone remote with one-time pairing, and
their engineering habits (thin routes, generated API types, measured-cell reports). The media job planner
(`crates/nexus-runtime/src/media_plan.rs`) is written from those ideas for NEXUS's own engines; no LTX code is copied.
[Kintsugi](https://github.com/Lightricks/Kintsugi) by Lightricks (MIT) gave the idea behind
`scripts/mend_conflicts.py` (understand what each side changed, go back to the common version, apply both changes
again); it resolves Xcode project files, ours resolves the project logs, and no Kintsugi code is used.

For the comparison in row `LTX-E31` the reference pictures were made with [Sana and Sana-Sprint](https://github.com/NVlabs/Sana)
by NVIDIA, MIT and co-authors (weights Apache-2.0 by their model cards; the Gemma-2 text encoder in the same download by
Google under the Gemma Terms of Use), SD-Turbo by Stability AI (Stability AI Community Licence) and
[diffusers](https://github.com/huggingface/diffusers) by Hugging Face (Apache-2.0). No weights of theirs are in this
repository.

The native Sana-Sprint engine (`crates/nexus-runtime/src/image_diffusion_sana/`) is our own Rust code for the published
design: "SANA-Sprint: One-Step Diffusion with Continuous-Time Consistency Distillation" (arXiv:2503.09641) and "SANA"
(arXiv:2410.10629), with the 32x autoencoder of "Deep Compression Autoencoder" (arXiv:2410.10733). The
instruction in front of every prompt (`text.rs`) is the text of the Sana project, word for word, under Apache-2.0,
because the model was trained with it.
The LTX model weights are under Lightricks' own community licences, are never bundled or fetched by NEXUS, and stay
a person's own install; the plan lists each licence.

### FocusQueue and Kairos-IDE (ideas for the FQK plan, 2026-12-22)

[FocusQueue](https://github.com/haelyra/FocusQueue) and [Kairos-IDE](https://github.com/haelyra/Kairos-IDE) are both
published by the GitHub account haelyra. FocusQueue is a macOS task queue for coding agents. **It publishes no
licence**: there is no licence file and no licence line in its README at commit `721cbe3` (read 2026-12-22), so all
rights stay with its author and we take ideas only. Kairos-IDE is an agent workbench under **AGPL-3.0-only** (read
2026-12-22 at commit `70c2dd9`). Both informed the FQK plan
([`docs/roadmap/FOCUSQUEUE-KAIROS-CONCEPTS-PLAN.md`](docs/roadmap/FOCUSQUEUE-KAIROS-CONCEPTS-PLAN.md)).

From FocusQueue (beyond "Today's focus", credited above): one focus list across projects with a separate order file,
task search with field words, one plan per task kept outside the repository, a review receipt bound to one commit,
an archive-first finish, and its author's written UX lessons. From Kairos-IDE: a start block that fits a token
budget with a reserved part per scope and an honest "N more not shown" line, origin stamps and a quote check on
saved facts, one receipt per save attempt, honest agent status, and a benchmark with counters that must be zero.

Ideas only. We read their public documents and some source files. No code, prompts, word lists, schemas or test data
were copied, and nothing is bundled, linked or shipped. Two short section names in Develop ("Today's focus" and
"Rest of queue") and the focus size of five match FocusQueue and are credited above. Kairos-IDE may be offered
later as an optional second IDE, only as a separate program that the person installs and NEXUS finds and opens
(plan section 4). Not affiliated with or endorsed by the author. Corrected on 2026-12-22 (plan row FQK-1): the
registry entry in `crates/nexus-runtime/src/ecosystem_interop_and_mesh.rs`, the site page
`site/content/learn/credits.page` and the FocusQueue rows of `docs/roadmap/universal-500k-wave2/E01.tsv` listed
FocusQueue as MIT or as a port. All three now say that no licence is published and only ideas were used.

Code derived from Kairos-IDE is never part of this repository. On 2026-12-22 the owner decided that such code goes only
into a separate, unofficial AGPL-3.0 fork, `https://github.com/Shatoshinakamoto/Kairos-IDE` (plan section 4.6).

## 3. Algorithms reimplemented from other code

| Upstream | Licence | What NEXUS reimplements | Files |
|---|---|---|---|
| **ggml / llama.cpp** (`ggml-org/llama.cpp`) | MIT, Copyright (c) 2023-2026 The ggml authors | GGML tensor type ids and block layouts; the block dequantizers (`dequantize_row_*`, incl. k-quants, IQ4, MXFP4, `TQ1_0`/`TQ2_0`) and the `TQ1_0`/`TQ2_0` reference quantizers; GGUF metadata keys and architecture conventions (for example the Gemma 3 local/global pattern and pre-tokenizer splits). | `crates/nexus-ollama/src/quant.rs`, `ggml_ternary_bridge.rs`, `arch.rs`; `crates/nexus-detect/src/gguf.rs`; `crates/nexus-runtime/src/tokenizer.rs`; `crates/nexus-weightpack/src/layout.rs` and the block field tables in `crates/nexus-weightpack/src/lib.rs` (type ids and block layouts only) |
| **9router** (`decolua/9router` v0.5.128) | MIT, Copyright (c) 2024-2026 decolua and contributors | Routing behaviour (combos, fallback, round robin with sticky limit, smart switch policies and threshold, fusion with a judge), Anthropic/OpenAI/Ollama format translation, written in Rust from reading the JavaScript, not copied; the provider list behind `registry/router9-providers.json` (ids, base URLs, formats). | `crates/nexus-router9/`, `registry/router9-providers.json`, `claude-ui/src/views/Router9.tsx` (tab layout ideas) |
| **Winnowing** (Saul Schleimer, Daniel S. Wilkerson, Alex Aiken, "Winnowing: Local Algorithms for Document Fingerprinting", SIGMOD 2003; the method behind Stanford MOSS) | Published algorithm (paper); no code used | k-gram hashing with robust winnowing (minimum per window, rightmost on ties) to find copied code for credits, written from the paper. | `claude-rust/core/src/credit_match.rs` |
| **ryg_rans** (Fabian Giesen, `rygorous/ryg_rans`) after Jarek Duda's ANS paper (arXiv:1311.2540) | CC0 1.0 public-domain waiver (verified in the repository LICENSE 2026-12-06) | The 32-bit-state rANS coder with 16-bit renormalization and interleaved states, written from the published description, not copied. | `crates/nexus-weightpack/src/rans.rs` |

These were written in Rust from the upstream reference implementations and
specifications, so the MIT notice is kept in [`NOTICE`](NOTICE) and the full text
in [`third_party/licenses/llama.cpp-ggml-MIT.txt`](third_party/licenses/llama.cpp-ggml-MIT.txt) (9router: [`third_party/licenses/9router-MIT.txt`](third_party/licenses/9router-MIT.txt)).

## 4. Formats, runtimes and ecosystems NEXUS works with

NEXUS reads, converts or talks to these. Unless a row says "dependency", no code
from the project is included; NEXUS reads its files or calls its program.

| Project | Licence (upstream) | Role in NEXUS | Link |
|---|---|---|---|
| GGUF / ggml / llama.cpp | MIT | Model file format read and written; reference runtime for comparisons | <https://github.com/ggml-org/llama.cpp> |
| whisper.cpp | MIT | Speech-to-text worker whose `POST /inference` dialect the isolated speech backend speaks | <https://github.com/ggml-org/whisper.cpp> |
| OpenAI Whisper | MIT | Speech-recognition model family run natively through Candle (`speech_asr_candle.rs`) | <https://github.com/openai/whisper> |
| VITS (Kim, Kong and Son, 2021; `kakao-enterprise/vits-ljs` weights) | MIT | Text-to-speech model run natively through Candle (`ogec_vits.rs`, OGEC-6c); the architecture follows the Hugging Face `transformers` port; weights user-installed, never bundled | <https://github.com/jaywalnut310/vits>, <https://huggingface.co/kakao-enterprise/vits-ljs> |
| CMU Pronouncing Dictionary | BSD-2-Clause, Copyright (C) 1993-2015 Carnegie Mellon University | Word pronunciations read by `ogec_g2p.rs` (OGEC-6c); installed next to the VITS model with its licence file, never bundled | <https://github.com/cmusphinx/cmudict> |
| Ollama | MIT | Model store and API read by `nexus-ollama` | <https://github.com/ollama/ollama> |
| LM Studio | `lms` CLI is MIT; the app has its own terms | Model folders discovered and read | <https://lmstudio.ai/> |
| safetensors | Apache-2.0 | Tensor file format; dependency | <https://github.com/huggingface/safetensors> |
| Hugging Face Candle | MIT OR Apache-2.0 | Dependency (`candle-core`, `candle-nn`, `candle-transformers`) | <https://github.com/huggingface/candle> |
| Hugging Face Tokenizers | Apache-2.0 | Dependency (`tokenizers`) | <https://github.com/huggingface/tokenizers> |
| PyTorch | BSD-3-Clause style | Checkpoint format converted inside the sandboxed converter | <https://github.com/pytorch/pytorch> |
| ONNX | Apache-2.0 | Model format read (for example Piper voices) | <https://github.com/onnx/onnx> |
| Piper | Original `rhasspy/piper` MIT; its successor `OHF-Voice/piper1-gpl` is GPL-3.0 | Text-to-speech voices; an external program, so its licence is the one of the build you install | <https://github.com/rhasspy/piper> |
| BitNet b1.58 | MIT (Microsoft) | Ternary model family whose GGUF files the ternary bridge reads | <https://github.com/microsoft/BitNet> |
| Model Context Protocol | MIT, moving to Apache-2.0 for new contributions | Tool protocol of the MCP gateway; `@modelcontextprotocol/sdk` dependency | <https://modelcontextprotocol.io/> |
| Tauri | Apache-2.0 OR MIT | Desktop shell (`claude-rust`) | <https://github.com/tauri-apps/tauri> |
| Electron | MIT | Desktop shell of the retired variant (`deprecated/desktop-electron`) | <https://github.com/electron/electron> |
| C2PA | Specification by the C2PA | Content-credential profile used in generation records | <https://c2pa.org/> |
| **P2P-AI** (sister project) | Apache-2.0, Copyright 2026 Johnathan Edward Brown | The P2P-AI profile (`crates/nexus-p2p-profile`) speaks its node, advert, join-file and `P2PG` plan formats. Test data copied unchanged: `crates/nexus-p2p-profile/tests/vectors/p2p-ai-advert-fields.json`, a subset of `decentralized/protocol/vectors/vectors.json` (main `e655253f`, 2026-12-01), the signed `offers` and `tls_pin_sha256` vectors | <https://github.com/Shatoshinakamoto/nexus-p2p-network> |

Model weights are licensed by their publishers and are not part of this
project. NEXUS records each model's declared licence (see
[`docs/files/unx-license-flag-table.md`](docs/files/unx-license-flag-table.md)).

## 5. Software dependencies

All Rust and npm dependencies and their licences are listed in `Cargo.lock`,
`package-lock.json` and the SBOM. List them with:

```sh
cargo metadata --format-version 1 | jq -r '.packages[] | "\(.name) \(.version) \(.license)"' | sort -u
npm ls --all --json
```

---

Missed someone? Open an issue or a pull request against this file. Credits are
added, never removed, except to correct a mistake.

### anydoc and pdf-inspector (document conversion dependency, 2026-12-12)

[anydoc](https://github.com/firecrawl/anydoc) and [pdf-inspector](https://github.com/firecrawl/pdf-inspector) by
Firecrawl (both MIT) convert office files, e-books and PDF text layers to Markdown inside NEXUS's isolated
`nexus-docconv` helper (`NTI-45`, [`docs/features/document-conversion.md`](docs/features/document-conversion.md)).
They are crates.io dependencies (exact pin `anydoc =0.2.5`, feature `docconv`), not copied code. pdf-inspector uses
[lopdf](https://github.com/J-F-Liu/lopdf) (MIT) for PDF objects. Microsoft's
[MarkItDown](https://github.com/microsoft/markitdown) (MIT) was the idea and the comparison baseline; none of its
code is used.

### fast-anything (vendored upstream fork, 2026-12-12)

[fast-anything](https://github.com/EL4CTEO/fast-anything) by EL4CTEO (MIT OR Apache-2.0) is included as a pinned,
unmodified fork in `third_party/fast-anything/` (only its `Cargo.lock` carries a recorded security bump). NEXUS adds
`nexus fast` and lets the local NEXUS model act as its porting agent; see
[`docs/features/fast-anything.md`](docs/features/fast-anything.md). Licence texts:
[`third_party/licenses/fast-anything-MIT.txt`](third_party/licenses/fast-anything-MIT.txt),
[`third_party/licenses/fast-anything-Apache-2.0.txt`](third_party/licenses/fast-anything-Apache-2.0.txt).

### agency-agents (pinned agent roster, imported as data, 2026-12-12)

[agency-agents](https://github.com/msitarzewski/agency-agents) by AgentLand Contributors (MIT) is included as a
pinned copy of its agent files (`third_party/agency-agents/`: the division folders, `divisions.json` and `LICENSE`,
unmodified, commit `dca2ec4`), plus its playbook text (`strategy/` runbooks, phase playbooks, handoff templates and
activation prompts, `examples/`), read by the runbook team templates (`nexus team`, NTI-55). NEXUS imports the files as text into role categories (`nexus-catdb roles`); none of
upstream's code is copied or run. See [`docs/features/agent-roster.md`](docs/features/agent-roster.md). Licence text:
[`third_party/licenses/agency-agents-MIT.txt`](third_party/licenses/agency-agents-MIT.txt).

### planning-with-files and Agent Skills (ideas and formats, 2026-12-12)

`nexus --plan-files` (NTI-49) follows the planning-with-files pattern (keep a plan, progress and findings file on disk
so an agent picks up after a context reset); idea only, no code used. `nexus-catdb skills import` (NTI-26) reads the
Agent Skills `SKILL.md` format (Anthropic, open format); skill collections are read where the person keeps them and
are not vendored.

### ARTEX (safety-pattern inspiration; arm's-length runtime dependency, 2026-12-08)

NEXUS's run-level **agent guardrail** (`crates/nexus-proxy/src/mcp_nx/guardrail.rs`:
deny-by-default scope, argv-prefix rules, per-run turn/token/side-effect budgets, a
per-target noise governor, an approval threshold and a hash-chained audit trail)
independently reimplements the *defensive safety pattern* of ARTEX's "autonomy with
brakes". NEXUS's opt-in **ARTEX adapter** (`crates/nexus-proxy/src/artex.rs`) lets a
developer drive their **own, separately installed** ARTEX instance over ARTEX's HTTP
API at arm's length. **No ARTEX source code is copied or linked into NEXUS** (ARTEX is
AGPL-3.0; it is a developer-supplied, developer-run program, communicated with as a
separate work — mere aggregation — so NEXUS keeps its own licence). ARTEX is never
included in the P2P-AI network. See
[`docs/roadmap/ARTEX-INTEGRATION-PLAN.md`](docs/roadmap/ARTEX-INTEGRATION-PLAN.md).

| Project | Licence (as stated by the source, 2026-12-08) | What informed NEXUS | Link |
|---|---|---|---|
| **ARTEX** (autonomous pentesting console) | AGPL-3.0 | The *pattern* only, reimplemented clean-room from observed behaviour — the `mcp_nx` modules below copy or translate **no** ARTEX source (they were written 2026-12-08 before any ARTEX source was consulted): (a) the run-scoped safety envelope — scope/deny gates, approval gates, token/turn/budget caps, a target-noise governor, prompt-injection framing on tool output, evidence/audit trail — in `mcp_nx::guardrail`; (b) the gated engagement orchestration (plan → intent → worker → findings, human approval on every offensive action, dry-run executor only) in `mcp_nx::engagement`. The `artex` module treats a developer-run ARTEX as an external program over its HTTP API and can download/verify the developer's own pinned release; no ARTEX code is included in NEXUS. ARTEX is also tracked as an **isolated AGPL-3.0 dependency** (pin + LICENSE hash + boundary in `third_party/artex.UPSTREAM.json`, licence text `third_party/licenses/artex-AGPL-3.0.txt`, checker `scripts/upstream/artex_upstream.py`, `ARX-11`); still nothing vendored, linked or compiled — see `docs/features/artex-isolated-agpl.md`. | <https://github.com/baarai/artex>, <https://github.com/RuoJi6/ARTEX>, <https://github.com/jiwoochris/artex-global>, <https://artex.lol/> |

### Mirage vision model (Cactus Compute; native reimplementation + arm's-length official engine, 2026-12-08)

NEXUS runs the **Mirage** vision model (object detection + OCR in one pass) two ways
([`docs/features/mirage-vision.md`](docs/features/mirage-vision.md)): its own clean Rust implementation
(`crates/nexus-runtime/src/vision_mirage*.rs`), written from the architecture maths that Cactus Compute published, and
an optional adapter that drives Cactus's **own, separately installed** engine (`cactus-compute` on PyPI) as an
external program. No Cactus source code is copied, translated or linked into NEXUS. The weights are not stored in the
repository; operators download them under Apache-2.0, and every result names the engine and the licence. Licence note:
[`third_party/licenses/cactus-mirage-Apache-2.0.txt`](third_party/licenses/cactus-mirage-Apache-2.0.txt).

| Project | Licence (as stated by the source, 2026-12-08) | What NEXUS uses | Link |
|---|---|---|---|
| **Mirage** (Cactus Compute; Ndubuaku, Mosoyan, Mroz, Sandhu, Lee, Kumar, Shemet) | Apache-2.0 | The published architecture (HConvGLU Walsh-band layers, gated level memory, single-pass detector, windowed CTC reader) and the CQ 2-bit weight scheme, reimplemented natively; the public weights, used unchanged; the official engine, run at arm's length. | <https://huggingface.co/Cactus-Compute/mirage>, <https://github.com/cactus-compute/cactus>, <https://cactuscompute.com/blog/mirage> |

### LiteLLM, OmniRoute and FreeLLMAPI (model routers read for ideas, 2026-12-12)

NEXUS compared its own router (`crates/nexus-router9`, a port of 9router) with these three before it chose what to
build next. The comparison names the commits that were read:
[`docs/research/nti-items/11-router-feature-diff.md`](docs/research/nti-items/11-router-feature-diff.md). No code of
the three is copied, bundled or linked, and none of them is started or contacted by NEXUS.

| Project | Licence (as recorded in this repository) | What NEXUS took | Link |
|---|---|---|---|
| **LiteLLM** (Berri AI) | MIT, Copyright (c) 2023 Berri AI. The folder `litellm/enterprise/` has its own proprietary licence and is not used | The idea that a provider which answers "too many requests" goes to the end of the list until its waiting time is over. `crates/nexus-router9/src/litellm_catalog.rs` can also read LiteLLM's public price file format; no program of NEXUS calls it yet, and the price file itself is not included. Reference record: [`third_party/litellm.UPSTREAM.json`](third_party/litellm.UPSTREAM.json) | <https://github.com/BerriAI/litellm> |
| **OmniRoute** (`cheaper-inference/omniroute`) | MIT | The same waiting-time idea. NEXUS Desktop has a page with a plan to compare OmniRoute with its own router; nothing has been measured, and OmniRoute is not connected | <https://github.com/cheaper-inference/omniroute> |
| **FreeLLMAPI** (`tashfeenahmed/freellmapi`) | MIT | The same waiting-time idea. The comparison also showed that FreeLLMAPI offers the OpenAI Responses API and our router did not; NEXUS then wrote its own (`crates/nexus-router9/src/responses.rs`) | <https://github.com/tashfeenahmed/freellmapi> |

### Decepticon and OpenSandbox (security testing and sandboxes, 2026-12-17 and 2026-12-26)

| Project | Licence (as recorded in this repository) | What NEXUS took | Link |
|---|---|---|---|
| **Decepticon** (`BitterSecurity/Decepticon`) | Apache-2.0 | Two things. `crates/nexus-proxy/src/decepticon.rs` can talk to a Decepticon that the person installed and runs; it is off until the person switches it on and confirms the permission to test. `crates/nexus-proxy/src/mcp_nx/decepticon.rs` follows its pattern of specialist helpers that start only when a step needs them; it is written anew. No Decepticon code is copied or linked. Reference record: [`third_party/decepticon.UPSTREAM.json`](third_party/decepticon.UPSTREAM.json) | <https://github.com/BitterSecurity/Decepticon> |
| **OpenSandbox** (`opensandbox-group/OpenSandbox`) | Apache-2.0 | Only a reference so far: [`third_party/opensandbox.UPSTREAM.json`](third_party/opensandbox.UPSTREAM.json) records the version that was looked at, for its idea of one interface over several kinds of sandbox. No code is copied, and no program of NEXUS uses or starts it | <https://github.com/opensandbox-group/OpenSandbox> |

### 2026-12-31 Research Wave & `BloodV2` Additions (ideas/descriptors only; no GPL/AGPL code copied)

Full 32-video & repository attribution table: [`Nexus-Mono-Repo/CREDITS.md`](https://github.com/Shatoshinakamoto/Nexus-Mono-Repo/blob/main/CREDITS.md).

| Project / Paper | Licence (checked 2026-12-31) | How It Informed NEXUS Engine | Link |
|---|---|---|---|
| **OpenLife** (`arXiv:2606.31046`) | CC BY 4.0 | Adaptive wakes, anti-slop caps, CAPTCHA pause, unsolicited-token quarantine, quote-only escrow (`openlife_policy.rs`) | <https://arxiv.org/abs/2606.31046> |
| **StrideKV** (`iPPLab/StrideKV`, `arXiv:2612.35527`) | Apache-2.0 (incl. MIT/BSD-3 notices) | Uniform `s=2` batch-sync periodic KV refresh (`kv_tier_accounting.rs`) | <https://github.com/iPPLab/StrideKV> |
| **HorizonKV** (`ashhart/HKV`, `issues/1`) | MIT | Honest 4-bucket memory accounting & NVMe KV tiering (`kv_tier_accounting.rs`) | <https://github.com/ashhart/HKV> |
| **Rattle** (`anthropics/rattle`) | Apache-2.0 (research preview) | `requires`/`ensures` leaf invariant contracts (`rattle_contract.rs`) | <https://github.com/anthropics/rattle> |
| **SmolSwarm** (`huggingface/smol-swarm`) | Apache-2.0 | Async shared message-board protocol (`smolswarm_board.rs`) | <https://github.com/huggingface/smol-swarm> |
| **Blood** (`anomalyco/blood`) / **BloodV2** / **FTLC** (`rysana-os/ftlc`) | MIT / MIT + runtime exc (FTLC trademark respected) | Opt-in fast inner-loop toolchains (`toolchain_catalog.rs`) & `BV2-IR v1` target metadata (`hw_tier_matrix.rs`) | <https://github.com/Shatoshinakamoto/BloodV2> |
| **Heretic** (`p-e-w/heretic`) | **AGPL-3.0-or-later** | **Opt-in arm's-length CLI subprocess descriptor ONLY** (`heretic_adapter.rs`, zero code copied/linked), coexisting with clean-room `direction_ablate.rs` | <https://github.com/p-e-w/heretic> |
| **Octopus OS** (`miuuyy/octopus-os`) | MIT | Rust agent-OS study track (offline local weights, power-aware sleep, epoch rollback) | <https://github.com/miuuyy/octopus-os> |
| **LittleBit / LittleBit-2** (`arXiv:2506.13771`, `2603.00042`) | Non-commercial research code | Published math ideas only (no code copied) | <https://arxiv.org/abs/2603.00042> |
| **Cohere Transcribe 2.0 Nano** & **Kanti Tiny** | Apache-2.0 (`kanti-tts` requires `CMUDICT-LICENSE` + `NOTICE`) | Opt-in light STT/TTS descriptors (`media_pack_descriptors.rs`, zero silent download) | <https://github.com/kantiai/kanti-tts> |
| **Dory 2.0** (`arXiv:2610.12582`), **Magnitude**, **Smith Chart**, **EHT/VLBI**, **20-PU** | Various / classical science | Homogeneous `k`-pool isolation, NVMe MoE tiering, Möbius `Γ`, Black-Hole Whitepaper (`hw_tier_matrix.rs`, `umfs_v1.rs`) | <https://research.nvidia.com/labs/nemotron/dory2.0/> |
