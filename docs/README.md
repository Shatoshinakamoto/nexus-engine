# NEXUS Engine Documentation Index (`docs/README.md`)

Welcome to the living documentation and security compliance suite for **NEXUS Engine (`nexus-engine`)**, maintained in strict accordance with [`CLAUDE.md`](../CLAUDE.md) §5 (NIST SP 800-218 SSDF, NIST SP 800-53 Rev. 5, DISA Application Security & Development STIG, OWASP ASVS L2, FIPS 140-3, and MITRE CWE Top 25).

---

## 0. End-User Guides (Start Here)

| Document | One-Line Description |
|---|---|
| [`docs/features/public-website.md`](./features/public-website.md) | The public website (`site/`): sections, generators, live panels, real-stack example apps, security controls, dependencies. Commands: [`commands/site-tools.md`](./commands/site-tools.md) (build, check, serve, vendor, capture). Publication rules: [`files/site-publication-rules.md`](./files/site-publication-rules.md). |
| [`docs/user-guide/getting-started.md`](./user-guide/getting-started.md) | Step-by-step tutorial: install, build, run the proxy (mock + real Ollama), and basic usage. |
| [`docs/user-guide/using-with-clients.md`](./user-guide/using-with-clients.md) | How to connect Continue.dev, Open WebUI, curl, and Python clients to NEXUS. |
| [`docs/user-guide/deployment-and-security.md`](./user-guide/deployment-and-security.md) | Local Docker deployment, mock versus real Ollama, persisted state, backups, and network security boundaries. |
| [`docs/track2/README.md`](./track2/README.md) | Track 2 end-to-end pipeline with a runnable five-minute walkthrough. |
| [`docs/track2/weight-compiler.md`](./track2/weight-compiler.md) | Weight compiler CLI, manifest schema, calibration metrics, and failure modes. |
| [`docs/track2/universal-model-design.md`](./track2/universal-model-design.md) | Proposed safetensors-compatible mixed-precision package, semantic graph and bounded sparse execution roadmap. |
| [`docs/reports/20261201-rubiks-cube-benchmarks.md`](./reports/20261201-rubiks-cube-benchmarks.md) | Rubik's Cube runtime benchmarks: served path at 1/4/8/12 sessions, injection and undo latency, KV fragmentation, slice counts (cloud and PC). |
| [`docs/reports/20261121-050658-validation-followup.md`](./reports/20261121-050658-validation-followup.md) | Latest completed Windows bundle: model failures, comparison with the previous run, GPU evidence and conversion reproducibility. |
| [`docs/reports/20261120-full-log-gpu-format-review.md`](./reports/20261120-full-log-gpu-format-review.md) | Consolidated nine-bundle failure history, source risks, per-model GPU/hybrid status, benchmarks and format readiness. |
| [`docs/reports/20261120-remediation-brainstorm-and-build-plan.md`](./reports/20261120-remediation-brainstorm-and-build-plan.md) | Proposed prioritized fixes, GPU and format architecture options, acceptance tests and additional research ideas. |
| [`docs/reports/20261120-validation-audit.md`](./reports/20261120-validation-audit.md) | Evidence-based gate-by-gate and per-model validation, GPU, format and issue audit. |
| [`docs/reports/20261120-deep-source-followup.md`](./reports/20261120-deep-source-followup.md) | Additional source-level security, compatibility, reliability and benchmark findings. |
| [`docs/reports/20261120-tool-path-evidence-addendum.md`](./reports/20261120-tool-path-evidence-addendum.md) | Live versus virtual/mock tool controls, cache and artifact risks, and conversion/test evidence. |
| [`docs/reports/20261120-comprehensive-remediation-plan.md`](./reports/20261120-comprehensive-remediation-plan.md) | Consolidated priorities, new calculator/schema/graph findings, per-model GPU status and long-context estimates. |
| [`docs/reports/20261120-gpu-timing-source-addendum.md`](./reports/20261120-gpu-timing-source-addendum.md) | Full-Q8 tensor binding limits, diagnostic-versus-inference distinctions and precise timing boundaries. |
| [`docs/track2/agent-capability-roadmap.md`](./track2/agent-capability-roadmap.md) | Proposed secure tools, workspaces, knowledge stores, model formats and benchmark program. |
| [`docs/track2/nexus-evidence-mode.md`](./track2/nexus-evidence-mode.md) | Proposed fourth experimental package mode: models, evidence programs, integrated tools, multimodal adapters and governed learning/sharing. |
| [`docs/track2/nexus-evidence-research-frontier.md`](./track2/nexus-evidence-research-frontier.md) | Ten additional research bets, overlooked risks and a falsifiable offline prototype plan. |
| [`docs/track2/nexus-brain-desktop-continuous-learning.md`](./track2/nexus-brain-desktop-continuous-learning.md) | Brain-inspired Nexus proposal, optional desktop/RDP control and user-governed background learning. |
| [`docs/track2/nexus-native-model-research.md`](./track2/nexus-native-model-research.md) | Model-native capability research, host boundaries, training experiments and evaluation. |
| [`docs/track2/nexus-native-frontier-architecture.md`](./track2/nexus-native-frontier-architecture.md) | Nexus Pulse streaming/state hypothesis, thirteen further model research bets and controlled experiments. |
| [`docs/track2/nexus-anti-degradation-and-repair.md`](./track2/nexus-anti-degradation-and-repair.md) | Proposed duplicate/feedback-loop defenses, failure memory, controlled repair and model-retention experiments. |
| [`docs/track2/nexus-relational-reasoning-frontier.md`](./track2/nexus-relational-reasoning-frontier.md) | Model-native entity, relation and temporal reasoning research with a controlled baseline comparison. |
| [`docs/track2/nexus-intent-to-outcome-frontier.md`](./track2/nexus-intent-to-outcome-frontier.md) | Proposed task contracts, model-native requirement tracking and honest outcome verification. |
| [`docs/track2/fourth-mode-and-nextgen-format-brainstorm.md`](./track2/fourth-mode-and-nextgen-format-brainstorm.md) | Fourth Model Mode & Next-Gen Container architecture brainstorm: `SafeTensors-NX` maintained fork vs. `.nxm` v2 8-segment cognitive container and model capabilities beyond text generation. |
| [`docs/track2/fourth-mode-500-plus-capabilities-encyclopedia.md`](./track2/fourth-mode-500-plus-capabilities-encyclopedia.md) | Master 16,860-capability encyclopedia (`CAP-001`..`CAP-16860` across 14 domains, including +1,000 per domain in Domains I–XIII and +2,000 in Domain XIV Developer APIs; plain-text mirror at [`fourth-mode-500-plus-capabilities-encyclopedia.txt`](./track2/fourth-mode-500-plus-capabilities-encyclopedia.txt)). |
| [`docs/track2/FOURTH-MODE-IMPLEMENTATION-CHECKLIST.md`](./track2/FOURTH-MODE-IMPLEMENTATION-CHECKLIST.md) | Persistent check-off (`[x]`) implementation matrix mapping all 16,860 capabilities (`CAP-001`..`CAP-16860`) across all 14 domains to their production Rust modules, endpoints, and verification tests. |
| [`docs/track2/fourth-mode-safeguards-architecture.md`](./track2/fourth-mode-safeguards-architecture.md) | Fourth Mode Configurable Domain Safeguards architecture: 12 toggleable domain safeguards (incl. Authorized Pentest Lab Mode + scope allow-lists) with plain-English summaries, descriptions & ON/OFF examples, 1 locked runtime core (`configurable: false`), 4 open-source presets, and `/v1/nexus/safeguards*` endpoints. |
| [`docs/track2/unified-nxm-format-consolidation-plan.md`](./track2/unified-nxm-format-consolidation-plan.md) | Engineering plan for merging Fourth Mode into the unified `.nxm` v2 / `.nexus` dual SafeTensors-NX + 1.58-bit ternary model format, conversion verification debugging, and Unified Models UI. |
| [`docs/architecture/p2p-ai-porting-and-orchestration-plan.md`](./architecture/p2p-ai-porting-and-orchestration-plan.md) | File-grounded plan for porting and bundling `Shatoshinakamoto/P2P-AI` (`p2p_desktop_core`, Go/5-lang nodes, Go gateway, C++20 `P2PG` sharding, `ollama-guard`, join files) into NEXUS Desktop Studio & Multi-User P2P Audit Sweeps. |
| [`docs/architecture/claude-desktop-redesign-plan.md`](./architecture/claude-desktop-redesign-plan.md) | Plan (four review passes) for the new, redesigned desktop apps in `claude-electron/` and `claude-rust/` with the shared UI in `claude-ui/`: architecture, bridge limits and error codes, stored data, process lifetime, views, first-run wizard, coexistence with the current apps, ported and new features, security and accessibility checklists, delivery plan. |
| [`docs/architecture/p2p-ai-universal-sandbox-and-flows.md`](./architecture/p2p-ai-universal-sandbox-and-flows.md) | Plan (2026-11-23): goals G1-G5 and tasks NX-P1..NX-P11 so NEXUS models work with P2P-AI's universal sandbox, per-OS copies (`linux.filesystem`, `windows.build`) and `P2P-AI.md` flow files (P2P-AI ADR-033, ADR-035). |
| [`docs/architecture/network-training-design.md`](./architecture/network-training-design.md) | Design and threat model (2026-11-30) for passive background training under growth caps, the signed data-only `.nxu` update format, robust local aggregation and the opt-in public network training mode over STUN / NAT traversal. |
| [`docs/architecture/chat-template-and-tool-call-rendering.md`](./architecture/chat-template-and-tool-call-rendering.md) | Decision record (`UNX-API-15`, 2026-11-26): the backend renders chat templates and parses tool calls by default (handshake-declared features), native components get fixed renderers or none (inert `UNX-RUN-13` scan, allowlisted tool scanner, no template engine in the workspace), and template text is untrusted input with a 1 MiB scan cap and a structural time limit; hostile-template containment tests on both arms, pinned by `scripts/verify-api15-decision.py`. |
| [`docs/track2/desktop-studio-nextgen-capabilities-brainstorm.md`](./track2/desktop-studio-nextgen-capabilities-brainstorm.md) | Next-Gen Desktop Studio & Electron display capabilities brainstorm: Sliced Execution / 1B-token Governor / Swarm / Growth / Heatmap / Safeguards controls, built-in Dual-Mode Wiki (`Simplified` + `In-Depth`), Interactive Tutorials, and embedded Developer API Explorer. |
| [`Brainstormed.md`](../Brainstormed.md) | Living research notebook for model efficiency, memory, specialist agents, tools, vision and continual improvement. |
| [`docs/RELEASE-VALIDATION.md`](./RELEASE-VALIDATION.md) | Ordered release runbook: validation → build → tiers → CI → container → close-out; includes the Windows 11 log bundle. |
| [`docs/release/signpath-application.md`](./release/signpath-application.md) | Draft SignPath Foundation application, the owner's checklist before applying (public repository, first release, references) and questions to ask SignPath. |
| [`docs/MCP-GATEWAY.md`](./MCP-GATEWAY.md) | Operator deployment guide for the authenticated MCP Gateway, policy configuration, and current verification boundary. |
| [`docs/roadmap/SWEEP-MODES-ROADMAP.md`](./roadmap/SWEEP-MODES-ROADMAP.md) | Sweep modes and selective retrieval roadmap/TODO (`SWP-*`): data-slice modes, three-level retrieval config, research and weight-slice items, benchmarks. |
| [`docs/research/selective-retrieval-plan.md`](./research/selective-retrieval-plan.md) | Cited forward plan for smarter selective retrieval: BM25, HyDE, ColBERT, Mamba, RAPTOR, Quest, Self-RAG, CALM, LayerSkip, MoE offloading; experiments EXP-SWP-01..06. |
| [`docs/roadmap/NEURO-SYNAPTIC-PLAN.md`](./roadmap/NEURO-SYNAPTIC-PLAN.md) | Nexus Neuro-Synaptic Runtime and `.nxn` container: what each mechanism means, applicability per model architecture (diffusers included) and per file format, where it would be implemented, corrected `.nxn` layout, decisions `NNS-D1`..`D4`, tasks `NNS-0`..`NNS-13`, first real measurement. |
| [`docs/roadmap/OMNIMODAL-GENERATIVE-CORTEX-PLAN.md`](./roadmap/OMNIMODAL-GENERATIVE-CORTEX-PLAN.md) | Omnimodal Generative Efferent Cortex (`OGEC-*`): each spec mechanism in engineering terms with published work, spec claims to measure (`OGEC-C*`), applicability per architecture and format, goals, decisions, tasks `OGEC-0`..`OGEC-14`, measured results. |
| [`docs/roadmap/NATIVE-RUNTIME-PLAN.md`](./roadmap/NATIVE-RUNTIME-PLAN.md) | Native NEXUS runtime: per-modality coverage audit and staged plan `NRT-1`..`NRT-8` (every capability proven by a native run on a real model). |
| [`docs/roadmap/RUBIKS-CUBE-RUNTIME-PLAN.md`](./roadmap/RUBIKS-CUBE-RUNTIME-PLAN.md) | Rubik's Cube runtime: audit of what exists, goals `RCR-G1`..`G7`, task list `RCR-1`..`RCR-15`, per-architecture and per-format plan (useful or not, what changes, where in the runtime). |
| [`docs/architecture/rubiks-cube-runtime/`](./architecture/rubiks-cube-runtime/) | Owner's specs: Rubik's Cube tensor-slicing runtime (01-03, short and long forms) and the Neuro-Synaptic runtime / `.nxn` container (planned by its own thread). |
| [`docs/roadmap/NXLLM-ROADMAP.md`](./roadmap/NXLLM-ROADMAP.md) | Unified conversion roadmap: shipped/scaffolded/research status, N1–N10 phases, including adaptive target-rate tuning and the persistent feasibility-research loop. |
| [`docs/roadmap/NETWORK-TRAINING-ROADMAP.md`](./roadmap/NETWORK-TRAINING-ROADMAP.md) | Passive and network training roadmap: tasks NT-00..NT-12 with acceptance tests and status. |
| [`docs/research/n10-feasibility-notebook.md`](./research/n10-feasibility-notebook.md) | Living N10 / M10 large-model feasibility notebook: dated roofline bounds, what works today vs. physical walls, negative results log, and falsifiable experiments. |
| [`deprecated/README.md`](../deprecated/README.md) | The deprecated desktop apps (old Studio, Electron shell and its Rust port), moved there on 2026-11-24: old path to new path table, what still uses them, and security notes. The default desktop app is NEXUS Desktop ([`docs/features/claude-desktop.md`](./features/claude-desktop.md)). |
| [`deprecated/desktop-shells-README.md`](../deprecated/desktop-shells-README.md) | Deprecated: overview of the Electron shell and its Tauri port (was `desktop/README.md`). |
| [Root README.md](../README.md) | Public project overview, architecture at a glance, and status table. |

### 0.1 Unified multi-modal `.nxm` plan

Plan dated 2026-11-23 for model formats, automatic tagging, and combined `.nxm` v2.1 containers across text, image, voice, and video models (`UNX-P0` specs and `UNX-P1`..`UNX-P9` implementation pages are indexed in sections 2 and 3 below).

| Document | One-Line Description |
|---|---|
| [`docs/roadmap/NATIVE-FORMAT-LOADING-PLAN.md`](./roadmap/NATIVE-FORMAT-LOADING-PLAN.md) | Native loading of other model formats (`NFL-1`..`NFL-8`, 2026-11-30): formats x architectures matrix, GGUF and safetensors type tables, goals and staged tasks. |
| [`docs/roadmap/MID-PROMPT-INJECTION-PLAN.md`](./roadmap/MID-PROMPT-INJECTION-PLAN.md) | Mid-prompt injection on every runtime (`MPI-0`..`MPI-12`, 2026-12-01): per-runtime matrix (native / adapted / not meaningful, where in code), decisions, security rules, coordination with the RCR, NNS, OGEC, NRT and NFL plans. |
| [`docs/roadmap/MID-PROMPT-EXTENSIONS-PLAN.md`](./roadmap/MID-PROMPT-EXTENSIONS-PLAN.md) | Next mid-prompt modes (`MPX-0`..`MPX-13`, 2026-12-02): context updates that keep the answer going, follow-ups queued until the answer ends, budget extension, boundary timing, think longer, tool results, branches; tradeoffs per variant and per layer. |
| [`docs/roadmap/PEER-SWARM-PLAN.md`](./roadmap/PEER-SWARM-PLAN.md) | Automatic peering and model slice swarms (`SWM-0`..`SWM-19`, 2026-12-01): NEXUS-owned STUN client/server, rendezvous and relays kept separate from P2P-AI, opt-in auto-join of model swarms, verified slice exchange, coverage of every runtime (native engines, direct loading, Rubik's Cube, NNSR and `.nxn`, OGEC, `.nxu` and swarmed sliced training), decisions and security rules. |
| [`docs/features/peer-swarm.md`](./features/peer-swarm.md) | Automatic peering and model slice swarms: what is built (`nexus-swarm` STUN codec, client, responder), how it is secure, usage, test evidence. |
| [`docs/files/nexus-stun-servers.md`](./files/nexus-stun-servers.md) | The default NEXUS STUN list: every entry, why, who asked, date; kept separate from P2P-AI's list. |
| [`docs/commands/nexus-stuns.md`](./commands/nexus-stuns.md) | `nexus-stuns`: NEXUS public STUN server, rendezvous directory and signed server list; rootless UBI micro image. |
| [`docs/commands/swarm.md`](./commands/swarm.md) | `nexus-runtime swarm status / consent / enable / disable / kill / set / trust / stun / identity`, plus the `/v1/nexus/swarm/*` routes. |
| [`docs/commands/ogec-sd-decode-check.md`](./commands/ogec-sd-decode-check.md) | `scripts/real/ogec_sd_decode_check.sh`: checks SD-Turbo gives the same PNG with candle's and NEXUS's banded VAE decode (`OGEC-1b`). |
| [`docs/configuration/swarm-json.md`](./configuration/swarm-json.md) | `swarm.json`: every peer swarm key, default, allowed values and security impact. |
| [`docs/roadmap/MASTER-UNIFIED-ROADMAP.md`](./roadmap/MASTER-UNIFIED-ROADMAP.md) | The single index of every planning, specification, ledger and reference document in the repository (all `294` non-`HistoryTest/` Markdown files plus itself, kept true by `scripts/master-roadmap-check.py`, which excludes throwaway Claude Code worktrees). |
| [`docs/roadmap/universal-nxm/README.md`](./roadmap/universal-nxm/README.md) | Start here: the plan on one page, the evidence labels, goals `UNX-G1`–`UNX-G11` and the eighteen owner decisions `UNX-D1`–`UNX-D18` (all answered by the owner on 2026-11-24). |
| [`docs/roadmap/universal-nxm/01-current-state-and-gaps.md`](./roadmap/universal-nxm/01-current-state-and-gaps.md) | What `.nexus` v1 and `.nxm` v2 do today as read from the code, the gaps (`UNX-GAP-01`–`UNX-GAP-18`) and the behaviours that must not break (`UNX-INV-01`–`UNX-INV-10`). |
| [`docs/roadmap/universal-nxm/02-model-format-landscape.md`](./roadmap/universal-nxm/02-model-format-landscape.md) | Model file formats (GGUF, safetensors, ONNX, Diffusers folders, pickle checkpoints and more), each with a safety class, a way to recognise it and a planned support tier. |
| [`docs/roadmap/universal-nxm/03-capability-and-tag-taxonomy.md`](./roadmap/universal-nxm/03-capability-and-tag-taxonomy.md) | Tag vocabulary: the 57 Hugging Face task ids plus modality, feature, role, architecture, format, governance and resource tags, with a trust level on every tag. |
| [`docs/roadmap/universal-nxm/04-automatic-detection-and-tagging.md`](./roadmap/universal-nxm/04-automatic-detection-and-tagging.md) | How a file gets its tags without being run: detection stages, signature tables, the Tag Record and accuracy targets. |
| [`docs/roadmap/universal-nxm/05-composite-nxm-container.md`](./roadmap/universal-nxm/05-composite-nxm-container.md) | How many model types live in one `.nxm` that grows and works out its tags again on every change, three container options and the backward-compatibility rules. |
| [`docs/roadmap/universal-nxm/06-ecosystem-software-catalog.md`](./roadmap/universal-nxm/06-ecosystem-software-catalog.md) | Plain-text reference catalog of Ollama, LM Studio, AnythingLLM, Open WebUI, ComfyUI, the Stable Diffusion web UIs and other engines, apps and libraries. |
| [`docs/roadmap/universal-nxm/07-nexus-parity-map.md`](./roadmap/universal-nxm/07-nexus-parity-map.md) | Feature-by-feature map (`PAR-A1`–`PAR-K7`) of what those tools do, what NEXUS has today, and what the backend (`BR-01`–`BR-44`) and the desktop app (`DR-01`–`DR-40`) need. |
| [`docs/roadmap/universal-nxm/08-security-and-supply-chain.md`](./roadmap/universal-nxm/08-security-and-supply-chain.md) | Threat model, the published advisories that shaped the design (checked live on 2026-11-23) and security rules `UNX-SR-01`–`UNX-SR-19`. |
| [`docs/roadmap/universal-nxm/09-roadmap-goals-and-tasks.md`](./roadmap/universal-nxm/09-roadmap-goals-and-tasks.md) | Goals with measures, non-goals, phases `UNX-P0`–`UNX-P9` with exit gates (P9 is model production, in scope since 2026-11-24), a backlog of 191 tasks, risks and the owner decisions in detail. |
| [`docs/roadmap/universal-nxm/09_UNX-CON-13.md`](./roadmap/universal-nxm/09_UNX-CON-13.md) | Compile a real text model into the native `.nxm` v2 segments with the `CompileNxm` CLI and the programmatic API, then verify the emitted container (acceptance check, compile report and atomic write). |
| [`docs/cross-project-index.md`](./cross-project-index.md) | How to resume any of the seven repositories under `../` (P2P-AI, P2P-AI-Private, P2P-AI-IDE, arena-nexus-engine, TandemForge, KernelPatch): each one's own index file, state, CLAUDE.md location, work-item ids and the gaps that were found. |
| [`docs/roadmap/universal-nxm/10-handoff-and-next-steps.md`](./roadmap/universal-nxm/10-handoff-and-next-steps.md) | Handoff for whoever continues the plan: state on 2026-11-24 (all eighteen decisions answered), where every page and record is, the rules for changing the plan, the checks to run, the ordered to-do from `UNX-P0` on, and how to get work merged. |
| [`docs/roadmap/universal-nxm/review/2026-11-24-independent-review.md`](./roadmap/universal-nxm/review/2026-11-24-independent-review.md) | Independent review of the plan on 2026-11-24: every reviewer finding with evidence and proposed text, the skeptic verdicts, and the critic's list of missing software, formats and gaps. The work list for the follow-up corrections. |
| [`docs/roadmap/universal-nxm/review/2026-11-24-doc08-sources.md`](./roadmap/universal-nxm/review/2026-11-24-doc08-sources.md) | The URLs read on 2026-11-24 for the 106 tools of the second software pass on page 06 (task `UNX-DOC-08`), with the fields a second reader corrected. |
| [`docs/roadmap/universal-nxm/review/data/README.md`](./roadmap/universal-nxm/review/data/README.md) | The raw research records of the 2026-11-24 review thread (model production; the second software pass), with how to read them. |

---

## 1. Core Project Logs

| Document | One-Line Description |
|---|---|
| [`docs/CHANGELOG.md`](./CHANGELOG.md) | Chronological record of all additions, changes, fixes, and security hardening across milestones ([Keep a Changelog](https://keepachangelog.com) format). |
| [`docs/SECURITY-LOG.md`](./SECURITY-LOG.md) | Audit log of every security control, hardening measure, CWE mitigation, and dependency CVE check. |
| [`CREDITS.md`](../CREDITS.md) | Credits and acknowledgments: AI development tools (Claude, Google Antigravity, Arena), research and designs followed (Cogentic, Codex, OpenCode), reimplemented code (ggml/llama.cpp) and ecosystems, with verified licences and links. Citation: [`CITATION.cff`](../CITATION.cff), [`references/references.bib`](./references/references.bib). Licence texts: [`third_party/`](../third_party/README.md). |
| [`HistoryTest/README.md`](../HistoryTest/README.md) | Test history archive: one folder per test run (unit, build, browser, end-to-end, scans; in the cloud and on the owner's Windows PC) with what was tested, how, the results, logs and SHA-256 checksums, from 2026-11-23 on. |

---

| [`docs/security/gpu-safety-rules.md`](./security/gpu-safety-rules.md) | Standing GPU safety rules for all GPU code (owner rule 2026-12-01): assume the GPU draws the screen, consent first, shared `gpu_safety` helpers, bounded jobs and waits, one job at a time. |
| [`docs/security/fuzzing.md`](./security/fuzzing.md) | Fuzz targets and the hostile-file corpus for every `nexus-detect` parser (`UNX-SEC-02`) and for `.nxu` updates (NT-02): 11 libFuzzer targets, 107 committed seeds, the CI `fuzz` job and how to run and extend the corpus. |

## 2. Exported Architecture & Roadmap Specifications (`docs/specs/`)

| Document | One-Line Description |
|---|---|
| [`docs/specs/00_NEXUS_Master_Context_and_Handoff_Guide.md`](./specs/00_NEXUS_Master_Context_and_Handoff_Guide.md) | Executive thesis, core bottlenecks (Tool Bloat, Data Dump Overload, Reasoning Drift), 5-pillar architecture, and non-negotiable engineering invariants. |
| [`docs/specs/01_NEXUS_Architecture_and_Tech_Stack_Spec.md`](./specs/01_NEXUS_Architecture_and_Tech_Stack_Spec.md) | End-to-end data flow, monorepo directory layout, SQLite DDL schemas, built-in virtual tool JSON contracts, and Track 2 IR/Ternary specifications. |
| [`docs/specs/02_NEXUS_Roadmap_and_Task_Backlog.md`](./specs/02_NEXUS_Roadmap_and_Task_Backlog.md) | Phased engineering backlog (`Phase 0` through `Phase 5`) with Definition-of-Done verification criteria. |
| [`docs/specs/nexus-format.md`](./specs/nexus-format.md) | Binary container specification for `.nexus` v1 unified model format (64-byte aligned, multi-architecture, 1.58-bit grouped ternary + Q4_0/Q8_0/F16). |
| [`docs/specs/unx-tag-record.md`](./specs/unx-tag-record.md) | `UNX-P0` Tag Record v1 specification, JSON Schema contract, taxonomy semantic versioning & deprecation lifecycle, and `UNX-SEC-01` threat model (`UNX-DOC-02`, `UNX-TAX-07`). |
| [`docs/specs/unx-composite-container-v2-1.md`](./specs/unx-composite-container-v2-1.md) | `UNX-P0` additive `.nxm` v2.1 composite container specification, Page 0 sector locators, RFC 8785 JCS directory, identity-vs-location signature split, `run_defaults`, and threat model (`UNX-CON-01`, `UNX-CON-16`). |
| [`docs/specs/unx-backend-protocol-and-isolation.md`](./specs/unx-backend-protocol-and-isolation.md) | `UNX-P0` isolated helper backend JSON-RPC + FD hand-off protocol, measured Linux `6.18` `seccomp-bpf` / namespace feasibility spike, Windows Job Object profile, and threat model (`UNX-RUN-01`, `UNX-RUN-21`). |
| [`docs/specs/unx-model-production.md`](./specs/unx-model-production.md) | `UNX-P0` model production job, sanitised recipe, `.nxdataset` v1 canonical dataset, container `productions` record, modification record, and threat model (`UNX-DOC-11`, `UNX-CON-17`). |

---

## 3. Feature Documentation (`docs/features/`)

| Document | One-Line Description |
|---|---|
| [`docs/features/develop-tab.md`](./features/develop-tab.md) | NEXUS Desktop Develop tab (Experimental): threads, agents & swarm, brainstorm/research, plan/todos/goals/roadmap queue, local checks with GitHub Actions import, credits scan, routing policy; models drive it from chat or MCP (2026-12-05). Plan: [`roadmap/DEVELOP-TAB-AND-NEXUS-CLI-PLAN.md`](./roadmap/DEVELOP-TAB-AND-NEXUS-CLI-PLAN.md). |
| [`docs/features/direct-model-loading.md`](./features/direct-model-loading.md) | Direct model loading (`NFL-1`): the runtime runs GGUF files, Ollama and LM Studio models and safetensors folders in-process with no `.nxm` conversion, zero-copy where the engine runs the tensor type; desktop switch beside the mode picker (2026-11-30). |
| [`docs/features/gpu-safety.md`](./features/gpu-safety.md) | GPU safety after the Windows display stall (2026-12-01): GS-1..GS-8 safeguards, List GPUs vs confirmed Test GPUs, audit of every GPU code path. |
| [`docs/features/desktop-command-line-tools.md`](./features/desktop-command-line-tools.md) | NEXUS Desktop screens for tools that were command-line only: Peer swarm, Big models (slice plan/run/fuse), Runtime › GPU, `.nxu` sign/pack/unpack, Studio music and speech; runtime desktop tasks (2026-12-01). |
| [`docs/features/desktop-native-runtime.md`](./features/desktop-native-runtime.md) | NEXUS Desktop on the native NEXUS runtime: chat reaches the runtime's models (proxy `--runtime-url`), Model Workshop **Train LoRA** (native LoRA job, slice-swept option, memory budget), `.nxu` inspection and chat adapters (2026-11-30). |
| [`docs/features/desktop-model-intake.md`](./features/desktop-model-intake.md) | NEXUS Desktop Model Workshop intake: drag and drop of model files and folders (recursive), Browse files / Browse folder, Ollama blob naming, Convert queue with `.nexus` output, separate Merge and Fuse pages, and real chat pictures for vision models (2026-11-30). |
| [`docs/features/nexus-store.md`](./features/nexus-store.md) | Unified transactional SQLite state engine, FTS5 `bm25()` keyword indexing, float32 vector cosine similarity, `memory.recall`, and hybrid `ToolCard` routing (`F-03`, `F-09`, `F-12`). |
| [`docs/features/nexus-airlock.md`](./features/nexus-airlock.md) | `> 250`-token MCP tool output interceptor, SHA-256 artifact archival, `~30-token` structural Concept Map generator, and 4-mode `artifact.query` engine (`F-05`, `F-08`). |
| [`docs/features/nexus-packer.md`](./features/nexus-packer.md) | ~500-word active Working Memory budgeter, deterministic 6-section KV-Prefix Stabilizer (`prefix_hash`), Working Memory Scrubber (`scrub_subgoal`), and 4 built-in virtual tools (`F-06`, `F-07`, `F-08`, `F-09`, `F-10`). |
| [`docs/features/nexus-proxy.md`](./features/nexus-proxy.md) | Rust Axum HTTP/SSE reverse proxy on `127.0.0.1:11435`, mock Ollama engine, lazy schema expansion, readonly caching, failure memory, and verifier (`F-04`, `F-13`, `F-14`, `F-15`). |
| [`docs/features/unx-tag-routes.md`](./features/unx-tag-routes.md) | Tags on the runtime routes: `tag_record` on inspect, `tag_summary` on list, and the read-only explain and taxonomy routes (`UNX-API-01`). |
| [`docs/features/nexus-detect.md`](./features/nexus-detect.md) | Read-only model detection: safe acquisition inside approved folders, a registry-driven byte sniffer that flags renamed and dual-format files, and bounded GGUF and strict safetensors header readers, the declarative rule engine, the Tag Record writer with its cache and local status overlay, and the compatibility checker, structural fingerprints confirmed on real headers, and rule pack v1 with emergence rules for every phased task (`UNX-DET-01` to `UNX-DET-07`, `UNX-FMT-03`, `UNX-FMT-04`). |
| [`docs/features/unified-container-loader.md`](./features/unified-container-loader.md) | One entry point for `.nexus` v1 and `.nxm` v2 chosen by magic bytes; unknown magic and name/content mismatches refused (`UNX-FMT-02`). |
| [`docs/features/unx-composite-and-production.md`](./features/unx-composite-and-production.md) | Native dual-payload `.nxm` v2 compiler (`UNX-CON-13`), signed `.nxm` v2.1 composite containers (`UNX-P2`), isolated helper protocol & Offline Mode (`UNX-P3`..`UNX-P8`), and `.nxdataset` v1 / `ProductionRecordV1` provenance (`UNX-P9`). |
| [`docs/features/p2p-ai-profile.md`](./features/p2p-ai-profile.md) | P2P-AI profile of nexus-proxy and nexus-runtime (`--profile p2p-ai`): bearer token, node routes only, fresh session per request, limits, version handshake (backend idea 13). |
| [`docs/features/p2p-flows-and-tool-calling.md`](./features/p2p-flows-and-tool-calling.md) | `nexus-runtime` OpenAI tool calling (`NX-P8`), P2P-AI `flow_core` DAG/dialect/`P2PG1` engine (Phase A), read-only multi-copy flow trace viewer (`NX-P9`), and exact speculative draft-verify token verifier (`N3`). |
| [`docs/features/mcp-gateway.md`](./features/mcp-gateway.md) | TypeScript MCP host pool (`@modelcontextprotocol/sdk`), Zod schema validation, allow-lists, rate-limiting, secret scrubbing, and ToolCard compilation (`F-11`). |
| [`docs/features/nexus-cli.md`](./features/nexus-cli.md) | Developer CLI for state inspection, MCP tool routing, task graph visualization, airlock queries, and benchmarks (`F-16`). |
| [`docs/features/baseline-runner.md`](./features/baseline-runner.md) | Comparative benchmark evaluating 20 MCP tools (`F-02`), with the planned adaptive device-performance tuner documented separately from current functionality. |
| [`docs/features/nexus-ir.md`](./features/nexus-ir.md) | Zero-copy `memmap2` model header parser for GGUF/Safetensors, attention topology, and CPU Lookahead Router (`F-17`). |
| [`docs/features/nexus-ollama.md`](./features/nexus-ollama.md) | Native Ollama manifest/blob, GGUF/SafeTensors ingestion and `.nexus` compiler status (`F-21`). |
| [`docs/features/sweep-modes.md`](./features/sweep-modes.md) | Sweep modes on the native runtime (full, N cycles, till answered, incremental), grounded stop rule, retrieval options configurable per request, runtime and model file. |
| [`docs/features/rubiks-cube-runtime.md`](./features/rubiks-cube-runtime.md) | Rubik's Cube runtime RCR-1: layer-slice lattice and tiles; a forward pass cut into slices, with sessions at different slices, bit-identical to the whole pass. |
| [`docs/features/mid-prompt-extensions.md`](./features/mid-prompt-extensions.md) | Mid-prompt extensions (MPX-1..3): follow-ups queued until the answer ends and answered in the same stream, context updates that keep the answer going with a fresh budget, `extend_tokens` to run longer. |
| [`docs/features/mid-prompt-injection.md`](./features/mid-prompt-injection.md) | Mid-prompt injection on every runtime (MPI): add a message to a reply that is still streaming, in the runtime (all structured templates, `/api/chat`, pictures), the proxy (native or labelled restart) and the desktop chat. |
| [`docs/commands/sweep.md`](./commands/sweep.md) | `nexus-runtime sweep`: every flag, output, exit codes, examples. |
| [`docs/commands/retrieval-defaults.md`](./commands/retrieval-defaults.md) | `nexus-runtime retrieval-defaults`: a model file's own retrieval defaults (show, set, clear). |
| [`docs/commands/retrieval-settings.md`](./commands/retrieval-settings.md) | `nexus-runtime retrieval-settings`: machine-wide retrieval settings file. |
| [`docs/features/big-model-slicing.md`](./features/big-model-slicing.md) | Real sliced loading, dynamic slicing and streaming fuse for models larger than RAM (600B-class `.nxm`). |
| [`docs/commands/nexus-ollama-big-model.md`](./commands/nexus-ollama-big-model.md) | `slice-plan`, `slice-run`, `slice-fuse` and `--root ALIAS=DIR`: every flag, exit codes, examples. |
| [`docs/specs/nexus-format.md`](./specs/nexus-format.md) | `.nexus` v1 container layout and compatibility contract (`F-22`). |
| [`docs/features/serving-runtime.md`](./features/serving-runtime.md) | Sharded matvec, paged KV, batching, speculative decoding and supervisor on the served path. |
| [`docs/features/nexus-runtime.md`](./features/nexus-runtime.md) | Native `.nexus` autoregressive runtime and API implementation/verification status (`F-23`). |
| [`docs/features/nexus-cogentic.md`](./features/nexus-cogentic.md) | Cogentic-style proof-discovery harness (`CG-01`, arXiv:2609.40324): orchestration kernel, adversarial dual verification, verified ledger with receipts (`POST /v1/nexus/cogentic`). |
| [`docs/ROADMAP_STATUS.md`](./ROADMAP_STATUS.md) | Plain-language code-vs-verified status, current release gates and next product priorities (`F-28`). |
| [`docs/features/nexus-ternary-kernels.md`](./features/nexus-ternary-kernels.md) | 1.58-bit ternary matrix-vector execution kernels, 2-bit packing, Absmean scaling, AVX2 SIMD, and WGPU shaders (`F-19`). |
| [`docs/features/desktop-app.md`](./features/desktop-app.md) | Deprecated desktop surfaces, now in `deprecated/`: parallel Studio/Tauri scaffold (`F-27`) plus Electron Command Center (`F-29`), local catalog (`F-30`) and swarm graph editor (`F-31`). |
| [`docs/features/signpath-signing.md`](./features/signpath-signing.md) | SignPath signing of the Windows MSI in CI for free trusted public releases: how it works, controls, owner setup (public repo, SignPath, GitHub environment), limits. |
| [`docs/features/claude-desktop.md`](./features/claude-desktop.md) | The redesigned NEXUS Desktop: the Tauri 2 app and Rust core (`claude-rust/`) with its React interface (`claude-ui/`), MCP gateway as a single executable, first-run wizard, approvals inbox, installers and signing; the Electron shell was removed on 2026-11-24 (step N5). This is the default desktop app. |

---
- [`qa/mock-audit-2026-11-29.md`](qa/mock-audit-2026-11-29.md) - Codebase-wide audit of mocks, placeholders, fabricated values and unearned roadmap ticks, with the fix status of each finding.
- [`qa/real-run/w1-runtime.md`](qa/real-run/w1-runtime.md) - W1 real-run results: runtime with real models, parity with `transformers`, server runs, findings and not-run list.
- [`commands/fetch-models.md`](commands/fetch-models.md) - pinned downloader for the real-run test models.
- [`commands/fetch-wikitext-eval.md`](commands/fetch-wikitext-eval.md) - WikiText-2 evaluation text for the Neuro-Synaptic perplexity tables.
- [`qa/real-run/w4-middleware.md`](qa/real-run/w4-middleware.md) - W4 real-run results: proxy, MCP gateway, CLI, P2P profile, benchmarks and the E2E suite on real models.
- [`qa/real-run/w2-formats.md`](qa/real-run/w2-formats.md) - W2 real-run results: format detection, conversion round trips, TQ bridge, hostile files, sandbox, fuzz, live Hub lookup.
- [`qa/real-run/w3-merge.md`](qa/real-run/w3-merge.md) - W3 real-run results: merge, fuse, quantize and training tests, findings and how to reproduce.
- [`qa/real-run/w5-production.md`](qa/real-run/w5-production.md) - W5 real-run results: production jobs, media safeguards and consent, Fourth Mode profiles, capability trace, findings.
- [`qa/real-run/w7-windows.md`](qa/real-run/w7-windows.md) - W7 real-run results on Windows: installers, GPU, isolation measurement, desktop window, findings and what was not run.
- [`qa/real-run/w8-600b.md`](qa/real-run/w8-600b.md) - W8 real run: a 612B local-model `.nxm`, the 671B DeepSeek-V3-0324 as `.nxm`, sliced and dynamic-sliced loading, 36.6B and 671B fuses, findings F1 to F8.
- [`commands/win-real-run.md`](commands/win-real-run.md) - the Windows test commands in `scripts/win/`.
- [`features/neuro-synaptic-elastic.md`](features/neuro-synaptic-elastic.md) - Elastic precision (NNS-9): cold MoE experts run from 4-bit or 2-bit copies within a memory budget, or from an on-disk 2-bit sidecar; off by default. Command: [`commands/elastic.md`](commands/elastic.md).
- [`features/neuro-synaptic-gate.md`](features/neuro-synaptic-gate.md) - Neuro-Synaptic activation gate and profiler (NNS-0/NNS-1): opt-in block / element gating of dense FFN down projections, block-masked kernels, measured quality and speed.
- [`features/omnimodal-generative-cortex.md`](features/omnimodal-generative-cortex.md) - Omnimodal generative cortex (OGEC-1/1b/2): tiled and banded low-memory VAE decoding, the TAESD tiny decoder on candle, and the per-patch convergence profiler for few-step diffusion, with measured results.
- [`features/neuro-synaptic-nxn.md`](features/neuro-synaptic-nxn.md) - Signed `.nxn` profiles (NNS-6): measured gate levels per model, `nexus-runtime nxn profile | inspect`; format in [`files/nxn-format.md`](files/nxn-format.md), command in [`commands/nxn.md`](commands/nxn.md).
- [`features/neuro-synaptic-reuse-cache.md`](features/neuro-synaptic-reuse-cache.md) - Exact reuse caches (NNS-4): image soft tokens and text embeddings returned bit-identical on a repeat, opt-in silent-window skipping in Whisper.
- [`features/neuro-synaptic-step-cache.md`](features/neuro-synaptic-step-cache.md) - Diffusion step cache (NNS-7): reuse the previous noise prediction on some steps, about 2x faster on SD 2.1-base, off by default.
- [`features/neuro-synaptic-thalamus.md`](features/neuro-synaptic-thalamus.md) - ThalamusMux (NNS-8): typed wake-on-packet intake per live session, instant interrupt for barge-in, measured full-duplex voice.
- [`features/native-training.md`](features/native-training.md) - native training (NRT-9): LoRA adapters trained in-process on a `.nexus` base, signed as `.nxu`, applied by the native engine. Command: [`commands/train-lora.md`](commands/train-lora.md).
- [`features/native-deepseek.md`](features/native-deepseek.md) - native DeepSeek (NRT-3): multi-head latent attention with a latent-only KV cache, DeepSeek MoE routing and the DeepSeek pre-tokenizer; DeepSeek-Coder-V2-Lite runs in-process.
- [`features/native-embeddings.md`](features/native-embeddings.md) - native embeddings (NRT-2): EmbeddingGemma and Qwen3-Embedding run their full forward pass in-process for `/v1/embeddings` and `/api/embed`.
- [`features/native-multistep-diffusion.md`](features/native-multistep-diffusion.md) - native multi-step diffusion (NRT-7): SD 2.1-base with DDIM / UniPC, guidance, negative prompt and a per-step hook, chosen by the image routes when a request needs it.
- [`features/native-qwen35.md`](features/native-qwen35.md) - native Qwen3.5 / Qwen3.6 (NRT-3): Gated DeltaNet linear attention with recurrent state, gated attention, `qwen35` pre-tokenizer.
- [`features/native-vision.md`](features/native-vision.md) - native vision (NRT-1): Gemma 3, SmolVLM and Qwen2-VL encoders in-process, pictures in `/v1/chat/completions` and `/api/chat`.
- [`features/native-audio-input.md`](features/native-audio-input.md) - native audio input (NRT-8): Voxtral's Whisper-style encoder and projector in-process, `input_audio` WAV parts in `/v1/chat/completions`, `run --audio`.
- [`features/real-media-production.md`](features/real-media-production.md) - real media production: content gate (locked child-safety rule, fail closed), EU AI Act provenance mark, output registry with consent quarantine, real text production route.
- [`features/licence-detection-and-pools.md`](features/licence-detection-and-pools.md) - licence detection across every model format and projects, licence inheritance in grow/merge, and runtime licence pools (D31, LIC-1..LIC-11 plan shared with P2P-AI). Commands: [`commands/licence-detect.md`](commands/licence-detect.md), [`commands/licence-pool.md`](commands/licence-pool.md).
- [`features/growth-limits.md`](features/growth-limits.md) - growth limits: the most parameters and disk space a grown model may reach and the free space to keep, enforced before and during growth and training. Command: [`commands/growth-limits.md`](commands/growth-limits.md). Config: [`configuration/growth-limits.md`](configuration/growth-limits.md).
- [`features/nxu-updates.md`](features/nxu-updates.md) - `.nxu` model updates: signed, data-only LoRA deltas for one exact base, with a fail-closed verifier (roadmap NT-01). Command: [`commands/update.md`](commands/update.md). Format: [`files/nxu-format.md`](files/nxu-format.md).
- [`features/compressed-updates.md`](features/compressed-updates.md) - lossless compressed `.nxu` transport (`.nxz`: byte-shuffle + DEFLATE, round deltas, bomb-safe decode) (roadmap NT-13). Command: [`commands/update.md`](commands/update.md#update-pack).
- [`features/robust-aggregation.md`](features/robust-aggregation.md) - robust local aggregation: combines verified `.nxu` updates with clipping, trimmed mean / median / Multi-Krum and trust weighting (roadmap NT-04). Command: [`commands/update.md`](commands/update.md#update-aggregate).
- [`features/auto-tuning.md`](features/auto-tuning.md) - per-model automatic training settings: a learning-rate sweep, then refinement over time, kept under the norm cap. Command: [`commands/passive.md`](commands/passive.md#tune-id).
- [`features/network-training.md`](features/network-training.md) - receive, quarantine, verify, merge and (opt-in) share training updates over the peer swarm; strikes only for provable faults (NT-08). Command: [`commands/network-training.md`](commands/network-training.md); config: [`configuration/network-training.md`](configuration/network-training.md).
- [`features/adapter-generations.md`](features/adapter-generations.md) - verified LoRA updates kept per `.nexus` model, linked into a provenance chain; the enabled one is applied whenever `serve` loads the model (NT-05). Command: [`commands/generations.md`](commands/generations.md); store format: [`files/adapter-generations-store.md`](files/adapter-generations-store.md).
- [`features/differential-privacy.md`](features/differential-privacy.md) - DP-SGD training, an RDP privacy accountant checked against Google's dp-accounting, a per-model privacy budget, and the `dp_required` check for shared updates (NT-06).
- [`features/passive-training.md`](features/passive-training.md) - passive training: per-model, off by default, under the growth limits; kept adapters become signed `.nxu` generations (roadmap NT-03). Command: [`commands/passive.md`](commands/passive.md). Config: [`configuration/passive-training.md`](configuration/passive-training.md).
- [`features/model-growth.md`](features/model-growth.md) - grow models: depth up-scaling, FFN widening and MoE up-cycling into GGUF and `.nxm` composites, with measured quality. Command: [`commands/grow.md`](commands/grow.md). Evidence: [`2026-11-29_085332Z_grow_f24b639`](../HistoryTest/runs/2026-11-29_085332Z_grow_f24b639/RUN.md).
- [`features/native-production-backends.md`](features/native-production-backends.md) - real in-process merge (linear, slerp, TIES, DARE), LoRA merge, quantise and CPU train backends on the production job interface; NumPy byte parity, measured gates. Evidence: [`2026-11-28_153706Z_native-backends_3d44f22`](../HistoryTest/runs/2026-11-28_153706Z_native-backends_3d44f22/RUN.md).
- [`commands/real-run-production-tests.md`](commands/real-run-production-tests.md) - the W5 test scripts: arguments, environment, examples.
- [`commands/voice-clone-worker.md`](commands/voice-clone-worker.md) - the optional voice-cloning worker scripts (kNN-VC conversion and worker): arguments, exit codes, wrapper.

## 4. Command Documentation (`docs/commands/`)

| Document | One-Line Description |
|---|---|
| [`docs/commands/nexus-develop.md`](./commands/nexus-develop.md) | `nexus-develop`: read and change the Develop board from a terminal (`show`, `act`, `actions`) and serve it to MCP clients (`mcp`). |
| [`docs/commands/nexus-cli.md`](./commands/nexus-cli.md) | Command-line guide for `nexus-cli` (`status`, `tools register`, `tools route`, `graph inspect`, `airlock query`, `benchmark`). |
| [`docs/commands/baseline-runner.md`](./commands/baseline-runner.md) | Execution guide for the synthetic `baseline-runner` demonstration. |
| [`docs/commands/benchmark-http.md`](./commands/benchmark-http.md) | Opt-in repeated local HTTP chat measurements, failure handling and interpretation limits. |
| [`docs/commands/benchmark-native.md`](./commands/benchmark-native.md) | Repeated native CPU measurements, rotated variant order and evidence limits. |
| [`docs/commands/cube-bench-report.md`](./commands/cube-bench-report.md) | Rubik's Cube benchmark matrix script (`benchmarks/cube_bench_report.sh`, `serve_bench`, `cube_bench`). |
| [`docs/commands/fetch-models.md`](./commands/fetch-models.md) | Pinned, digest-checked downloader for the real-run test models (`scripts/real/fetch_models.py`). |
| [`docs/commands/fetch-wikitext-eval.md`](./commands/fetch-wikitext-eval.md) | Held-out WikiText-2 text for the Neuro-Synaptic perplexity tables (`scripts/real/fetch_wikitext_eval.py`). |
| [`docs/commands/nexus-proxy.md`](./commands/nexus-proxy.md) | Execution flags and endpoints for `nexus-proxy` reverse proxy server. |
| [`docs/commands/nexus-ir.md`](./commands/nexus-ir.md) | Command guide for `nexus-ir inspect` and `nexus-ir route`. |
| [`docs/commands/nexus-ternary.md`](./commands/nexus-ternary.md) | Command guide for `nexus-ternary quantize` and `nexus-ternary matmul`. |
| [`docs/commands/growth-limits.md`](./commands/growth-limits.md) | `nexus-runtime growth-limits`: show or set the parameter cap, storage cap and free-space floor for growth. |
| [`docs/commands/train-lora.md`](./commands/train-lora.md) | `nexus-runtime train-lora` and `run --adapter`: native LoRA training and applying a verified adapter. |
| [`docs/commands/update.md`](./commands/update.md) | `nexus-runtime update sign / verify / inspect`: sign and check `.nxu` model updates offline. |
| [`docs/commands/passive.md`](./commands/passive.md) | `nexus-runtime passive status / enable / disable / run-once / tune`: passive training of chosen models. |
| [`docs/commands/licence-detect.md`](./commands/licence-detect.md) | `nexus-runtime licence-detect`: one registry licence id (or unknown) for a model file, folder, `.nxm` or project, with evidence. |
| [`docs/commands/licence-pool.md`](./commands/licence-pool.md) | `nexus-runtime licence-pool`: which `.nxm` components a licence set lets the runtime load. |
| [`docs/commands/grow.md`](./commands/grow.md) | `nexus-runtime grow` and `grow-scan`: grow a GGUF model (depth, widen, MoE) from a JSON plan, optionally into a `.nxm`; find growable local models. |
| [`docs/commands/history-test.md`](./commands/history-test.md) | `scripts/history_test.py`: record, add to, note, invalidate, index and verify test runs in `HistoryTest/`. |
| [`docs/commands/unx-fetch-headers.md`](./commands/unx-fetch-headers.md) | `scripts/unx-fetch-headers.py`: header-only download of pinned public model files into the fingerprint fixtures (`UNX-DET-03`). |
| [`docs/commands/unx-plan-check.md`](./commands/unx-plan-check.md) | `scripts/unx-plan-check.py`: consistency check for the unified `.nxm` plan (traceability, table shape, hidden characters). |
| [`docs/commands/verify-dsk08-requirements.md`](./commands/verify-dsk08-requirements.md) | `scripts/verify-dsk08-requirements.py`: contract check for the `UNX-DSK-08` desktop requirements (`DR-48` to `DR-52`) and their hand-over. |
| [`docs/commands/verify-qa01-corpus.md`](./commands/verify-qa01-corpus.md) | The public digest test corpus, automated (`UNX-QA-01`): corpus v2 with header descriptors, every expected tag validated against the vocabulary the runtime reads, the licence review as a check (flags defined and anchored), and the no-weights/path-traversal invariants. |
| [`docs/commands/conformance-suite.md`](./commands/conformance-suite.md) | One conformance suite per claimed task (`UNX-QA-03`): the runner drives the HTTP surface per task (executable suites, blocked-not-pass model-dependent suites, declared-only suites for `UNX-D6` backends) and writes the report. |
| [`docs/commands/verify-con08-matrix.md`](./commands/verify-con08-matrix.md) | The page 05 §9 backward-compatibility matrix, automated (`UNX-CON-08`): every matrix claim pinned to the source that makes it true — the 64 MiB cap, above-cap listing behavior, the verify route, the no-rewrite rule and SEG 0 old-writer detection. |
| [`docs/commands/verify-api15-decision.md`](./commands/verify-api15-decision.md) | The chat-template / tool-call rendering decision record, automated (`UNX-API-15`): backend by default, fixed renderers for native components, template text as untrusted input — every clause pinned to the source (inert scan, 1 MiB cap, no template engine, allowlisted tool scanner) and the hostile-template containment tests. |
| [`docs/qa/unx-det03-table-confirmations.md`](./qa/unx-det03-table-confirmations.md) | Table confirmations for the four remaining fingerprint families (`UNX-DET-03`): textual inversion, residual-dense upscalers, HiFi-GAN vocoders and audio codecs, confirmed against reference code at pinned GitHub commits. |
| [`docs/qa/real-run-test-plan.md`](./qa/real-run-test-plan.md) | Plan (not yet executed) for real-run testing of the engine, tooling and desktop apps: real small models, conversions, merges, safeguard-friction tests, eight parallel workstreams, check-off rule. |
| [`docs/qa/unx-sec03-escape-review.md`](./qa/unx-sec03-escape-review.md) | Converter sandbox escape review (`UNX-SEC-03`): the reviewed isolation profile, escape-surface findings, residual risks and the honest build status. |
| [`docs/commands/p2p-runtime-parity-gate.md`](./commands/p2p-runtime-parity-gate.md) | `scripts/p2p-runtime-parity-gate.py` & `nexus-ollama compile-nxm` / `composite-verify`: CI parity gate for `NX-P8`, `flow_core`, `NX-P9`, and `UNX-INV-05`, plus `.nxm` v2 / v2.1 CLI subcommands. |
| [`docs/commands/docs-tests.md`](./commands/docs-tests.md) | `scripts/docs-tests.py`: run the five documentation tests directly after a docs-only change. |
| [`docs/commands/script-sweep.md`](./commands/script-sweep.md) | `scripts/script-sweep.py`: run every offline-safe script and check its exit code, failure paths included. |
| [`docs/commands/unx-qa02-evaluate.md`](./commands/unx-qa02-evaluate.md) | `scripts/unx-qa02-evaluate.py`: tagger accuracy report over the pinned corpus (page 04 section 12, `UNX-QA-02`), static mirror of the in-engine test. |
| [`docs/commands/advisory-scan.md`](./commands/advisory-scan.md) | `scripts/advisory-scan.py`: advisory (GitHub Advisory Database), known-exploited (KEV snapshot) and secret scan over every lockfile, with a run log (`UNX-SEC-11`). |
| [`docs/commands/build-all.md`](./commands/build-all.md) | `scripts/build-all.py`: one command that builds all five release binaries, the NEXUS Desktop installers and a SHA-256 artifact manifest, mirroring the release and desktop workflows. |
| [`docs/commands/gen-container-token.md`](./commands/gen-container-token.md) | `scripts/gen-container-token.sh`: generate the local 256-bit bearer token secret required by the `nexus-engine` container image (`--profile p2p-ai`). |
| [`docs/commands/verify-registry-attestations.md`](./commands/verify-registry-attestations.md) | `scripts/verify-registry-attestations.py`: verify or generate `registry/REGISTRY_MANIFEST.json` SHA-256 digests, trust-tier rules, and detached OpenSSH Ed25519/FIDO2 signatures (`N9`). |
| [`docs/commands/claude-rust.md`](./commands/claude-rust.md) | Cargo commands of the Tauri variant (build, test, lint, start), its options and environment variables, the icon and parity-fixture checks, and the end-to-end test of the real window. |
| [`docs/commands/desktop-scripts.md`](./commands/desktop-scripts.md) | The root desktop commands: `npm run desktop:test`, `npm run desktop:deprecated:test`, `make desktop`, `make desktop-test` and `make desktop-deprecated-test`. |
| [`docs/commands/claude-ui.md`](./commands/claude-ui.md) | npm scripts of the shared interface: dev server, build, type check, unit tests, preview, browser smoke test and contrast check. |
| [`docs/commands/claude-rust-package.md`](./commands/claude-rust-package.md) | `claude-rust/scripts/package.mjs`: unsigned installers of the Tauri variant (deb, rpm, AppImage, NSIS, MSI, dmg) with the gateway and service programs bundled, SBOM, manifest and checksums. |
| [`docs/commands/fido-signing-key.md`](./commands/fido-signing-key.md) | `claude-rust/scripts/fido-signing-key.py`: one fixed self-signed code-signing key, stored encrypted and unlocked only by your FIDO2 security key at signing time. |
| [`docs/commands/external-signing.md`](./commands/external-signing.md) | `claude-rust/scripts/external-signing.mjs`: checks an MSI signed by SignPath (signatures, publisher, contents, versions) and writes its manifest and checksums. |
| [`docs/commands/desktop-sbom.md`](./commands/desktop-sbom.md) | `scripts/desktop-sbom.mjs`: CycloneDX 1.6 SBOM of what a NEXUS Desktop installer ships. |
| [`docs/commands/build-gateway-bundle.md`](./commands/build-gateway-bundle.md) | `scripts/build-gateway-bundle.mjs`: bundles the MCP gateway into one file for both desktop apps, with the locked-package check, its outputs, tests and troubleshooting. |

---

## 5. Configuration Documentation (`docs/configuration/`)

| Document | One-Line Description |
|---|---|
| [`docs/configuration/environment-variables.md`](./configuration/environment-variables.md) | Complete reference of system environment variables across Track 1 and Track 2. |
| [`docs/configuration/mcp-servers.md`](./configuration/mcp-servers.md) | Configuration guide for MCP server registration, allow-lists, rate limits, and side-effect gating. |
| [`docs/configuration/ci-workflow.md`](./configuration/ci-workflow.md) | `.github/workflows/ci.yml`: the CI jobs, including the `desktop` job that tests NEXUS Desktop and the jobs that still test the deprecated apps, every setting and its security effect. |
| [`docs/configuration/claude-desktop-json.md`](./configuration/claude-desktop-json.md) | `claude-desktop.json`, the settings file of the redesigned NEXUS Desktop (both shells): every key with type, default, allowed values and security impact, plus an annotated example. |
| [`docs/configuration/claude-desktop-workflow.md`](./configuration/claude-desktop-workflow.md) | `.github/workflows/claude-desktop.yml`: unsigned Linux and Windows installer builds of the redesigned NEXUS Desktop and the optional SignPath signing job, every setting and its security effect. |
| [`docs/configuration/claude-rust-tauri-conf.md`](./configuration/claude-rust-tauri-conf.md) | `tauri.conf.json` and `tauri.windows.conf.json` of the Tauri variant: how they merge, every key with its security impact, the CSP and headers, an annotated example and the accepted risks. |
| [`docs/configuration/direct-load-json.md`](./configuration/direct-load-json.md) | `direct-load.json`: direct model loading on/off, transcode policy, RAM cap, listed stores; env overrides and load order. |
| [`docs/configuration/retrieval-settings.md`](./configuration/retrieval-settings.md) | `retrieval-settings.json`: every key, precedence (request > runtime > model > built-in), reload. |
| [`docs/configuration/growth-limits.md`](./configuration/growth-limits.md) | `growth-limits.json`: every key, env overrides, load order, HTTP route. |
| [`docs/configuration/passive-training.md`](./configuration/passive-training.md) | `passive-training.json`: every key, location, defaults (nothing enabled). |

---

## 6. Supporting Files & Schemas (`docs/files/`)

| Document | One-Line Description |
|---|---|
| [`docs/files/develop-board.md`](./files/develop-board.md) | The Develop board file (`develop/board.json`): location, lock, every field and limit, who may change what. |
| [`docs/files/sqlite-schema.md`](./files/sqlite-schema.md) | Complete SQLite schema specification (`nexus_state.db`), FTS5 virtual table triggers, column registry, change-approval policy, and misconfiguration risks. |
| [`docs/files/tool-card-schema.md`](./files/tool-card-schema.md) | JSON Schema definition for pre-compiled MCP ToolCard engrams. |
| [`docs/files/nexus-ir-manifest.md`](./files/nexus-ir-manifest.md) | JSON manifest schema for zero-copy `.nexus-ir` intermediate representations. |
| [`docs/files/claude-desktop-entitlements.md`](./files/claude-desktop-entitlements.md) | macOS entitlements of the signed NEXUS Desktop gateway (only `allow-jit`), with the reason and date. |
| [`docs/files/claude-desktop-allowlists.md`](./files/claude-desktop-allowlists.md) | Every allow-list and deny-list of the redesigned NEXUS Desktop, for both shells (web hosts, CSP, request filters, permissions, window rules, bridge methods, confirmed actions, reserved flags) with the reason and date of each entry. |
| [`docs/files/claude-desktop-data-folder.md`](./files/claude-desktop-data-folder.md) | The redesigned NEXUS Desktop's data folder, for both shells: location, permissions, every file and folder, backups and risks. |
| [`docs/files/claude-rust-capabilities.md`](./files/claude-rust-capabilities.md) | The Tauri variant's window capability (`capabilities/main.json`): the three permissions it grants and why, what it does not grant, and how to change it safely. |
| [`docs/files/gitleaks-ignore.md`](./files/gitleaks-ignore.md) | The secret-scan ignore list (`.gitleaksignore`): format, every reviewed finding with its date and reason, and how to change it safely. |
| [`docs/files/nxz-format.md`](./files/nxz-format.md) | `.nxz` compressed-update wrapper: layout, codecs, reason codes. |
| [`docs/files/nxu-format.md`](./files/nxu-format.md) | `.nxu` v1 layout, manifest fields, target allow-list (every entry with reason and date), reason codes. |
| [`docs/files/signpath-artifact-configuration.md`](./files/signpath-artifact-configuration.md) | `claude-rust/signpath/artifact-configuration.xml`: what SignPath signs in the MSI, every entry with its reason and date, and how to change it safely. |
| [`docs/files/gitattributes.md`](./files/gitattributes.md) | Line-ending rules (`.gitattributes`, `HistoryTest/.gitattributes`) for files that are compared byte for byte: every entry with its date and reason, and the Windows check. |
| [`docs/files/unx-taxonomy-and-format-registries.md`](./files/unx-taxonomy-and-format-registries.md) | `registry/unx-{formats,features-and-roles,license-flags}.json` and `registry/schemas/unx-*.schema.json`: `UNX-P0` declarative format, role contract, licence flag, and JSON Schema registries (`UNX-DOC-03`, `UNX-DOC-09`, `UNX-TAX-03`). |
| [`docs/files/unx-header-fixtures.md`](./files/unx-header-fixtures.md) | `tests/fixtures/unx-headers/`: tensor tables of 16 pinned public model headers that confirm the structural fingerprints, every entry with source, licence and reason (`UNX-DET-03`). |
| [`docs/files/unx-registries-and-corpora.md`](./files/unx-registries-and-corpora.md) | `registry/unx-*.json` (`UNX-P0`): pinned Hugging Face task list (`@huggingface/tasks@0.22.27`), public model digest corpus (`UNX-QA-01`), and byte-level golden container expectations (`UNX-CON-15`). |
| [`docs/files/unx-license-flag-table.md`](./files/unx-license-flag-table.md) | The licence flag table (`registry/unx-license-flags.json`) and the licence summary aggregator (`nexus_detect::license_aggregate`): SPDX expressions kept as evidence, most-restrictive flag union, the corpus-review anchoring check, and the standing data-only upkeep rule (`UNX-SEC-09`). |
| [`docs/files/credits-and-citations.md`](./files/credits-and-citations.md) | `CREDITS.md`, `NOTICE`, `third_party/licenses/`, `CITATION.cff` and `references.bib`: what each holds, every entry with its reason and date, how to add one safely, and the licence risks. |
| [`docs/files/registry-manifest.md`](./files/registry-manifest.md) | `registry/REGISTRY_MANIFEST.json` (`N9`): SHA-256 + canonical-JSON digest manifest, non-auto-enable trust-tier policy, and OpenSSH `nexus-registry-v1` signature contract for public registries. |
