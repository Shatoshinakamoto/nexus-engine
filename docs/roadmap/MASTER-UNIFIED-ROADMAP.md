# NEXUS Master Unified Roadmap


*Generated 2026-11-26. This page is the single index of every planning, specification, ledger and
reference document in the repository: it links every `294` Markdown files outside `HistoryTest/` and
outside itself — including `docs/cross-project-index.md` — and `scripts/master-roadmap-check.py` (run in CI's
docs job) fails the build if a file is missing from this index, a link is broken, an unregistered
feature id appears, or a link points into `HistoryTest/` (whose historical content is deliberately
not part of this roadmap).*

**How to read this page.** The engineering register and the documentation handbook say what is true
today. The universal-NXM roadmap says what should be true next, with task ids. The superseded root
specs and the Track 2 frontier pages are inputs and history — honest about their status, never
silent. Nothing on this page links into `HistoryTest/`.

For the status of each repository's own index and of this project's other repositories under
`../` (P2P-AI, P2P-AI-Private, P2P-AI-IDE, arena-nexus-engine, TandemForge and KernelPatch), see the
[cross-project index](../cross-project-index.md), which is the map for resuming any of them.

For the recursively combined inventory, see the [master checklist](MASTER-ROADMAP-CHECKLIST.txt)
and [numerical totals](MASTER-ROADMAP-TOTALS.txt); the [initial source review](MASTER-ROADMAP-INITIAL-REVIEW.txt)
records early findings. The inventory counts source entries across linked plans, including overlapping
and historical work; a source-checked box is not independent proof of implementation. Regenerate or
check it with `python3 -I scripts/master-roadmap-inventory.py [--check]`. The checked rows of long documents are one line
each in the list; `--full FILE` writes every row ([command page](../commands/master-roadmap-inventory.md)).
Engine modules that nothing uses yet are found by [`unused-modules.py`](../commands/unused-modules.md).


## Implementation status (2026-11-26)

| Stream | Scope (sources) | State |
| --- | --- | --- |
| 1 | GGML ternary `TQ1_0`/`TQ2_0` quantization & the lossless `.umf`/GGUF bridge (page 02 §3.9, tasks `UNX-FMT-12`/`UNX-FMT-13`) | Shipped in `crates/nexus-ollama` (C-verified against upstream llama.cpp vectors) |
| 2 | P2P-AI node core: Ed25519 advert/probe verifiers, `.p2pjoin` parsing, argv builder, GPU-plan codec (architecture plans, page 07 rows) | Shipped in `crates/nexus-p2p-profile` (pure-Rust RFC 8032, pinned deps only) |
| 3 | RTK middleware & `.umf` slicing guard; workflow run-id collision remediation (`D4`) | Shipped in `crates/nexus-packer` & `crates/nexus-proxy` |
| 4 | UNX format detection registry, label honesty (`UNX-DOC-12`), weight-compiler fidelity harness (`UNX-RSH-01`), honest unlearn routes | Shipped in `crates/nexus-detect`, `crates/nexus-runtime`, `research/weight-compiler/` |
| 5 | Desktop Phase 11: `.p2pjoin` join-file helper, `DR-03` Help classify, `DR-28` Offline Mode surfacing & refusals, `P36` string catalog | Shipped in `claude-ui/` & `claude-rust/core` with parity fixtures |

**Executed review, 2026-11-28.** The first `cargo test --workspace` on main found that `nexus-runtime`
did not compile. After the fixes the suite passes (954 passed, 0 failed). `UNX-DET-10` is now independently
verified (`UNX-RUN-02` was marked and then set to Partial the same day, because no server code calls the supervisor). The bugs, the evidence and the rows left open are in the
[initial source review](MASTER-ROADMAP-INITIAL-REVIEW.txt), section "EXECUTED REVIEW".

## Feature-plan streams (2026-12-01)

Nine plans were added after the universal `.nxm` backlog, each with its own task ids. Until 2026-12-01 the census
below this index did not read their task tables, so none of their work appeared in the counts or totals. The
generator now reads them (`FEATURE_PLANS` in `scripts/master-roadmap-inventory.py`): **164 task rows, of which the
plans themselves mark 55 done, 23 partial and 86 not started; 0 are independently verified.** A plan's status cell is
its author's claim. The status words of [real-run verification](../qa/real-run/README.md) apply: a row is
"verified" only after its whole done-when text ran and the run was reviewed.

| Plan (ids) | Rows | Done | Partial | Not started | What exists in the code today |
| --- | --- | --- | --- | --- | --- |
| [Native runtime](NATIVE-RUNTIME-PLAN.md) (`NRT-1`..`NRT-11`) | 11 | 0 | 6 | 5 | Native vision (Gemma 3), embeddings, DeepSeek MLA and MoE up to the 671B run, LoRA training and slice-swept training in `crates/nexus-runtime` |
| [Native format loading](NATIVE-FORMAT-LOADING-PLAN.md) (`NFL-1`..`NFL-8`) | 10 | 2 | 1 | 7 | Direct loading of GGUF, safetensors, Ollama and LM Studio models (`direct.rs`, `direct_load.rs`), split GGUF sets, the desktop Converted or Direct switch |
| [Rubik's Cube runtime](RUBIKS-CUBE-RUNTIME-PLAN.md) (`RCR-1`..`RCR-15`) | 15 | 1 | 3 | 11 | Layer-slice lattice (`cube.rs`), cube scheduler state machine (`cube_sched.rs`), mutation windows, per-session adapters, cancel |
| [Neuro-Synaptic runtime and `.nxn`](NEURO-SYNAPTIC-PLAN.md) (`NNS-0`..`NNS-13`) | 18 | 7 | 4 | 7 | Activation gate and profiler (`neuro_gate.rs`), block-sparse kernels, exact reuse caches, signed `.nxn` profiles (`nxn.rs`), MoE expert gating, runtime routes |
| [Omnimodal generative cortex](OMNIMODAL-GENERATIVE-CORTEX-PLAN.md) (`OGEC-0`..`OGEC-14`) | 16 | 4 | 2 | 10 | Tiled and tiny decoding, patch-convergence profiler, streamed MusicGen audio, native streaming speech (`ogec_*.rs`) |
| [Mid-prompt injection](MID-PROMPT-INJECTION-PLAN.md) (`MPI-0`..`MPI-12`) | 13 | 5 | 4 | 4 | Turn markers per template, `nexus_inject` on every chat route, proxy passthrough and restart, the desktop "Add to answer" box (`mid_prompt.rs`, `inject_routes.rs`) |
| [Mid-prompt extensions](MID-PROMPT-EXTENSIONS-PLAN.md) (`MPX-0`..`MPX-13`) | 14 | 3 | 2 | 9 | Context updates that keep the answer going, follow-ups queued until the answer ends, budget extension; builds on `mid_prompt.rs` and `serving.rs` |
| [Peer swarms](PEER-SWARM-PLAN.md) (`SWM-0`..`SWM-19`) | 20 | 10 | 1 | 9 | `crates/nexus-swarm`: STUN, identity, signed adverts, QUIC sessions, discovery, slice exchange, the swarm manager, blob topics for updates |
| [Community sharing hub](COMMUNITY-SHARING-HUB-PLAN.md) (`CSH-0`..`CSH-27`) | 28 | 10 | 3 | 15 | `crates/nexus-share`: signed `nexus-share-v1` packages, IPFS-native CIDs/CAR, kind validators, LoRA fit grades, lineage, FTS5 listing index + signed snapshots, README previews, block fetch/seed with bans, signed leases; `nexus-swarm` `share.community`; desktop `SharePreview` card |
| [Network benchmark scoring and universal score](NETWORK-BENCHMARK-SCORING-PLAN.md) (`NBS-0`..`NBS-57`; [benchmark catalog](../research/benchmark-catalog-2026-12.md)) | 58 | 30 | 13 | 15 | NBS-0/1/2/3/12/13/14/15/16/17/18/19/20/22/23/24/26/28/32/33/34/43/44/45/46/50/51/55/56/57 done; NBS-35/36/37/39/40/41/47/48/49 partial; NBS-50..54 for scores per hardware and choosing peers by score (plan 8.9, NBS-D13); NBS-32..38 added 2026-12-22 for the owner rule that benchmarking is decentralized like CSH (plan 8.7, NBS-D11); NBS-39..42 for the Hugging Face developer API and optional desktop provider bundle (plan 8.8, NBS-D12) (NBS-19 queue-log replica, snapshot witness and sealed item vault on the master; NBS-23 import review queue + `--reviews` reader), NBS-4/21/25/27 partial (federation of result records between trusted gateways; gateway benchmark queue, scheduler, second-provider verification and `p2pbench` provider in nexus-p2p-network; benchmark adapters GSM8K, MATH-500, BBH, MMLU-Pro, IFEval; signed speed and usage facts; Epoch AI + LMArena + HF importers, name keys, `nexus-bench block` Markdown results section) 2026-12-21: crate `crates/nexus-bench` (registry, signed result/import records, scorer, [feature](../features/network-benchmark-scoring.md), [formats](../files/bench-record-formats.md), [command](../commands/nexus-bench.md), [adapters](../commands/nbs-adapters.md)); survey script `scripts/research/nbs_hf_card_survey.py`; reuses `scripts/lcb`, `crates/nexus-share` catalog, P2P-AI reputation/canaries/compute receipts |
| [Autonomous distillation and LoRA service](AUTONOMOUS-DISTILLATION-AND-LORA-SERVICE-PLAN.md) (`DST-0`..`DST-16`, `LTS-1`..`LTS-9`) | 26 | 19 | 1 | 6 | 2026-12-22: `crates/nexus-distil` (proof per skill, licence gate, signed ledger, LoRA job record), `nexus-runtime distil` and `distil-auto`; DST-7 done 2026-12-26: the same steps [inside the server](../commands/distil-auto.md) while it is idle, with a desktop card; records without a gateway (DST-9) open; first real run 2026-12-22 (Qwen2.5 1.5B chosen to teach 0.5B from signed GSM8K scores, no accuracy gain shown yet; the kept pilot lesson made maths answers worse in a benchmark on 2026-12-26, DST-16 open); DST-14 done 2026-12-22: answers compared row by row, a lesson is dropped only on a clear loss, `nexus-distil answer-rows`, long-lesson runner; the long lesson itself is PC check DST-PC-1 (1,000 steps at learning rate 0.00005 judged on 1,000 held-out questions, all fixed beforehand; a 300-step pilot was kept and used a quarter of the adapter size cap); Go record reader with the same rule on nexus-p2p-network main; LTS-2 done 2026-12-22: training data [sealed for one provider key](../features/lora-data-handover.md) (gate [`lts_handover_real.sh`](../commands/lts-handover-real.md)); LTS-3 and LTS-4 done 2026-12-26: [LoRA training on another machine](../features/lora-training-service.md), provider off by default, provider chosen by accepted earlier work and proven scores, requester measures on unseen rows (gate [`lts_service_real.sh`](../commands/lts-service-real.md)); DST-10, DST-13 and LTS-6 done 2026-12-26: training board on the P2P gateway (off by default; passes on signed records and sealed data, books credits when an adapter is accepted) with `p2pai train`, and the naming rule of the Llama 3.3 and 4 licences in every copy of the licence table; LTS-7 and DST-8 done 2026-12-26: a second machine [repeats a drawn share of jobs](../features/lora-training-service.md) and the adapters are compared, public benchmarks [without and with an adapter](../commands/nexus-distil.md) in one signed record; LTS-8 done 2026-12-26: NEXUS Desktop asks [where to train](../features/lora-training-service.md) (this computer, machines I trust, the network) and carries an order to a checked adapter; LTS-5 partial: `nexus-distil share` prepares an accepted adapter for the hub |
| [Sheprd concepts](SHEPRD-CONCEPTS-PLAN.md) (`SHP-1`..`SHP-25`, `SHP-N1`..`SHP-N15`) | 40 | 3 | 13 | 24 | 2026-12-22: nexus-p2p-ide has SHP-1/2/3/4/5/6/8/9/14 built with UI (path locks, checkpoints, agent worktrees, overlap reports, repository memory, review notes, test rail, rewind and fork, budgets; engine halves not built); nexus-p2p-network has SHP-N2, SHP-N4, SHP-N5 built and SHP-N1 fleet log, SHP-N6 dispatch ranking, SHP-N15 port forward partly built; Windows PC checks SHP-PC-1 to SHP-PC-5 and SHP-PC-N1 passed 2026-12-22 (SHP-PC-6 not run yet); NEXUS/TandemForge rows plan only |
| [LTX concepts](LTX-CONCEPTS-PLAN.md) (`LTX-E1`..`LTX-E34`, `LTX-D1`..`LTX-D3`, `LTX-N1`..`LTX-N3`, `LTX-X1`..`LTX-X7`, `LTX-I1`..`LTX-I7`, `LTX-T1`..`LTX-T6`) | 60 | 21 | 6 | 33 | 2026-12-22: plan written from LTX Desktop, the Lightricks repositories and ltx.io (ideas only). Built: LTX-X1 conflict mender in nexus-engine, nexus-p2p-ide and TandemForge (a real merge of the engine's logs mended in 1.14 s, marker check in CI); LTX-E1..E5 media job planner, opt-in (law fitted to 26 real SD-Turbo pictures; held-out peak memory within 0.4 %, time 5.8 % mean error). Three measured findings became rows LTX-E28..E30, all built the same day: SD-Turbo loads tensor by tensor (load peak 7.74 to 5.01 GiB, same pixels), opt-in sliced attention (3.50 to 0.50 GiB at 768 px, at most 1 of 255 different), and the planner around real pictures (opt-in, decoder choice, refusal before loading). LTX-E31 step 0 measured Sana against SD-Turbo in the reference code (at 1,024 px 28 s against 46 s and one correct picture instead of copies; equal at 512 px) and found our SD-Turbo 3 to 5 times slower than PyTorch. LTX-E32 closed that gap the same day, opt-in: 512 px in 10.5 s instead of 40, 768 px in 24.7 instead of 83.5, at most 1 of 255 different. PC checks LTX-PC-1 and LTX-PC-2 passed (planner: 8.3 % time error with one factor per stage, 20.4 % with one for everything), LTX-PC-4 passed (1.4 to 2.5 times the default's speed on the PC, less memory at 768 px), LTX-PC-3 and LTX-PC-5 open. LTX-E31 step 1 (2026-12-26, opt-in): a native Sana-Sprint engine, 1,024 px in 26 s against 40 s for the reference code, and LTX-E33: the job planner refuses it before loading where memory is short. Media batch (2026-12-26, opt-in `NEXUS_MEDIA_STUDIO=1`): recipes as data, a recipe gallery with a memory plan in NEXUS Desktop, a job queue for the assistant, room before a refusal, and the accepted-licence list for media models (LTX-D1, E6, E7, E12 partly, E14, E15, E26, E34); prompt details (E13) were measured and left out. The same day in NEXUS Desktop: stored files in Studio (LTX-D2) and updates that wait for running work (LTX-X6); a guide for timing on a PC (LTX-X4) and one for tests and error logs (LTX-X3, engine only so far) |
| [Omasheet concepts](OMASHEET-CONCEPTS-PLAN.md) (`OMS-E1`..`E10`, `D1`..`D6`, `N1`..`N4`, `I1`..`I4`, `T1`..`T4`, `X1`..`X2`) | 30 | 28 | 2 | 0 | 2026-12-26: OMS-E2..E10 here (evidence in the plan); partial: OMS-E6 (its measurement) and OMS-E8 (OMS-PC-1, Windows). The rows of the other repos are built in nexus-database PR 58, nexus-p2p-network PR 826, nexus-p2p-ide PR 71 and tandemforge PR 182. 2026-12-21: OMS-E1 + OMS-X1 `crates/nexus-sheet` (`.nxs` plain-text sheets: units, exact arithmetic, uncertainty; [feature](../features/nxs-sheets.md), [format](../files/nxs-sheet-format.md), [command](../commands/nexus-sheet.md)) |
| [FocusQueue and Kairos-IDE concepts](FOCUSQUEUE-KAIROS-CONCEPTS-PLAN.md) (`FQK-1`..`FQK-43`) | 43 | 0 | 10 | 33 | Ideas from FocusQueue (no licence published) and Kairos-IDE (AGPL-3.0-only); the "Choose your IDE" design keeps P2P-AI-IDE as the default and offers Kairos as an optional separate program; owner decision 2026-12-22: licences stay, Kairos-derived code only in a separate AGPL-3.0 fork; FQK-1 partial (credit rows, corrected records and the plan in three repositories); FQK-43 has a draft [external IDE contract](../files/external-ide-contract.md) for a Windows build of the fork. Built 2026-12-26, each with checks that are still open: the [Choose your IDE](../features/ide-chooser.md) page (FQK-3, 4), the [hand-off folder](../features/handoff-folder.md) (FQK-6, 8, 42), the read-only switch and waiting list for outside agents (FQK-7), the secret check (FQK-13), and the version flag and single window of the IDE (FQK-41) |
| [Network training](NETWORK-TRAINING-ROADMAP.md) (`NT-00`..`NT-15`) | 16 | 6 | 2 | 8 | `.nxu` updates, passive training, robust aggregation, `.nxz` transport, automatic training settings |
| [Sweep modes](SWEEP-MODES-ROADMAP.md) (`SWP-*`) | 45 | 20 | 0 | 25 | Four sweep modes, three-level retrieval settings, the benchmark harness (`sweep_exec.rs`, `retrieval_settings.rs`) |
| [Multi-GPU, CPUs, RAM and GPU backends](MULTI-DEVICE-COMPUTE-PLAN.md) (`MDC-0`..`MDC-19`) | 20 | 1 | 0 | 19 | One experimental Q8 tensor on one `wgpu` adapter (`gpu_inference.rs`), the GPU safety layer (`gpu_safety.rs`), the 8-thread matvec default (`matvec_threads`); everything else is planned |
| [Alternative language runtimes](ALTERNATIVE-RUNTIMES-PLAN.md) (`ALR-0`..`ALR-12`), deferred by the owner 2026-12-02 | 13 | 1 | 0 | 12 | The two-upstream proxy (`upstream.rs`) and the supervisor that later rows would generalise; no alternative engine (Rust options come first, MDC section 3.5) |
| [Drive health, benchmark archive, diagnostics](STORAGE-AND-DIAGNOSTICS-PLAN.md) (`DRV-*`, `BENCH-*`, `DIAG-*`; 2026-12-02) | 26 | 7 | 2 | 17 | Drive safeguards for sliced loads (`storage_guard.rs`, four `storage_*` switches), the benchmark archive (`scripts/bench_archive.py`, `HistoryTest/benchmarks/`); diagnostics are planned only |
| [Develop tab and NEXUS CLI](DEVELOP-TAB-AND-NEXUS-CLI-PLAN.md) (`DEV-1`..`DEV-12`, `CLI-1`..`CLI-10`) | 23 | 7 | 4 | 12 | Develop board core and bridge (`claude-rust/core/src/develop.rs`), `nexus-develop` command and MCP server, Develop tab UI, IDE/ADE placeholder |
| [Runtime methods](RUNTIME-METHODS-PLAN.md) (`RTM-0`..`RTM-19`) | 20 | 2 | 5 | 13 | Experimental `nexus-fit` predictor (bandwidth probe + header facts), `q8_kernel_lab`; faster CPU kernels `NEXUS_CPU_KERNELS` + batched Q8_0 ([cpu kernel modes](../features/cpu-kernel-modes.md)); research page [runtime methods brainstorm](../research/runtime-methods-brainstorm.md) (2026-12-05) |
| [Latency audit](LATENCY-PLAN.md) (`LAT-0`..`LAT-23`, `LAT-16b`, `LAT-D1`..`LAT-D2`; 2026-12-06; [idea list](LATENCY-IDEAS.md)) | 27 | 14 | 3 | 10 | Spinning worker pool (`spin_pool.rs`), attention split by head + exact AVX2 attention (`attention_fast.rs`), top-k sampler without a full sort, BPE merge with cached ranks, smaller parallel thresholds with the spin pool, `latency_lab` harness ([latency fast paths](../features/latency-fast-paths.md), [candidate list](../research/latency-candidates.md)) |
| [Coordinator workflows](COORDINATOR-WORKFLOWS-PLAN.md) (`CWF-0`..`CWF-17`; 2026-12-07) | 18 | 18 | 0 | 0 | Coordinator store (`claude-rust/core/src/coord.rs`): thread roles and messages delivered with tool results, shared-resource queues with hand-off, standing rules, decisions, directives, memory export/import; `nexus-develop coord` and `mcp --thread=`; Develop › Coordinator panel ([coordinator workflows](../features/coordinator-workflows.md)) |
| [Workflow-v1 distributed runtime](WORKFLOW-V1-RUNTIME-PLAN.md) (`WFR-1`..`WFR-9`) | 9 | 1 | 8 | 0 | Typed schema and Rust/Go validation, durable run/task/event ledger, access per tenant and principal, leases, approvals, verdicts and file storage in the proxy; no scheduler, no worker and no dispatch to nodes yet ([runtime feature](../features/workflow-v1-runtime.md), [audit](../research/cross-project-workflow-runtime-audit-2026-12-23.md)) |
| [Documenter and summaries](DOCUMENTER-AND-SUMMARIES-PLAN.md) (`DOC-0`..`DOC-15`; 2026-12-07) | 16 | 16 | 0 | 0 | Native documenter (`claude-rust/core/src/docs_kit.rs`): layout check, scaffold, index, changelog/security-log drafts from git, project/run/changelog/thread summaries, roadmap census, project-memory verify; `nexus-develop docs`; Develop › Quality › Docs & summaries ([documenter](../features/documenter.md)) |
| [`.dbrt` architecture and runtime](DBRT-ARCHITECTURE-PLAN.md) (`DBA-0`..`DBA-13`; 2026-12-08) | 14 | 1 | 0 | 13 | `.dbrt` container (`dbrt.rs`), desktop convert/repack (`convert_repack.rs`), category database (`crates/nexus-catdb`, `catdb_routes.rs`), store benchmark (`scripts/dbrt_store_bench.py`, [results](../research/dbrt-store-benchmark.md)) |
| [Quality hub](QUALITY-HUB-PLAN.md) (`QAH-0`..`QAH-17`; 2026-12-07) | 18 | 18 | 0 | 0 | Security, optimization and latency auditor for any project (`claude-rust/core/src/audit_kit.rs`): stack detection, fixed tool catalog as Develop checks, references, AI review chats; Develop › Quality with live Now/Next; universal sub-panel hubs and app-wide hub strips ([quality hub](../features/quality-hub.md)) |
| [ARTEX integration and agent safety](ARTEX-INTEGRATION-PLAN.md) (`ARX-*`; 2026-12-08) | - | - | - | - | Artex security hardening, agent guardrails ([agent guardrail](../features/agent-guardrail.md)), `nexus-artex` ([command](../commands/nexus-artex.md)), isolated AGPL-3.0 dependency ([feature](../features/artex-isolated-agpl.md), [upstream checker](../commands/artex-upstream.md)) |
| [Experience memory and self-learning DB](DB-SELF-LEARNING-PLAN.md) (`LRN-0`..`LRN-11`, `LRN-9b`; 2026-12-09) | 12 | 11 | 0 | 1 | Failure signature deduplication, verified fix recall, signed swarm `share.lessons` bundles ([experience memory](../features/experience-memory.md), [studies](../research/lrn-studies.md)) |
| [Embodied intelligence databases](EMBODIED-INTELLIGENCE-DB-PLAN.md) (`EMB-0`..`EMB-47`; 2026-12-09) | - | - | - | - | Screen atlas, task ledger, code graph, fact vault, Part 2 embodied faculties & MCP ([embodied databases](../features/embodied-databases.md), [remote hands "I'm here" switch](../features/remote-hands-presence.md), [Part 2 studies](../research/emb-part2-studies.md)) |
| [Native tools and integrations](NATIVE-TOOLS-INTEGRATION-PLAN.md) (`NTI-0`..`NTI-79`; 2026-12-12) | - | - | - | - | Build/study/support/skip decisions for MarkItDown, Repomix, LLMLingua, Caveman, TokenSave, TokenEconomizer, browser-use, agency-agents, REA, LM Studio/Bionic, Inkling 2 Mini and the video tool list |

On 2026-12-02 two plans joined the census: [multi-GPU, CPUs, RAM and GPU backends](MULTI-DEVICE-COMPUTE-PLAN.md)
(`MDC-*`, including the `wgpu` assessment) and [alternative language runtimes](ALTERNATIVE-RUNTIMES-PLAN.md) (`ALR-*`).
They add 33 task rows (2 done: the plans themselves; 31 not started); the totals file has the current feature-plan total.
The same day the owner deferred the ALR plan in favour of Rust options (CubeCL, `cudarc`, candle features).

The numbers in this table are a dated copy; [the totals file](MASTER-ROADMAP-TOTALS.txt) is regenerated from the
plans and is the live source. Goal rows (`RCR-G*`), decisions (`SWM-D*`), security rules (`SWM-SR-*`) and mechanism
rows (`NNS-M*`) are not tasks and are not counted.

The ledger sentences in [docs/ROADMAP_STATUS.md](../ROADMAP_STATUS.md) and
[docs/CHANGELOG.md](../CHANGELOG.md) carry the same status with dates; this table is the map-level view.


## Engineering register (repository root)

Start here: the project ledger, the handoff notes, the security policy and the ground rules for working in this repository.

- [NEXUS Engine](../../README.md)
- [Project: NEXUS Engine (`nexus-engine`)](../../PROJECT.md)
- [NEXUS Engine — Agent Handoff Notes](../../HANDOFF.md)
- [CLAUDE.md — Secure Development Standards](../../CLAUDE.md)
- [Security Policy](../../SECURITY.md)
- [Contributing to NEXUS Engine](../../CONTRIBUTING.md)
- [Contributor Covenant Code of Conduct](../../CODE_OF_CONDUCT.md)
- [NEXUS Engine — Public Release Checklist (v0.1.0)](../../RELEASE_CHECKLIST.md)
- [NEXUS Engine — E2E Test Infrastructure (`TEST_INFRA.md`)](../../TEST_INFRA.md)
- [NEXUS Engine — E2E Test Suite Readiness Report (`TEST_READY.md`)](../../TEST_READY.md)
- [Credits and acknowledgments](../../CREDITS.md)
- [`third_party/`: licence texts of upstream projects](../../third_party/README.md)
- [Brainstormed feature & research notes (historical input)](../../Brainstormed.md)
- [Raw chat log (historical input, kept verbatim)](../../chatlogs.md)
- [Pull request template](../../.github/PULL_REQUEST_TEMPLATE.md)
- [CI workflows guide](../../.github/workflows/README.md)

## Superseded root specs (history, not claims)

The original planning documents, kept verbatim for history. Their roadmap numbers and labels are historical inputs, not statements about the shipped code; the live specs live in `docs/specs/`.

- [Old (deprecated) NEXUS Master Context & Handoff Guide — superseded by docs/specs/00](../../OldDeprecated_NEXUS_Master_Context_and_Handoff_Guide.md)
- [Old (deprecated) NEXUS Architecture & Tech Stack Spec — superseded by docs/specs/01](../../OldDeprecated_NEXUS_Architecture_and_Tech_Stack_Spec.md)
- [Old (deprecated) NEXUS Roadmap & Task Backlog — superseded by docs/specs/02](../../OldDeprecated_NEXUS_Roadmap_and_Task_Backlog.md)

## Documentation handbook

The documentation's own README, the change/coverage/security ledgers updated with every stream, release validation and the MCP gateway page.

- [NEXUS Engine Documentation Index (`docs/README.md`)](../README.md)
- [Changelog](../CHANGELOG.md)
- [NEXUS Engine roadmap status](../ROADMAP_STATUS.md)
- [NEXUS Engine — Scope Coverage Matrix](../COVERAGE.md)
- [Security Log (`docs/SECURITY-LOG.md`)](../SECURITY-LOG.md)
- [Fuzz targets and the hostile-file corpus (`UNX-SEC-02`)](../security/fuzzing.md)
- [GPU safety rules and VRAM guardrails](../security/gpu-safety-rules.md)
- [Runtime switches and settings compared with the desktop settings page (`CCR-2`)](../security/runtime-flags-settings-inventory.md)
- [Security and source audit 2026-12-05 (AUD-NEX ids, open findings checklist)](../security/audit-2026-12-05.md)
- [Runtime variables and flags: which ones the desktop can set (`CCR-2`)](../security/runtime-flags-settings-inventory.md)
- [Release Validation Runbook (M5)](../RELEASE-VALIDATION.md)
- [MCP gateway](../MCP-GATEWAY.md)

## Feature guides

One page per shipped feature: what it does, how to run it, and which guarantees are enforced in code.

- [Feature Specification: Comparative Benchmark Runner (`benchmarks/baseline-runner`)](../features/baseline-runner.md)
- [Benchmark records between peers without a gateway (NBS-34)](../features/benchmark-record-swarm.md)
- [`nbs_bench_swarm_routes.sh`: benchmark record routes in the real runtime](../commands/nbs-bench-swarm-routes.md)
- [`nbs_local_pick_check.sh`: smallest installed model that meets a minimum score](../commands/nbs-local-pick-check.md)
- [`csh_fit_check.sh`: adapter fit grades and search filters on a real runtime](../commands/csh-fit-check.md)
- [`csh_hub_check.sh`: the community hub client against a real hub](../commands/csh-hub-check.md)
- [`csh_keys_check.sh`: Windows line endings and the publisher key folder on a real runtime](../commands/csh-keys-check.md)
- [`csh_update_check.sh`: a newer version of an installed community item is announced, compared and used only when asked](../commands/csh-update-check.md)
- [Runtime flags and settings inventory](../security/runtime-flags-settings-inventory.md)
- [`csh_proof_check.sh`: signed test records of a real lesson and a real benchmark run travel with an adapter](../commands/csh-proof-check.md)
- [`csh_use_check.sh`: community items in use on a real runtime, with a real adapter against its merged model](../commands/csh-use-check.md)
- [`nbs_tally_check.sh`: verdicts and standing from public benchmark records](../commands/nbs-tally-check.md)
- [`nbs_hardware_export_check.sh`: scores per model and hardware class from signed records](../commands/nbs-hardware-export-check.md)
- [`nbs_evidence_check.sh`: evidence lines from signed benchmark results](../commands/nbs-evidence-check.md)
- [`nbs_decide_escalate_check.sh`: a second model for the unsure answers of `decide`](../commands/nbs-decide-escalate-check.md)
- [`compare_escalation.py`: is a second model worth asking on your questions?](../commands/compare-escalation.md)
- [`nbs_queue_decentral_check.sh`: queue order, claim winner and draws from signed records](../commands/nbs-queue-decentral-check.md)
- [`nbs_runtime_pick_routes.sh`: the runtime's model pick by minimum score](../commands/nbs-runtime-pick-routes.md)
- [Benchmark archive (`HistoryTest/benchmarks/`): full reports, metrics and zipped raw data per benchmark](../features/benchmark-archive.md)
- [Drive safeguards for sliced and larger-than-RAM models: the drive slowdown issue and the `storage_*` switches](../features/drive-safeguards.md)
- [NEXUS Desktop: peer swarm, big models, GPU offload, `.nxu` signing and Studio (tools that were command-line only)](../features/desktop-command-line-tools.md)
- [GPU safety: NEXUS never stalls the GPU that draws the screen](../features/gpu-safety.md)
- [Native audio input: Voxtral listens inside NEXUS (NRT-8)](../features/native-audio-input.md)
- [Native multi-step diffusion (NRT-7)](../features/native-multistep-diffusion.md)
- [Native Qwen3.5 / Qwen3.6: Gated DeltaNet (NRT-3)](../features/native-qwen35.md)
- [Elastic precision for MoE experts (NNS-9)](../features/neuro-synaptic-elastic.md)
- [Neuro-Synaptic diffusion step cache (`NNS-7`)](../features/neuro-synaptic-step-cache.md)
- [ThalamusMux: wake-on-packet intake for live sessions (NNS-8)](../features/neuro-synaptic-thalamus.md)
- [Public website (`site/`)](../features/public-website.md)
- [NEXUS Desktop (redesign): the Tauri app and its interface](../features/claude-desktop.md)
- [NEXUS Desktop Develop tab: board, checks, credits, routing](../features/develop-tab.md)
- [Several answers to one prompt](../features/alternatives.md)
- [Develop › Teams: a project's main chat and its subthreads on one page (Experimental)](../features/develop-teams.md)
- [Hand-off folder](../features/handoff-folder.md) and its [format](../files/nexus-handoff-format.md)
- [NEXUS Desktop: choose your IDE](../features/ide-chooser.md) and its file [`ide-choice.json`](../configuration/ide-choice-json.md)
- [Coordinator workflows: threads, messages, resource queues, rules, decisions](../features/coordinator-workflows.md)
- [Agent path locks: agents do not overwrite each other's files (SHP-1)](../features/agent-path-locks.md)
- [Task budgets: one limit for a run and everything it starts (SHP-14)](../features/task-budgets.md)
- [Durable turns: what a crash left open is held for review (SHP-11)](../features/durable-turns.md)
- [Turn checkpoints: save and put back the files of a checkout (SHP-2)](../features/turn-checkpoints.md)
- [Agent worktrees: a checkout of its own for an agent (SHP-3)](../features/agent-worktrees.md)
- [Overlap reports: where the plans of agents meet (SHP-4)](../features/overlap-reports.md)
- [Repository notes: what every agent here should know (SHP-5)](../features/repository-notes.md)
- [Review notes: notes on diff lines as one message (SHP-6)](../features/review-notes.md)
- [Sum up the day: memory proposals from the coordinator's notes (SHP-25)](../features/day-consolidation.md)
- [Session index: find agent sessions again (SHP-16)](../features/session-index.md)
- [Review service: the Quality hub over MCP (SHP-10)](../features/review-service.md)
- [Rewind and fork of a session or chat (SHP-9)](../features/rewind-and-fork.md)
- [Test rail: live test results beside the work (SHP-8)](../features/test-rail.md)
- [nexus teleport: move a checkout to another of your machines (SHP-18)](../commands/nexus-teleport.md)
- [Command catalog: one table for the terminal, MCP and the palette (SHP-22)](../features/command-catalog.md)
- [Automations: approved steps with limits (SHP-20)](../features/automations.md)
- [Usage limit: switch with the saved context or stay (SHP-15)](../features/usage-limit-switch.md)
- [Needs you: one list of what waits for you (SHP-19)](../features/needs-you.md)
- [UI mods: declarative additions to the Develop tab (SHP-21)](../features/ui-mods.md)
- [Demo mode on a scripted backend (SHP-23)](../features/demo-mode.md)
- [Workflow-v1 job records: contract, leases, approvals and what is not built](../features/workflow-v1-runtime.md)
- [Quality hub: security, optimization and latency auditor; universal sub-panel views](../features/quality-hub.md)
- [Desktop Command Center (`deprecated/`) — F-29 · F-30 · F-31](../features/desktop-app.md)
- [Feature Specification: TypeScript MCP Gateway (`packages/mcp-gateway`)](../features/mcp-gateway.md)
- [Feature Documentation: Data Airlock Interceptor & Query Engine (`crates/nexus-airlock`)](../features/nexus-airlock.md)
- [Feature Specification: Developer CLI (`packages/nexus-cli`)](../features/nexus-cli.md)
- [nexus-detect: safe acquisition, format sniffing and header readers](../features/nexus-detect.md)
- [Feature Specification: Zero-Copy Universal IR Inspector (`crates/nexus-ir`)](../features/nexus-ir.md)
- [Native Ollama / GGUF / SafeTensors Ingestion and Compiler (F-21)](../features/nexus-ollama.md)
- [Big-model slicing, dynamic slicing and sliced fusing (2026-11-29)](../features/big-model-slicing.md)
- [Sweep modes and configurable retrieval (2026-11-30)](../features/sweep-modes.md)
- [Rubik's Cube runtime: layer-slice lattice and cube scheduler (2026-11-30)](../features/rubiks-cube-runtime.md)
- [Mid-prompt injection on every runtime, proxy and desktop (MPI, 2026-12-01)](../features/mid-prompt-injection.md)
- [Neuro-Synaptic activation gate and profiler, NNS-0/NNS-1 (2026-11-30)](../features/neuro-synaptic-gate.md)
- [Omnimodal generative cortex: tiled and tiny decoding, patch-convergence profiler, OGEC-1/OGEC-2 (2026-12-01)](../features/omnimodal-generative-cortex.md)
- [Neuro-Synaptic exact reuse caches, NNS-4 (2026-12-01)](../features/neuro-synaptic-reuse-cache.md)
- [Neuro-Synaptic `.nxn` profiles, NNS-6 (2026-12-01)](../features/neuro-synaptic-nxn.md), [format](../files/nxn-format.md), [command](../commands/nxn.md)
- [Neuro-Synaptic elastic adaptive gating (`NNS`)](../features/neuro-synaptic-elastic.md)
- [Neuro-Synaptic step cache (`NNS`)](../features/neuro-synaptic-step-cache.md)
- [Neuro-Synaptic thalamus router (`NNS`)](../features/neuro-synaptic-thalamus.md)
- [Native audio input (`NRT`)](../features/native-audio-input.md)
- [Native multi-step diffusion (`OGEC` / `NRT`)](../features/native-multistep-diffusion.md)
- [Native Qwen 3.5 architecture support (`NRT`)](../features/native-qwen35.md)
- [GPU safety & VRAM protection](../features/gpu-safety.md)
- [NEXUS Desktop command-line tools](../features/desktop-command-line-tools.md)
- [Public documentation website (`site/`)](../features/public-website.md)
- [Visual Lab of the public website: labs that run a model taken from the code](../features/site-visual-lab.md)
- [Growth limits: parameter cap, storage cap, free-space floor (2026-11-30)](../features/growth-limits.md)
- [Model growth: grow a .nxm model from smaller models (2026-11-30)](../features/model-growth.md)
- [grow and grow-scan commands (2026-11-30)](../commands/grow.md)
- [Growth limits: parameter cap, storage cap and free-space floor (2026-11-30)](../features/growth-limits.md)
- [growth-limits command (2026-11-30)](../commands/growth-limits.md)
- [Licence detection, grow/merge licence inheritance and runtime licence pools, LIC plan (2026-12-05)](../features/licence-detection-and-pools.md)
- [licence-detect command (2026-12-05)](../commands/licence-detect.md)
- [licence-pool command (2026-12-05)](../commands/licence-pool.md)
- [growth-limits.json configuration (2026-11-30)](../configuration/growth-limits.md)
- [`.nxu` model updates: signed, data-only LoRA deltas (2026-11-30)](../features/nxu-updates.md)
- [update command: sign, verify, inspect `.nxu` (2026-11-30)](../commands/update.md)
- [Passive (background) training (2026-11-30)](../features/passive-training.md)
- [Per-model automatic training settings (2026-12-01)](../features/auto-tuning.md)
- [Fit predictor and Q8 kernel lab, experimental (2026-12-05)](../features/fit-predictor.md)
- [Fit predictor: predicted against measured speeds (2026-12-26)](../reports/fit-predictor-measured.md)
- [File checkers for agents and the Develop tab (2026-12-26)](../features/file-checkers.md)
- [File checker results, format](../files/checker-results.md)
- [Command: cli-golden.py, golden outputs of the command line tools](../commands/cli-golden.md)
- [Media job planner: will this picture run here and how long, opt-in hook around real pictures, streamed load, sliced attention and fast kernels (LTX-E1..E4, E28..E30, E32, 2026-12-22)](../features/media-job-planner.md)
- [Media job planner: will this picture run here and how long, opt-in hook around real pictures, streamed load, sliced attention and fast kernels (LTX-E1..E4, E6, E28..E30, E32, E33, 2026-12-26)](../features/media-job-planner.md)
- [Media recipes: ways to make a picture, a clip or music as data (LTX-E12, 2026-12-26)](../features/media-recipes.md)
- [Media recipes: the file format](../files/media-recipes.md)
- [The assistant's media queue: `nexus --media URL` (LTX-E14, 2026-12-26)](../features/media-assistant-queue.md)
- [Stored files in NEXUS Desktop's Studio (LTX-D2, 2026-12-26)](../features/studio-assets.md)
- [Measuring on a PC: cells that can be compared (LTX-X4, 2026-12-26)](../guides/measuring-on-a-pc.md)
- [Studio recipes and memory plan in NEXUS Desktop (LTX-D1, LTX-E7, 2026-12-26)](../features/studio-recipes.md)
- [CPU kernel modes and batched Q8_0 kernel, RTM-5..7 (2026-12-05)](../features/cpu-kernel-modes.md)
- [Differential privacy for training (2026-12-01)](../features/differential-privacy.md)
- [Adapter generations applied at model load (2026-12-01)](../features/adapter-generations.md)
- [Network training over the swarm (2026-12-01)](../features/network-training.md)
- [network-training command (2026-12-01)](../commands/network-training.md)
- [network-training.json configuration (2026-12-01)](../configuration/network-training.md)
- [generations command (2026-12-01)](../commands/generations.md)
- [Adapter generations store (2026-12-01)](../files/adapter-generations-store.md)
- [Robust local aggregation of `.nxu` updates (2026-11-30)](../features/robust-aggregation.md)
- [Compressed `.nxu` transport and round deltas (2026-11-30)](../features/compressed-updates.md)
- [passive command (2026-11-30)](../commands/passive.md)
- [nexus-fit command, experimental (2026-12-05)](../commands/nexus-fit.md)
- [latency_lab harness, test tooling (2026-12-06)](../commands/latency-lab.md)
- [Latency fast paths (2026-12-06)](../features/latency-fast-paths.md)
- [Suffix drafter and draft policy, BSL-1/2 (2026-12-13)](../features/suffix-drafter.md)
- [Epoch claim worker pool, BSL-5 (2026-12-13)](../features/epoch-claim-pool.md)
- [Decode step clock, BSL-8 (2026-12-13)](../features/step-clock.md)
- [Served-answer identity check, BSL-19 (2026-12-13)](../commands/bsl19-serve-identity.md)
- [Decaying hot-expert tier and expert profile, BSL-9/10/12 (2026-12-13)](../features/expert-tier.md)
- [Qwen3.5 batched prefill, recurrent rollback and MTP self-drafter, BSL-4 (2026-12-13)](../features/mtp-drafter.md)
- [Lossy route tail skip for MoE models run from disk, BSL-13 (2026-12-13)](../features/route-tail-skip.md)
- [Picture prompts in the prefix cache, BSL-17 (2026-12-13)](../features/prefix-media.md)
- [Expert profile builder, BSL-10 (2026-12-13)](../commands/bsl10-profile.md)
- [Feature Documentation: Context Packer, KV-Prefix Stabilizer & Working Memory Scrubber (`crates/nexus-packer`)](../features/nexus-packer.md)
- [Feature Specification: Ollama HTTP/SSE Reverse Proxy & Verifier (`crates/nexus-proxy`)](../features/nexus-proxy.md)
- [Local request gate: who may call the local services](../features/local-request-gate.md)
- [Native `.nexus` Inference Runtime (F-23)](../features/nexus-runtime.md)
- [Feature Documentation: Unified State & Hybrid Retrieval Store (`crates/nexus-store`)](../features/nexus-store.md)
- [Feature Specification: Portable CPU SIMD & WGPU Ternary Kernels (`crates/nexus-ternary-kernels`)](../features/nexus-ternary-kernels.md)
- [P2P-AI profile of nexus-proxy and nexus-runtime](../features/p2p-ai-profile.md)
- [Feature Specification: P2P-AI Flow Core, Multi-Copy Trace Viewer, OpenAI Tool Calling & Speculative Decoding (`NX-P8`, `NX-P9`, Phase A, `N3`)](../features/p2p-flows-and-tool-calling.md)
- [SignPath signing of the Windows installer](../features/signpath-signing.md)
- [Unified container loader (`.nexus` v1 and `.nxm` v2)](../features/unified-container-loader.md)
- [`.dbrt` model container in the native engine (`DBRT-NX-1`)](../features/dbrt-container.md)
- [Feature Specification: `.nxm` v2.1 Composite Containers, Isolated Helper Backends & Model Production (`UNX-P2`..`UNX-P9`)](../features/unx-composite-and-production.md)
- [Tag routes of the runtime (UNX-API-01)](../features/unx-tag-routes.md)
- [Cogentic proof-discovery harness (`CG-01`)](../features/nexus-cogentic.md)
- [NEXUS Desktop: model intake (drag and drop, Browse files, Browse folder) and real chat pictures (2026-11-30)](../features/desktop-model-intake.md)
- [NEXUS Desktop on the native NEXUS runtime: chat, training, adapters, growth and `.nxu` tools (2026-11-30)](../features/desktop-native-runtime.md)
- [Answer confidence (top-1 probability signal)](../features/answer-confidence.md)
- [CPU topology and measured memory bandwidth in the hardware profile](../features/cpu-topology-and-bandwidth.md)
- [Fourth mode capability verification (FM-V)](../features/fourth-mode-verification.md)
- [Fourth mode slice swarms, sweeps and grid rows (Domains I-II, 2026-12-07)](../features/fourth-mode-swarm-sweeps.md)
- [Fourth mode hardware primitives and remaining Domain I-II rows (2026-12-08)](../features/fourth-mode-hw-primitives.md)
- [Fourth mode deep grids Domains 1-2, CAP-1861..3860 (2026-12-08)](../features/fourth-mode-deep-i-ii.md)
- [Fourth mode Domains IX–X: typed output, compute traps, proof receipts and provenance](../features/fourth-mode-typed-output-provenance.md)
- [Zero-knowledge audit disclosure (fourth mode CAP-396, Groth16)](../features/zk-audit-disclosure.md)
- [One memory budget across loaded models (RTM-9)](../features/model-residency-budget.md)
- [SQLite-NX fourth-mode embedded database engine (Domain VII)](../features/sqlite-nx.md)
- [Compressed KV pages: FP16 and int8 with centered keys (opt-in, `RTM-8` / `AR-21`)](../features/kv-store.md)
- [Local diagnostics log (DIAG-1, DIAG-4, DIAG-5)](../features/local-diagnostics.md)
- [Local-only HTTP: one shared client for servers on this computer, with no proxy and no redirect](../features/local-only-http.md); its check [`check_local_http.py`](../commands/check-local-http.md) and the [reviewed list](../files/local-http-reviewed.md)
- [Who may call the local services: one check in front of every route of proxy, runtime and router9](../features/local-request-gate.md)
- [Model-load singleflight (`AR-01`)](../features/model-load-singleflight.md)
- [Native Gemma 4 E2B/E4B and 26B-A4B (NRT-3)](../features/native-gemma4.md)
- [Native LFM2: gated short convolutions (NRT-3)](../features/native-lfm2.md)
- [Feature: `nexus` terminal coding agent (CLI-2)](../features/nexus-agent-cli.md)
- [.nxm v2 per-segment encryption (fourth mode CAP-028)](../features/nxm-segment-encryption.md)
- [NEXUS stage worker for P2P-AI split sessions (ADR-038 phase E4)](../features/p2pg-stage-worker.md)
- [Project memory snapshot (`docs/project-memory/`)](../features/project-memory-snapshot.md)
- [Public diagnostics summaries (DIAG-6)](../features/public-diagnostics.md)
- [9router routing in NEXUS (`nexus-router9`, Experimental)](../features/router9.md)
- [Settings export, import and share codes](../features/settings-export-and-share.md)
- [Swarm grants (P2P-AI ADR-038 E10 / E9d)](../features/swarm-grants.md)
- [NXWP exact weight packing (`nexus-weightpack`, opt-in)](../features/weightpack.md)
- [Native K-quant and BF16 kernels (`NFL-2`, opt-in)](../features/native-kquant-kernels.md)
- [Shared P2P-AI desktop core and owner-local P2P control routes](../features/nexus-p2p-core.md)
- [Cognitive workspace: branchable database and KV anchors (fourth mode)](../features/cognitive-workspace.md)
- [Latent thought bus (fourth mode CAP-543)](../features/latent-thought-bus.md)
- [Per-request SLA contract envelope (fourth mode CAP-545)](../features/sla-contract-envelope.md)
- [Multi-agent coordination on the task graph (fourth mode CAP-418..420)](../features/agent-coordination.md)
- [.nxrepro replay capsule (fourth mode CAP-426)](../features/nxrepro-capsule.md)
- [Kernel mount probe (fourth mode CAP-436)](../features/kernel-mount-probe.md)
- [Priority QoS lanes (fourth mode CAP-424)](../features/qos-lanes.md)
- [Idle suspension of model weights (fourth mode CAP-421)](../features/idle-suspension.md)
- [RAM ceiling for slice plans (fourth mode CAP-423)](../features/ram-ceiling.md)
- [User interrupt that keeps the model state (fourth mode CAP-411)](../features/user-interrupt.md)
- [Loop and stagnation escape for tool agents (fourth mode CAP-430)](../features/stagnation-escape.md)
- [Cross-slice uncertainty and divergence scoring (fourth mode shared quality)](../features/divergence-scoring.md)
- [Power-budget scaling from live hardware headroom (fourth mode shared quality)](../features/power-budget.md)
- [Live telemetry stream (fourth mode shared quality)](../features/telemetry-stream.md) and its [`telemetry tail` command](../commands/telemetry-tail.md)
- [Hardware proprioception vector p_hw (fourth mode CAP-407)](../features/proprioception-vector.md)
- [Sleep-cycle counterfactual dreaming (fourth mode CAP-410)](../features/sleep-cycle-dreaming.md)
- [Fourth mode Domain XI base capabilities: CAP-405, 409, 412, 415, 416, 422, 425, 427-429, 431-434, 437, 438, 440](../features/fourth-mode-domain-xi-base.md)
- [Fourth mode Domain XIV developer API: CAP-530, 549, 551](../features/fourth-mode-domain-xiv-api.md)
- [Fourth mode shared deep-grid harness](../features/fourth-mode-deep-grid-harness.md)
- [C2PA test fixtures](../../crates/nexus-runtime/tests/fixtures/c2pa/README.md)
- [Golden tool prompts for the models' own tool-call formats](../../crates/nexus-runtime/tests/golden/tool_prompts/README.md)
- [Structured output: response_format and Ollama format (UNX-RUN-05)](../features/structured-output.md)
- [Multi-tenant namespace and key isolation (fourth mode shared quality)](../features/tenant-isolation.md)
- [Fourth mode Domain XI profile rows](../features/fourth-mode-domain-xi-profiles.md)
- [Fourth mode Domains III-V: backbones, growth, assimilation](../features/fourth-mode-backbones-growth-assimilation.md)
- [Live 3D neural firing view (fourth mode CAP-114)](../features/neural-firing-view.md)
- [Fourth mode Domain VIII: MCP-NX tool layer](../features/mcp-nx.md)
- [Fourth mode Domains XII-XIII: world state and software agents](../features/fourth-mode-world-state-and-software-agents.md)
- [Fourth mode Domain XIV endpoints: state patches, debugger, tuner, atlas, NEXUS-Wire, polyglot gateway](../features/fourth-mode-domain-xiv-endpoints.md)
- [Native tool calls (NRT-6 per-family tool-call parsing)](../features/native-tool-calls.md)
- [Mesh egress check (one secret check for every outbound peer text path)](../features/mesh-egress.md)
- [One memory budget across loaded models (RTM-9)](../features/model-residency-budget.md)
- [Document conversion: office, PDF and e-book files to Markdown in an isolated helper (NTI-45)](../features/document-conversion.md)
- [Develop › Teams: a project's chats at a glance](../features/develop-teams.md)
- [fast-anything: the pinned in-repo fork and `nexus fast` (NTI-19, NTI-40..44: Develop Speed up card, MCP catalog, installers, porting eval)](../features/fast-anything.md)
- [`nexus pack`: one project folder packed into one model-ready file, secrets kept out (NTI-5)](../features/nexus-pack.md)
- [Notebook: answers from picked catdb sources with system-checked citations (NTI-107)](../features/notebook.md)
- [Command risk tiers: a model cannot approve its own `rm -rf` or force-push (NTI-81)](../features/command-risk.md)
- [Approval-surface audit: raw action first and whole, written text labelled (NTI-69)](../research/nti69-approval-surfaces.md)
- [Held tool calls: "Ask me first" for MCP gateway tools, approved only in the native dialog (NTI-86)](../features/held-tool-calls.md) and [its two checks with real services](../commands/nti86-held-checks.md)
- [`nexus-render`: render one page with JavaScript for site learning (NTI-11)](../commands/nexus-render.md)
- [Post-quantum TLS (aws-lc-rs, X25519MLKEM768 first) and hybrid Ed25519 + ML-DSA-65 `.nxu` signatures (NTI-92, NTI-91)](../features/post-quantum-tls.md)
- [Hybrid Ed25519 + ML-DSA-65 signatures for lesson bundles, archives, snapshot manifests, site bundles and embodied packs (NTI-106)](../features/hybrid-signatures.md)
- [Agent roster: specialist roles imported as data, suggested per task (NTI-12)](../features/agent-roster.md)
- [Agent memory contract: remember / recall / rollback / search on `nexus-catdb mcp` (NTI-58)](../features/agent-memory.md)
- [Other agents' transcripts in catdb: opt-in, redacted, search and lessons (NTI-84, NTI-46)](../features/agent-transcripts.md)
- [Browser agent: a local model drives a throw-away browser, risky actions need a yes (NTI-10)](../features/browser-agent.md)
- [LM Studio-compatible REST API on the native runtime, opt-in (NTI-14)](../features/lmstudio-api.md)
- [LM Studio-style model management in NEXUS Desktop: Discover, downloads, shelf, My Models, chat split view and blind compare (NTI-31..37, NTI-66)](../features/lm-studio-model-management.md); shelf file [`model-shelf.json`](../files/model-shelf.md) and its builder [`nti33_shelf_build.py`](../commands/nti33-shelf-build.md)
- [`nexus get` command (NTI-129)](../commands/nexus-get.md)
- [Import-and-load gate for local model files (NTI-128)](../commands/nti128-import-gate.md)
- [LocalAI gallery collection file (NTI-124)](../files/localai-collection.md) and [its build command](../commands/nti124-localai-collection.md)
- [ChatML template fidelity: system turn and thinking prefix from the model's own template (TWL-4b)](../features/chat-template-fidelity.md)
- [Native rerank: cross-encoder rerankers, Jina v2 and ModernBERT encoders (PRC-14)](../features/native-rerank.md)
- [Decision primitives (`nexus-runtime decide`, NXDB-27)](../features/decision-primitives.md)
- [Fourth mode Domain XIV: API-shape columns 1, 13 and 23](../features/fourth-mode-xiv-api-shape.md)
- [Evidence gate](../features/evidence-gate.md)
- [Local request gate: who may call the runtime, the proxy and the router](../features/local-request-gate.md)
- [Guard override TTL](../features/guard-override-ttl.md)
- [IQ quant dequant](../features/iq-quant-dequant.md)
- [mDNS DNS-SD](../features/mdns-dns-sd.md)
- [Community sharing hub: share packages, LoRA fit grades (CSH)](../features/community-sharing-hub.md)
- [Autonomous distillation and LoRA jobs (DST, LTS)](../features/autonomous-distillation.md)
- [A2A client (`nexus a2a`)](../features/a2a-client.md)
- [A2A protocol support](../features/a2a-protocol-support.md)
- [LAN discovery wiring](../features/lan-discovery-wiring.md)
- [Quantization drift bounds](../features/quantization-drift-bounds.md)
- [Egress allow-list](../files/egress-allowlist.md)
- [LAN TOFU pinning](../features/lan-tofu-pinning.md)
- [Tool prompt golden files](../../crates/nexus-runtime/tests/golden/tool_prompts/README.md)
- [Accuracy modes: best-of-N candidates in the work loop and LCB accuracy modes (ACC-1..4)](../features/accuracy-modes.md) and [the retest of dropped items](../research/accuracy-retest-dropped-items.md)
- [NXDB store chat context (NXDB-39)](../features/nxdb-chat-context.md), [its chat eval](../commands/nxdb-chat-eval.md) and [`nxdb.json`](../configuration/nxdb-json.md)
- [Tool, MCP-server and app catalog with licences (NTI-22/61)](../features/tool-catalog.md)
- [`nexus-catalog` command](../commands/nexus-catalog.md)
- [`registry/catalog/` data files](../files/tool-catalog.md)
- [Plan files: a `nexus` run keeps its plan after compaction and resume (NTI-49)](../features/plan-files.md)
- [Agent Skills import into catdb, scripts listed never run (NTI-26)](../features/skill-import.md)
- [Runbook team templates: `nexus team` deploys a playbook as Develop plan items (NTI-55)](../features/runbook-team-templates.md)
- [NTI-76 role routing study: held-out set, lexical and small-LLM pickers](../research/nti76-role-routing-study.md)
- [NTI-47 scanned-PDF OCR study: Tesseract 5 vs ocrs](../research/nti47-ocr-study.md)
- [NTI-60 front matter study: rules vs local model with grounding](../research/nti60-front-matter-study.md)
- [NTI-53 explain layer study: outline marks checked against mutants](../research/nti53-explain-layer-study.md)
- [NTI-53 explain outline of the NTI-84 commit (for owner review)](../research/data/nti53-outline-nti84.md)
- [NTI-65 notebook study: cited answers from picked sources](../research/nti65-notebook-study.md)
- [`nexus lean`: Lean 4 proof checker, MCP tool and Cogentic receipts (NTI-23, NTI-51)](../features/lean-checker.md)
- [`nexus --challenge`: frozen challenge and independent checkers for agent runs (NTI-52)](../features/nexus-challenge.md)
- [`nexus run-code`: run a chat code block in the sandbox after a yes (NTI-64)](../features/nexus-run-code.md)
- [`nexus schedule`: scheduled agent tasks, local only (NTI-63)](../features/nexus-schedule.md)
- [`nexus usage`: token and cost ledger view (NTI-20)](../features/nexus-usage.md)
- [REA as a supported developer tool: setup and rules (NTI-16)](../features/rea-developer-tool.md)
- [Native Gemma 3n text and audio (PRC-21b)](../features/native-gemma3n.md)
- [Native guard model (`nexus-runtime guard`, NXDB-9c)](../features/native-guard-model.md); command page [`nexus-runtime guard`](../commands/nexus-runtime-guard.md)
- [Native SDXL text-to-image (PRC-20)](../features/native-sdxl.md)
- [Native Sana-Sprint: 1,024-pixel pictures in two steps, first diffusion transformer (LTX-E31, LTX-E33, 2026-12-26)](../features/native-sana.md)
- [Prompt-prefix KV kept on disk (NXDB-32)](../features/prefix-disk-cache.md)
- [Basalt optimizations plan (`BSL-*`)](BASALT-OPTIMIZATIONS-PLAN.md); upstream tracker [`basalt_upstream.py`](../commands/basalt-upstream.md) and pin file [`third_party/basalt.UPSTREAM.json`](../files/basalt-upstream-pin.md)
- [Fourth mode Domain XIV: `slices/pin` and `convert/linearize-ssm` (grid endpoints 3 and 39)](../features/fourth-mode-xiv-pin-linearize.md)
- [Fourth mode Domain XIV: engine quality columns (6, 8, 14, 16, 17, 19)](../features/fourth-mode-xiv-engine-qualities.md)
- [NEXUS Desktop "P2P-AI Network" workspace (E6, E7; PRC-F-16/17)](../features/p2p-ai-network-workspace.md)
- [Develop board "Converge": compare the code with the plan items, add what is left (NTI-82)](../features/develop-converge.md)
- [Develop events: wait for a change instead of polling, cursors `INSTANCE:SEQ` (SHP-13)](../features/develop-events.md)
- [Local merge queue: threads offer commits, one approved check per group, the person lands (SHP-24)](../features/merge-queue.md)
- [Develop tab, view "Teams": the chats of a project on one page, and a chat that merges their files](../features/develop-teams.md)
- [CLI workers: hand a board item to Qwen Code, Codex or Claude Code with a token budget (NTI-112)](../features/cli-workers.md)
- [`nexus explain`: explain outline of a large diff, where to look first (NTI-108)](../features/explain-outline.md)

## Command reference

One page per user-facing command or script: usage, inputs, outputs and the security notes that go with it.

- [Command Reference: `nexus-benchmark` (`baseline-runner`)](../commands/baseline-runner.md)
- [Command Reference: `scripts/bench_archive.py` (benchmark archive)](../commands/bench-archive.md)
- [Command reference: Rubik's Cube benchmark matrix](../commands/cube-bench-report.md)
- [`nexus-stuns`: NEXUS public STUN server, rendezvous directory, relay and server-list signer](../commands/nexus-stuns.md)
- [`scripts/real/ogec_sd_decode_check.sh`](../commands/ogec-sd-decode-check.md)
- [Site tools: `build.mjs`, `check.mjs`, `serve.mjs`, `vendor.mjs`, `capture.mjs`](../commands/site-tools.md)
- [`nexus-gpu-bench`: list GPUs per backend and compare backends](../commands/nexus-gpu-bench.md)
- [Site publication rules (`site/tools/lib/docs.mjs`, `site/.vercelignore`, `site/vercel.json`)](../files/site-publication-rules.md)
- [GPU safety rules (standing, for all GPU code)](../security/gpu-safety-rules.md)
- [Runtime flags and settings parity inventory (`CCR-2`)](../security/runtime-flags-settings-inventory.md)
- [Selectable GPU backends: wgpu default, CubeCL wgpu / CUDA / ROCm HIP (`MDC-19`)](../features/gpu-backends.md)
- [Rubik's Cube runtime benchmarks (RCR-14), 2026-12-01](../reports/20261201-rubiks-cube-benchmarks.md)
- [Command reference: `nexus-develop` (Develop board and MCP server)](../commands/nexus-develop.md)
- [Command Reference: tagger accuracy report over the pinned corpus (`UNX-QA-02`)](../commands/unx-qa02-evaluate.md)
- [Command Reference: lockfile advisory, KEV and secret scan (`UNX-SEC-11`)](../commands/advisory-scan.md)
- [Run log: advisory scan verdicts with dates, targets and findings](../qa/advisory-scan-log.md)
- [Command Reference: the public digest test corpus, automated (`UNX-QA-01`)](../commands/verify-qa01-corpus.md)
- [Command Reference: one conformance suite per claimed task (`UNX-QA-03`)](../commands/conformance-suite.md)
- [File reference: the licence flag table and the licence summary (`UNX-SEC-09`)](../files/unx-license-flag-table.md)
- [Command Reference: desktop requirements contract check (`UNX-DSK-08`)](../commands/verify-dsk08-requirements.md)
- [Command Reference: page 05 §9 matrix, automated (`UNX-CON-08`)](../commands/verify-con08-matrix.md)
- [Decision record: who renders chat templates and parses tool calls (`UNX-API-15`)](../architecture/chat-template-and-tool-call-rendering.md) and its automated proof ([command reference](../commands/verify-api15-decision.md))
- [Table confirmations for the four remaining fingerprint families (`UNX-DET-03`)](../qa/unx-det03-table-confirmations.md)
- [Converter sandbox escape review (`UNX-SEC-03`)](../qa/unx-sec03-escape-review.md)
- [Real-run verification: status vocabulary, evidence rules and feature registration (W8)](../qa/real-run/README.md)
- [Real-run bug ledger (`RRB-nnn`)](../qa/real-run/bug-ledger.md)
- [Mock and placeholder audit, 2026-11-29: fabricated values and unearned ticks, with fix status](../qa/mock-audit-2026-11-29.md)
- [Real media production, content gate, provenance mark and output quarantine](../features/real-media-production.md)
- [Child-safety broad screen switch and the always-on core (2026-12-13)](../features/child-safety-broad-screen.md)
- [Native vision: Gemma 3 sees pictures inside NEXUS (`NRT-1`)](../features/native-vision.md)
- [Native embeddings: real embedding models inside NEXUS (`NRT-2`)](../features/native-embeddings.md)
- [Native training: LoRA adapters trained inside NEXUS (`NRT-9`)](../features/native-training.md)
- [Native DeepSeek: multi-head latent attention and DeepSeek MoE (`NRT-3`)](../features/native-deepseek.md)
- [Direct model loading: GGUF, safetensors, Ollama and LM Studio models without converting (`NFL-1`)](../features/direct-model-loading.md)
- [merge-probe command: checks a model built from other models against its sources (`NXDB-96`; 2026-12-26)](../commands/merge-probe.md)
- [`nexus-runtime train-lora` and `run --adapter`](../commands/train-lora.md)
- [Native production backends: merge, LoRA merge, quantise, CPU train](../features/native-production-backends.md)
- [Serving runtime: paged KV cache, stepwise sessions, speculative decoding](../features/serving-runtime.md)
- [Real-run test and validation plan for engine and desktop (2026-11-28, planned)](../qa/real-run-test-plan.md)
- [fetch-models command (real-run test model downloader)](../commands/fetch-models.md)
- [`scripts/real/fetch_wikitext_eval.py`: evaluation text for Neuro-Synaptic tests](../commands/fetch-wikitext-eval.md)
- [Command Reference: build all binaries and the desktop installers (`build-all`)](../commands/build-all.md)
- [Command reference: local HTTP inference measurements](../commands/benchmark-http.md)
- [Command reference: native CPU measurements](../commands/benchmark-native.md)
- [`build-gateway-bundle` - bundle the MCP gateway for the desktop apps](../commands/build-gateway-bundle.md)
- [`claude-rust/scripts/package.mjs` - make the Tauri variant's installers](../commands/claude-rust-package.md)
- [`claude-rust` - build, test and start NEXUS Desktop (Rust and Tauri 2 variant)](../commands/claude-rust.md)
- [`claude-ui` - build and test the shared NEXUS Desktop interface](../commands/claude-ui.md)
- [`scripts/desktop-sbom.mjs` - SBOM for a NEXUS Desktop installer](../commands/desktop-sbom.md)
- [Root desktop commands - `npm run desktop:test`, `make desktop` and the other desktop targets](../commands/desktop-scripts.md)
- [`scripts/docs-tests.py` - run the five documentation tests directly](../commands/docs-tests.md)
- [`scripts/script-sweep.py` - run every offline-safe script and check its exit code](../commands/script-sweep.md)
- [`external-signing.mjs` - check installers signed by SignPath](../commands/external-signing.md)
- [`claude-rust/scripts/fido-signing-key.py`: a signing key only your FIDO2 security key can unlock](../commands/fido-signing-key.md)
- [`scripts/gen-container-token.sh` — generate the container bearer token secret](../commands/gen-container-token.md)
- [`scripts/history_test.py` - record and check test runs in `HistoryTest/`](../commands/history-test.md)
- [`scripts/mend_conflicts.py` - mend the append-only logs after a merge and check for conflict markers (LTX-X1)](../commands/mend-conflicts.md)
- [`scripts/rust_toolchain.py` - check the pinned Rust release: exact, in use, and not behind the newest stable release (2026-12-22)](../commands/rust-toolchain.md)
- [`scripts/real/media_plan_cells.py` and `media_plan_probe` - measure real pictures and fit the planner's law (LTX-E5)](../commands/media-plan-cells.md)
- [`scripts/research/ltx_e31_sana_step0.py` - Sana against SD-Turbo in the reference code (LTX-E31 step 0)](../commands/ltx-e31-sana-step0.md)
- [`site/tools/check-ecosystem.mjs` - checks the links between the public NEXUS sites, offline or live](../commands/site-check-ecosystem.md)
- [`site/tools/browse.mjs` - opens every page of the public site in a real browser, desktop and phone](../commands/site-browse.md)
- [`site/tools/check-pages.mjs` - checks the guides, tutorials and examples of the public site against the code](../commands/site-check-pages.md)
- [`site/tools/check-labs.mjs` - checks that every Visual Lab follows the code it names](../commands/site-check-labs.md)
- [Command Reference: `nexus-cli`](../commands/nexus-cli.md)
- [Command Reference: `nexus-ir`](../commands/nexus-ir.md)
- [Command Reference: `nexus-proxy`](../commands/nexus-proxy.md)
- [Command Reference: `nexus-ternary`](../commands/nexus-ternary.md)
- [Command Reference: `scripts/p2p-runtime-parity-gate.py` & `nexus-ollama` Container Subcommands](../commands/p2p-runtime-parity-gate.md)
- [`scripts/unx-fetch-headers.py` - header-only fixtures for the structural fingerprints](../commands/unx-fetch-headers.md)
- [`scripts/unx-plan-check.py` - consistency check for the unified `.nxm` plan](../commands/unx-plan-check.md)
- [`scripts/verify-registry-attestations.py` - cryptographic attestation & policy gate for public registries](../commands/verify-registry-attestations.md)
- [`benchmarks/cube_bench_report.sh` - Rubik's Cube benchmark report (`RCR-14`)](../commands/cube-bench-report.md)
- [`nexus-runtime elastic` - elastic neuro-synaptic command](../commands/elastic.md)
- [`nexus-stuns` - STUN transport helper command (`SWM`)](../commands/nexus-stuns.md)
- [`ogec-sd-decode-check` - OGEC Stable Diffusion decode verifier](../commands/ogec-sd-decode-check.md)
- [`site/tools/` - public website build, check, serve, vendor and capture tools](../commands/site-tools.md)
- [`nexus-runtime diag-collect`](../commands/diag-collect.md)
- [`scripts/gen-provider-catalog.py` — regenerate the Connections provider presets](../commands/gen-provider-catalog.md)
- [`nexus-ollama compile`](../commands/nexus-ollama-compile.md)
- [`nexus-router9` (Experimental)](../commands/nexus-router9.md)
- [`nexus-settings`](../commands/nexus-settings.md)
- [`nexus-weightpack` — exact (lossless) model-weight packer, opt-in](../commands/nexus-weightpack.md)
- [Command reference: `nexus` (terminal coding agent)](../commands/nexus.md)
- [`nexus-docconv`: convert one document to Markdown in an isolated helper (NTI-45)](../commands/nexus-docconv.md)
- [`scripts/vendor/fast_anything_sync.py`: keep the fast-anything fork in step with upstream (NTI-19)](../commands/fast-anything-sync.md)
- [`scripts/vendor/agency_agents_sync.py`: keep the pinned agent roster in step with upstream (NTI-12)](../commands/agency-agents-sync.md)
- [`nexus-browse`: run the native browser agent from the terminal (NTI-10)](../commands/nexus-browse.md)
- [`nexus-share`: pack, verify, install share packages and grade LoRA fit (CSH)](../commands/nexus-share.md)
- [`nexus share`: community packages from the main CLI (CSH-11)](../commands/nexus-share-cli.md)
- [`nexus-distil`: plans, ledger and LoRA job records (DST)](../commands/nexus-distil.md)
- [`nexus-runtime distil`: one distillation run (DST)](../commands/distil.md)
- [`nexus-runtime distil-auto`: choose the pair by proof and run (DST)](../commands/distil-auto.md)
- [`scripts/real/dst_rows_gsm8k.py`: rows for real distillation runs, the same bytes on every machine (DST)](../commands/dst-rows-gsm8k.md)
- [`scripts/real/dst_long_lesson.py`: one long lesson judged by a rule fixed beforehand (DST-14)](../commands/dst-long-lesson.md)
- [`scripts/real/dst_effect_real.sh`: benchmark scores before and after a real lesson (DST-8)](../commands/dst-effect-real.md)
- [`nexus-runtime lora-provider`: train LoRA adapters for others (LTS-3)](../commands/lora-provider.md)
- [`nexus-runtime lora-accept`: check a returned adapter and sign the verdict (LTS-4)](../commands/lora-accept.md)
- [`nexus-runtime lora-compare`: did two machines do the same training (LTS-7)](../commands/lora-compare.md)
- [`nexus a2a`: A2A 1.0 client](../commands/nexus-a2a.md)
- [`nexus-runtime decide`](../commands/decide.md)
- [`nexus-runtime stage` (worker, head, print-public-key)](../commands/stage.md)
- [`scripts/sync_project_memory.py`](../commands/sync-project-memory.md)
- [`scripts/sync-p2p-core.py`](../commands/sync-p2p-core.md)

## Configuration reference

CI workflows, desktop configuration files, Tauri configuration, MCP servers and every environment variable.

- [retrieval-settings.json (2026-11-30)](../configuration/retrieval-settings.md)
- [direct-load.json (2026-11-30)](../configuration/direct-load-json.md)
- [`.cargo/config.toml`: workspace build settings (rustc stack for Windows release builds, 2026-12-12)](../configuration/cargo-config.md)
- [growth-limits.json (2026-11-30)](../configuration/growth-limits.md)
- [`.github/workflows/ci.yml` - continuous integration for the engine, NEXUS Desktop and the deprecated desktop apps](../configuration/ci-workflow.md)
- [`rust-toolchain.toml`: the one exact Rust release for CI and local builds, and how and how often to raise it (2026-12-22)](../configuration/rust-toolchain.md)
- [`.github/workflows/rust-pin-age.yml` - a weekly read-only check that the pinned Rust release is not out of date (2026-12-22)](../configuration/rust-pin-age-workflow.md)
- [`site/vercel.json` - which branches Vercel deploys, redirects and every security header of the public site](../configuration/site-vercel.md)
- [`.github/workflows/site-live.yml` - publishes the public site only when `site/` changed on `main`](../configuration/site-live-workflow.md)
- [`claude-desktop.json`: NEXUS Desktop (redesign) settings](../configuration/claude-desktop-json.md)
- [`growth-limits.json`: growth caps policy](../configuration/growth-limits.md)
- [`passive-training.json`: passive training policy](../configuration/passive-training.md)
- [LoRA provider file: for whom this machine trains, and its limits (LTS-3)](../configuration/lora-provider-json.md)
- [`.github/workflows/claude-desktop.yml` - installer builds of the redesigned NEXUS Desktop](../configuration/claude-desktop-workflow.md)
- [`tauri.conf.json`: claude-rust window and security settings](../configuration/claude-rust-tauri-conf.md)
- [Configuration Reference: Environment Variables](../configuration/environment-variables.md)
- [Configuration Reference: MCP Servers Allow-Lists & Rate Limits](../configuration/mcp-servers.md)
- [`router9.json` — 9router routing configuration](../configuration/router9-json.md)

## Files & formats reference

Per-file references for the registry manifests, header fixtures, schemas, allowlists and signing configurations the build depends on.

- [NEXUS Desktop (redesign): allow-lists and deny-lists](../files/claude-desktop-allowlists.md)
- [`site/tools/ecosystem.json` - the list of public NEXUS sites every page links to, with both allow-lists](../files/site-ecosystem.md)
- [`site/assets/lab/specs/` - the format of a Visual Lab and the list of labs that have it](../files/site-lab-specs.md)
- [Develop board file (`develop/board.json`)](../files/develop-board.md)
- [NEXUS Desktop (redesign): the data folder](../files/claude-desktop-data-folder.md)
- [macOS entitlements of NEXUS Desktop: `claude-rust/src-tauri/gateway.entitlements.plist`](../files/claude-desktop-entitlements.md)
- [claude-rust window capability (`capabilities/main.json`)](../files/claude-rust-capabilities.md)
- [Credits, notices and citations (`CREDITS.md`, `NOTICE`, `third_party/`, `CITATION.cff`)](../files/credits-and-citations.md)
- [Line-ending rules (`.gitattributes`)](../files/gitattributes.md)
- [Secret-scan ignore list (`.gitleaksignore`)](../files/gitleaks-ignore.md)
- [`.nxu` update file format (v1)](../files/nxu-format.md)
- [`.nxz` compressed update format (v1)](../files/nxz-format.md)
- [Supporting File Specification: `.nexus-ir` Manifest Schema](../files/nexus-ir-manifest.md)
- [Public Registry Attestation Manifest (`registry/REGISTRY_MANIFEST.json`)](../files/registry-manifest.md)
- [Public site publication & redaction rules (`site/tools/lib/docs.mjs`)](../files/site-publication-rules.md)
- [SignPath artifact configuration (`claude-rust/signpath/artifact-configuration.xml`)](../files/signpath-artifact-configuration.md)
- [Supporting File Specification: SQLite State Schema (`nexus_state.db`)](../files/sqlite-schema.md)
- [Supporting File Specification: ToolCard Schema](../files/tool-card-schema.md)
- [`tests/fixtures/unx-headers/` - real-file header fixtures (`UNX-DET-03`)](../files/unx-header-fixtures.md)
- [`registry/unx-*.json` — pinned Hugging Face tasks, public digest corpus, and golden container expectations (`UNX-P0`)](../files/unx-registries-and-corpora.md)
- [`registry/unx-*.json` & `registry/schemas/*.schema.json` — UNX Taxonomy, Format, Licence, and Schema Registries (`UNX-DOC-03`, `UNX-DOC-09`, `UNX-TAX-03`)](../files/unx-taxonomy-and-format-registries.md)
- [File reference: the coordinator store (`develop/coord.json`)](../files/coord-store.md)
- [Documenter settings store (`develop/docs.json`)](../files/docs-settings-store.md)
- [Replay receipt (`.nxr`) format](../files/replay-receipt.md)
- [`registry/router9-providers.json` — 9router provider catalogue](../files/router9-providers.md)
- [Settings bundle, code, envelope and share-store formats](../files/settings-bundle-format.md)
- [Settings dictionaries v1 and v2 (`claude-rust/core/src/settings_dict/`)](../files/settings-dictionary.md)
- [Fit cards (`nexus-fit-card-v1`)](../files/fit-cards.md)
- [Share package format (`nexus-share-v1`)](../files/share-package-format.md)
- [Community hub files](../files/share-hub-files.md)
- [Fit check files](../files/share-fit-files.md)
- [Community items in use: files and folders](../files/share-use-files.md)
- [Trusted publishers, votes and kept items of the community hub: files](../files/share-people-files.md)
- [Distillation and LoRA job records](../files/distil-record-formats.md)
- [E2E tracked-file exceptions](../files/e2e-tracked-file-exceptions.md)

## Release & signing

The SignPath application signing setup and the release process README.

- [Release Evidence](../release/README.md)
- [SignPath Foundation application: draft and checklist](../release/signpath-application.md)

## User guide

Getting started, using NEXUS from chat clients, and the deployment/security walkthrough.

- [Deployment and Security Guide](../user-guide/deployment-and-security.md)
- [Getting Started with NEXUS Engine](../user-guide/getting-started.md)
- [Using NEXUS Engine with Popular Clients](../user-guide/using-with-clients.md)

## Architecture & porting plans

The desktop redesign plan this roadmap implements, plus the P2P-AI porting/orchestration and universal sandbox & flows plans.

- [NEXUS Desktop redesign plan: `claude-electron/` and `claude-rust/`](../architecture/claude-desktop-redesign-plan.md)
- [P2P-AI Porting, Bundling & Unified Desktop Orchestration Plan](../architecture/p2p-ai-porting-and-orchestration-plan.md)
- [NEXUS Engine and the P2P-AI universal sandbox, per-OS copies and flow files](../architecture/p2p-ai-universal-sandbox-and-flows.md)
- [Passive training and opt-in public network training: design and threat model](../architecture/network-training-design.md)
- [Rubik's Cube runtime spec (owner): execution architecture](../architecture/rubiks-cube-runtime/01_RUBIKS_CUBE_EXECUTION_ARCHITECTURE.md)
- [Rubik's Cube runtime spec (owner): execution architecture, long form](../architecture/rubiks-cube-runtime/rubik_s_cube_execution_architecture_tensor_slicing_theory.md)
- [Rubik's Cube runtime spec (owner): integration blueprint](../architecture/rubiks-cube-runtime/02_NEXUS_ENGINE_INTEGRATION_BLUEPRINT.md)
- [Rubik's Cube runtime spec (owner): integration blueprint, long form](../architecture/rubiks-cube-runtime/nexus_engine_integration_blueprint_core_algorithms.md)
- [Rubik's Cube runtime spec (owner): evolutionary roadmap](../architecture/rubiks-cube-runtime/03_EVOLUTIONARY_ROADMAP_AND_TOPOLOGIES.md)
- [Rubik's Cube runtime spec (owner): evolutionary roadmap, long form](../architecture/rubiks-cube-runtime/evolutionary_roadmap_advanced_cube_topologies.md)
- [Rubik's Cube runtime spec (owner): Neuro-Synaptic runtime and `.nxn` container](../architecture/rubiks-cube-runtime/nexus_neuro_synaptic_omnimodal_runtime_nxn_format_specification.md)
- [Rubik's Cube runtime spec (owner): Omnimodal Generative Efferent Cortex (OGEC)](../architecture/rubiks-cube-runtime/omnimodal_generative_efferent_cortex_continuous_synthesis_specification.md)

## Research reports & notebooks

The 2026-11-20..21 audit, remediation and GPU/format review reports, and the N10 feasibility notebook. Findings feed the universal-NXM pages; each report is a dated snapshot.

- [Research plan: smarter selective retrieval for sliced sweeps (2026-11-30)](../research/selective-retrieval-plan.md)
- [Runtime methods brainstorm: faster, more parallel, smaller, Auto, measured (2026-12-05)](../research/runtime-methods-brainstorm.md)
- [Tagger accuracy on the pinned corpus: static cross-check report of `UNX-QA-02` (2026-11-26)](../qa/unx-tagger-accuracy.md)
- [Real-run results W2: format detection, conversion round trips, TQ bridge, sandbox, fuzz (2026-11-28)](../qa/real-run/w2-formats.md)
- [Real-run results W1: runtime with real models, parity with transformers, findings and not-run list (2026-11-28)](../qa/real-run/w1-runtime.md)
- [Serving runtime: paged KV cache, stepwise sessions, speculative decoding, row-sharded matvec](../features/serving-runtime.md)
- [Real-run results W3: merge, fuse, quantize and training tests with findings (2026-11-28)](../qa/real-run/w3-merge.md)
- [Real-run results W4: proxy, MCP gateway, CLI, P2P and benchmarks (2026-11-28)](../qa/real-run/w4-middleware.md)
- [Real-run results W5: production, media safeguards and Fourth Mode profiles with findings (2026-11-28)](../qa/real-run/w5-production.md)
- [Real-run results W6: desktop apps, tab tour and safeguard friction (2026-11-28)](../qa/real-run/w6-desktop.md)
- [Real-run results W6: desktop chat with a real model (2026-11-28)](../qa/real-run/w6-desktop-chat.md)
- [Real-run production tests: commands and arguments (2026-11-28)](../commands/real-run-production-tests.md)
- [Real-run results W7: Windows installers, hardware, isolation measurement and findings (2026-11-28)](../qa/real-run/w7-windows.md)
- [Windows real-run test commands in scripts/win (2026-11-28)](../commands/win-real-run.md)
- [Real-run results W8: 600B-class .nxm, sliced loading and fusing (2026-11-29)](../qa/real-run/w8-600b.md)
- [slice-plan, slice-run, slice-fuse and --root commands (2026-11-29)](../commands/nexus-ollama-big-model.md)
- [dbrt-pack, dbrt-unpack and dbrt-verify commands (`DBRT-NX-1`)](../commands/nexus-ollama-dbrt.md)
- [nexus-runtime sweep (2026-11-30)](../commands/sweep.md)
- [nexus-runtime retrieval-defaults (2026-11-30)](../commands/retrieval-defaults.md)
- [nexus-runtime retrieval-settings (2026-11-30)](../commands/retrieval-settings.md)
- [nexus-runtime growth-limits (2026-11-30)](../commands/growth-limits.md)
- [Voice-cloning worker scripts: conversion and worker (2026-11-29)](../commands/voice-clone-worker.md)
- [Comprehensive remediation plan and further source review](../reports/20261120-comprehensive-remediation-plan.md)
- [Deep source follow-up: additional reliability, privacy and compatibility findings](../reports/20261120-deep-source-followup.md)
- [Full validation, failure, GPU and model-format review](../reports/20261120-full-log-gpu-format-review.md)
- [GPU eligibility and timing evidence addendum](../reports/20261120-gpu-timing-source-addendum.md)
- [Nexus remediation brainstorm and next-build plan](../reports/20261120-remediation-brainstorm-and-build-plan.md)
- [Validation addendum: tool execution, persistence and evidence gaps](../reports/20261120-tool-path-evidence-addendum.md)
- [Validation and source audit: 20261120-154538](../reports/20261120-validation-audit.md)
- [Windows validation follow-up: 20261121-050658](../reports/20261121-050658-validation-followup.md)
- [Rubik's Cube runtime benchmarks (`RCR-14`, 2026-12-01)](../reports/20261201-rubiks-cube-benchmarks.md)
- [N10 / M10 Living Feasibility Notebook: Large-Model Interactive Inference on Modest Hardware](../research/n10-feasibility-notebook.md)
- [NXLLM N1 fidelity report: one GGUF converted four ways (2026-12-07)](../research/nxllm-n1-fidelity-report.md)
- [Study: the lossless GGML-ternary to Nexus-ternary bridge (`UNX-FMT-13`)](../research/ggml-ternary-bridge-study.md)
- [Study: low-bit quantisation of diffusion transformer blocks (`UNX-RSH-02`)](../research/lowbit-dit-study.md)
- [Study: low-bit quantisation of a speech recogniser (`UNX-RSH-03`)](../research/lowbit-asr-study.md)
- [Study: cell tiling and sliced execution on feed-forward blocks (`UNX-RSH-04`)](../research/lowbit-ffn-tiling-study.md)
- [Study: comparison with an outside low-bit engine (`UNX-RSH-05`)](../research/lowbit-outside-engine-comparison.md)
- [Study: QAT and distillation into the Nexus ternary layout (`UNX-RSH-09`)](../research/qat-ternary-study.md)
- [Go or no-go report per component kind (`UNX-RSH-07`)](../research/go-no-go-by-component-kind.md)
- [Arena ideas catalogue: every idea in arena-nexus-engine, sorted by how concrete it is (with lab tests)](../research/arena-ideas-catalog.md)
- [Arena research suggestions: what NEXUS already has, what was missing, what was built (AR ids)](../research/arena-suggestions-audit.md)
- [NT-12 research: how often should peers share adapters? DiLoCo-style rare sharing (measured, 2026-12-07)](../research/nt12-diloco.md)
- [NT-12 research: secure aggregation for network training (measured, 2026-12-06)](../research/nt12-secure-aggregation.md)
- [NT-12 research: verifiable training by replay (measured, 2026-12-07)](../research/nt12-verifiable-training.md)
- [NT-12 research: network-training adapters for vision and audio models (measured, 2026-12-07)](../research/nt12-vision-audio-adapters.md)
- [MDC-17 research: data-centre accelerators (TPU, Inferentia/Trainium, Gaudi) and very large RAM / CXL memory tiers (2026-12-11)](MDC-17-DATACENTER-ACCELERATORS-RESEARCH.md)

## Universal NXM roadmap (this roadmap's backbone)

The ten-page universal model format roadmap with its README, the UNX-CON-13 container addendum, the independent review pages and the review data register. Task ids `UNX-*` used across the repository are defined here.

- [NEXUS Engine → NEXUSEngineLLM: unified model conversion roadmap](NXLLM-ROADMAP.md)
- [Sweep modes and selective retrieval — roadmap and TODO (SWP-*)](SWEEP-MODES-ROADMAP.md)
- [Runtime methods plan (RTM-*)](RUNTIME-METHODS-PLAN.md)
- [Native NEXUS runtime: coverage audit and staged plan (`NRT-1`..`NRT-8`)](NATIVE-RUNTIME-PLAN.md)
- [Rubik's Cube runtime: per-architecture plan, goals and tasks (`RCR-1`..`RCR-15`)](RUBIKS-CUBE-RUNTIME-PLAN.md)
- [Neuro-Synaptic runtime and `.nxn` container: applicability per architecture and format, goals and tasks (`NNS-0`..`NNS-13`)](NEURO-SYNAPTIC-PLAN.md)
- [Omnimodal Generative Efferent Cortex: mechanisms in engineering terms, claims to measure, applicability, goals and tasks (`OGEC-0`..`OGEC-14`)](OMNIMODAL-GENERATIVE-CORTEX-PLAN.md)
- [Native loading of other model formats: plan and coverage matrix (`NFL-1`..`NFL-8`)](NATIVE-FORMAT-LOADING-PLAN.md)
- [Mid-prompt injection on every runtime: per-runtime matrix, goals and tasks (`MPI-0`..`MPI-12`)](MID-PROMPT-INJECTION-PLAN.md)
- [Mid-prompt extensions: context updates, queued follow-ups, longer runs (`MPX-0`..`MPX-13`)](MID-PROMPT-EXTENSIONS-PLAN.md)
- [Mid-prompt extensions: what is built (feature page, MPX-1..4)](../features/mid-prompt-extensions.md)
- [Automatic peering and model slice swarms: NEXUS-owned STUN and transport, goals and tasks (`SWM-0`..`SWM-19`)](PEER-SWARM-PLAN.md)
- [Multi-GPU, GPU farms, multi-socket CPUs, large RAM and GPU backends incl. the `wgpu` assessment and Rust GPU options (`MDC-0`..`MDC-19`)](MULTI-DEVICE-COMPUTE-PLAN.md)
- [MDC-17 datacenter accelerators research](MDC-17-DATACENTER-ACCELERATORS-RESEARCH.md)
- [MDC-18 test hardware gaps](MDC-18-HARDWARE-GAPS.md)
- [EMB-18b file journal study](../research/emb18b-file-journal-study.md)
- [`nexus-lcb` LiveCodeBench command](../commands/nexus-lcb.md)
- [`scripts/real/needle_check.py` - long-context needle check (BML-PC-3)](../commands/needle-check.md)
- [LiveCodeBench test method](../qa/livecodebench-method.md)
- [Fourth mode GPU co-execution column](../features/fourth-mode-gpu-column.md)
- [Fourth mode GPU texture-to-tensor](../features/fourth-mode-gpu-texture-tensor.md)
- [Fourth mode PCIe and LAN swarm](../features/fourth-mode-pcie-lan-swarm.md)
- [Native tools integration items (NTI)](../research/nti-items/README.md)
- [NTI: LM Studio and Bionic](../research/nti-items/01-lmstudio-and-bionic.md)
- [NTI item 00: second-pass inventory of every tool in the owner's list](../research/nti-items/00-inventory.md)
- [NTI item 02: fast-anything as a native, constantly synced fork](../research/nti-items/02-fast-anything.md)
- [NTI item 03: the mathematical results, checked against primary sources](../research/nti-items/03-math-results.md)
- [NTI item 04: the headline tools (MarkItDown, Repomix, LLMLingua, browser-use and others)](../research/nti-items/04-headline-tools.md)
- [NTI item 05: agency-agents roster](../research/nti-items/05-agency-agents.md)
- [NTI item 06: the video tool list](../research/nti-items/06-video-list.md)
- [NTI item 07: the LLM debate's failure patterns and angles](../research/nti-items/07-debate-and-angles.md)
- [NTI item 08: the LM Studio SDK WebSocket protocol, from the MIT SDK source](../research/nti-items/08-lmstudio-sdk-protocol.md)
- [NTI item 09: orchestration and method kits compared with NEXUS](../research/nti-items/09-orchestration-comparison.md)
- [NTI item 10: Bionic feature parity map (NTI-15)](../research/nti-items/10-bionic-parity-map.md)
- [NTI item 11: model routers vs router9, cooldown built (NTI-21)](../research/nti-items/11-router-feature-diff.md)
- [NTI item 12: coding-agent client matrix (NTI-28)](../research/nti-items/12-client-matrix.md)
- [NTI item 13: every model source for Discover (NTI-116..130)](../research/nti-items/13-model-sources.md)
- [NTI-24: post-quantum readiness inventory (ML-KEM, ML-DSA)](../research/nti24-post-quantum-inventory.md)
- [NTI-25 and NTI-50: media model licences and the diffusers oracle](../research/nti25-media-candidates.md)
- [NTI-67: screenshot-to-UI-code study on a native vision model](../research/nti67-screenshot-to-ui-study.md)
- [NTI-93: post-quantum hybrid for the Noise channels (study)](../research/nti93-noise-post-quantum.md)
- [NTI-3 study: LLMLingua-2 prompt compression on NEXUS's local model (gate not met)](../research/nti3-compression-study.md)
- [NTI-80 study: review panel versus one read on planted bugs (gate not met)](../research/nti80-review-panel-study.md)
- [NTI-72 study: PDF tables that swallow the next list, root cause and repair](../research/nti72-pdf-tables.md)
- [NTI-6 study: code-graph tools (grep, EMB-3, TokenSave, Serena), tokens per solved task](../research/nti6-codegraph-study.md)
- [NTI-7 study: "say less" answer-style line on a local coding model (token gate not met, passes up)](../research/nti7-say-less-study.md)
- [NTI-9 study: tool pruning, micro-skill and failure-loop redirect in a local agent loop (partial)](../research/nti9-tool-pruning-study.md)
- [NTI-62: external coding CLIs as coordinator workers (design + Aider run)](../research/nti62-cli-workers.md)
- [Alternative language runtimes and engines beside the Rust engine (`ALR-0`..`ALR-12`, deferred)](ALTERNATIVE-RUNTIMES-PLAN.md)
- [Peer swarms: what is built (feature page)](../features/peer-swarm.md)
- [NEXUS STUN server list](../files/nexus-stun-servers.md)
- [swarm command (2026-12-01)](../commands/swarm.md)
- [swarm.json configuration (2026-12-01)](../configuration/swarm-json.md)
- [Passive and network training roadmap (NT)](NETWORK-TRAINING-ROADMAP.md)
- [Drive health, benchmark archive and opt-in diagnostics: plan (`DRV-*`, `BENCH-*`, `DIAG-*`)](STORAGE-AND-DIAGNOSTICS-PLAN.md)
- [Names for building models from other models: merge, fuse, grow and training (`MBT-*`)](MODEL-BUILDING-TERMS-PLAN.md)
- [NEXUS Engine — Live Build, Debug, Verification & UI Goals](VERIFICATION-AND-DEBUG-GOALS.md)
- [NEXUS Desktop UI — Legacy Feature Parity & Porting Goals (`UIP-01`..`UIP-12`)](DESKTOP-UI-PORT-GOALS.md)
- [Unified multi-modal `.nxm`: plan, taxonomy and reference catalog](universal-nxm/README.md)
- [01. Current state and gaps](universal-nxm/01-current-state-and-gaps.md)
- [02. Model format landscape and support plan](universal-nxm/02-model-format-landscape.md)
- [03. Capability and tag taxonomy](universal-nxm/03-capability-and-tag-taxonomy.md)
- [04. Automatic detection and tagging](universal-nxm/04-automatic-detection-and-tagging.md)
- [05. The composite `.nxm`: many models in one container](universal-nxm/05-composite-nxm-container.md)
- [06. Reference catalog of popular AI software](universal-nxm/06-ecosystem-software-catalog.md)
- [07. Parity map: what NEXUS needs to match the field](universal-nxm/07-nexus-parity-map.md)
- [08. Security and supply chain](universal-nxm/08-security-and-supply-chain.md)
- [09. Roadmap: goals, phases, tasks and decisions](universal-nxm/09-roadmap-goals-and-tasks.md)
- [UNX-CON-13 — Compile a real text model into the native `.nxm` v2 segments](universal-nxm/09_UNX-CON-13.md)
- [10. Handoff: where the plan stands and what to do next](universal-nxm/10-handoff-and-next-steps.md)
- [Independent review of the unified `.nxm` plan (2026-11-24)](universal-nxm/review/2026-11-24-independent-review.md)
- [Sources read for the second software pass (`UNX-DOC-08`)](universal-nxm/review/2026-11-24-doc08-sources.md)
- [Raw research records for the unified `.nxm` plan](universal-nxm/review/data/README.md)

## Live specifications

The current architecture/handoff specs (the successors of the superseded root specs), the NEXUS format spec, the tag-record spec, the UNX model-production spec, the composite container v2.1 spec and the backend protocol & isolation spec.

- [**NEXUS Engine: Master Context & AI Handoff Guide**](../specs/00_NEXUS_Master_Context_and_Handoff_Guide.md)
- [**NEXUS Engine: Technical Architecture & Multi-OS Tech Stack Specification**](../specs/01_NEXUS_Architecture_and_Tech_Stack_Spec.md)
- [**NEXUS Engine: Master Roadmap & Actionable Task Backlog**](../specs/02_NEXUS_Roadmap_and_Task_Backlog.md)
- [`.nexus` v1 Binary Model Container Specification](../specs/nexus-format.md)
- [`.dbrt` container, format 2, kind `dbrt-nexus-v1`](../specs/dbrt-container.md)
- [UNX Isolated Backend Protocol & Platform Isolation Spike (`UNX-RUN-01`, `UNX-RUN-21`, `UNX-SEC-01`)](../specs/unx-backend-protocol-and-isolation.md)
- [UNX Composite `.nxm` v2.1 Container Specification (`UNX-CON-01`, `UNX-CON-16`, `UNX-SEC-01`)](../specs/unx-composite-container-v2-1.md)
- [UNX Model Production, Canonical Dataset & Modification Record Specification (`UNX-DOC-11`, `UNX-CON-17`, `UNX-SEC-01`)](../specs/unx-model-production.md)
- [UNX Tag Record & Taxonomy Versioning Specification (`UNX-DOC-02`, `UNX-TAX-07`, `UNX-SEC-01`)](../specs/unx-tag-record.md)

## Track 2 frontier research

The fourth-mode capability encyclopedia and checklist, the universal-model and weight-compiler research, and the frontier brainstorms (anti-degradation, brain/continuous learning, evidence mode, intent-to-outcome, native model, relational reasoning, desktop studio next-gen). These pages are research input: shipped slices are called out in the parity map, not assumed here.

- [Fourth Model Mode (`nexus-evidence` / `.nxm` v2): 16,860-Capability Master Implementation Checklist](../track2/FOURTH-MODE-IMPLEMENTATION-CHECKLIST.md)
- [Track 2 — 1.58-Bit Ternary Model Pipeline](../track2/README.md)
- [Nexus capable model package and agent: architecture, research and roadmap](../track2/agent-capability-roadmap.md)
- [NexusEngineLLM Desktop Application: Next-Gen Display Capabilities, Built-In Dual-Mode Wiki, Tutorials & Embedded Developer API Studio](../track2/desktop-studio-nextgen-capabilities-brainstorm.md)
- [Fourth Model Mode & Next-Gen Framework: The 16,860-Capability Architecture Encyclopedia (`CAP-001` to `CAP-16860`)](../track2/fourth-mode-500-plus-capabilities-encyclopedia.md)
- [Fourth Model Mode & Next-Generation Container Format: Deep Architecture Brainstorm](../track2/fourth-mode-and-nextgen-format-brainstorm.md)
- [Fourth Model Mode: Configurable Domain Safeguards, Self-Describing Policy Schema & Toggleable Context Architecture](../track2/fourth-mode-safeguards-architecture.md)
- [Nexus Evidence: anti-degradation, failure memory and controlled repair](../track2/nexus-anti-degradation-and-repair.md)
- [The Nexus: brain-inspired execution, desktop agency and continuous learning](../track2/nexus-brain-desktop-continuous-learning.md)
- [Fourth package mode: Nexus Evidence — a proposed adaptive intelligence system](../track2/nexus-evidence-mode.md)
- [Nexus Evidence: research frontier and overlooked design opportunities](../track2/nexus-evidence-research-frontier.md)
- [Nexus fourth mode: from user intent to a verified outcome](../track2/nexus-intent-to-outcome-frontier.md)
- [Nexus-native frontier: a model that can track, adapt and stream](../track2/nexus-native-frontier-architecture.md)
- [The Nexus: native model capability and unified execution research](../track2/nexus-native-model-research.md)
- [Nexus fourth mode: relational reasoning and model-native working state](../track2/nexus-relational-reasoning-frontier.md)
- [Nexus Universal Model Architecture (`.umf`) & Polyglot Runtime Specification](../track2/nexus_universal_model_architecture_umf_middleware_specification.md)
- [Unified `.nxm` / `.nexus` Model Format Consolidation, Debugging & Verification Plan](../track2/unified-nxm-format-consolidation-plan.md)
- [Universal model package: design proposal and implementation plan](../track2/universal-model-design.md)
- [Track 2 — Weight Compiler (`research/weight-compiler/compile_weights.py`)](../track2/weight-compiler.md)

## Components, tooling & infrastructure registers

Per-area READMEs for the deprecated desktop shells, the format registry, the Windows script set, the site stub and the E2E test suite.

- [Deprecated desktop apps](../../deprecated/README.md)
- [`deprecated/desktop-electron` — NEXUS Command Center (Electron)](../../deprecated/desktop-electron/README.md)
- [`deprecated/desktop-rust` — Tauri 2 shell (Rust + React/TypeScript)](../../deprecated/desktop-rust/README.md)
- [Deprecated desktop shells overview](../../deprecated/desktop-shells-README.md)
- [NexusEngineLLM Native Desktop Shell (Tauri v2 Scaffold)](../../deprecated/nexus-desktop/src-tauri/README.md)
- [NEXUS Public Registry (MCP Toolkits & Community Quorums)](../../registry/README.md)
- [NEXUS Engine Windows 11 validation bundles](../../scripts/windows/README.md)
- [NEXUS Engine — landing site](../../site/README.md)
- [NEXUS Engine E2E Test Suite](../../tests/e2e/README.md)

## Project memory copy (`docs/project-memory/`)

Copies of the project's working memory and settings (refreshed by `sync-project-memory`); working notes, not specifications.

- [Project instructions (Claude project settings)](../project-memory/PROJECT-INSTRUCTIONS.md)
- [Project memory and settings (snapshot)](../project-memory/README.md)
- [Standing rules and workflow procedures](../project-memory/STANDING-RULES.md)
- [MEMORY](../project-memory/memory/MEMORY.md)
- [arena-suggestions: Audit of arena-nexus-engine suggestions vs nexus-engine (AR ids), what was built 2026-12-06, NXWP codec facts](../project-memory/memory/arena-suggestions.md)
- [auto-tuning: Per-model automatic training settings (auto_tune.rs) asked by owner 2026-11-30; PR #374 merged; runtime thread wires train-lora](../project-memory/memory/auto-tuning.md)
- [benchmarks-and-drive-safeguards: benchmark archive, drive safeguards DRV-1..16 (incl. auto-throttle), PC soak results, opt-in diagnostics plan; status and next steps](../project-memory/memory/benchmarks-and-drive-safeguards.md)
- [code-signing: Owner's code-signing decisions (2026-11-24): local self-signed cert now, FIDO-locked key next, free public option SignPath](../project-memory/memory/code-signing.md)
- [credits: where nexus-engine credits/licence notices/citations live (PR #357, 2026-11-30) and the owner's required credits](../project-memory/memory/credits.md)
- [desktop-features: 2026-11-30 thread "Bring all new features into the desktop app": PR #351 (drag/drop + browse intake, merge/fuse split, chat pictures) and the remaining desktop gaps](../project-memory/memory/desktop-features.md)
- [desktop-parity-2: Desktop parity part 2 (PR #417, 2026-12-01): CLI-only tools moved into NEXUS Desktop via runtime desktop tasks; what is covered, what is still CLI-only, how the click-through is run](../project-memory/memory/desktop-parity-2.md)
- [desktop-redesign: Owner's 2026-11-23 request to build new claude-electron/ and claude-rust/ desktop apps in nexus-engine; decisions, constraints and status](../project-memory/memory/desktop-redesign.md)
- [develop-tab: Develop tab + nexus-develop board/MCP + NEXUS CLI plan (DEV/CLI ids), built 2026-12-05; status and gotchas](../project-memory/memory/develop-tab.md)
- [gpu-safety: Owner rule 2026-12-01 after the desktop GPU check stalled the Windows display - all GPU work must protect the display GPU; where the rules and helpers live](../project-memory/memory/gpu-safety.md)
- [growth-limits: Growth size caps (PR #332 merged 2026-11-30): param cap, storage cap, free-disk floor; where enforced, how set, what's missing](../project-memory/memory/growth-limits.md)
- [latency-audit: Latency audit (LAT ids): spin pool, thresholds, PC results, two idea lists, open backlog, gotchas](../project-memory/memory/latency-audit.md)
- [licence-routing: Licence detection, accepted-licence selector and licence-pool routing (LIC ids) across nexus-engine + P2P-AI](../project-memory/memory/licence-routing.md)
- [long-runs: Where long runs (full test suites, builds, end-to-end tests over ~10 min) go in this project: owner's PC <redacted-name> AND the cloud; how PC runs are done and archived](../project-memory/memory/long-runs.md)
- [mid-prompt-injection: "Add mid-prompt injection to every runtime" thread (2026-12-01): MPI plan, ids, split with RCR/NNS/OGEC/NRT/NFL threads, merge OK, status](../project-memory/memory/mid-prompt-injection.md)
- [mock-audit: 2026-11-29 codebase mock audit (docs/qa/mock-audit-2026-11-29.md, MA-01..MA-20): what was fixed, what is open, pitfalls](../project-memory/memory/mock-audit.md)
- [model-growth: "Grow .nxm models" feature (PR #325 merged 2026-11-29): nexus-runtime grow/grow-scan, depth/widen/moe, .nxm in-place growth, measured quality, PC run status](../project-memory/memory/model-growth.md)
- [multi-device-compute: Multi-GPU / GPU farm / NUMA CPU plan (MDC ids) and the deferred alternative-language-runtimes plan (ALR); owner wants Rust options first](../project-memory/memory/multi-device-compute.md)
- [native-backends: Real in-process merge, LoRA merge, quantise and CPU train backends in nexus-runtime (PR #274, merged 2026-11-28): where, route, limits](../project-memory/memory/native-backends.md)
- [native-format-loading: Direct (no-conversion) loading of GGUF/safetensors/Ollama/LM Studio in nexus-runtime; NFL plan, PR #364 merged 2026-11-30, next stages](../project-memory/memory/native-format-loading.md)
- [native-runtime: Native NEXUS runtime thread (NRT ids): what is native now, test model paths in the cloud box, open gaps, PC runs](../project-memory/memory/native-runtime.md)
- [network-training: Passive + opt-in public network training (NT roadmap): what is merged (NT-00..09 partly, 13, 15), split with the peering thread, next tasks](../project-memory/memory/network-training.md)
- [neuro-synaptic: Neuro-Synaptic runtime (NNSR) and .nxn container plan, NNS ids, split with Rubik's Cube thread, results per task; NNS-1d partial (PR #389)](../project-memory/memory/neuro-synaptic.md)
- [omnimodal-generative-cortex: OGEC (omnimodal generative efferent cortex) thread: plan file, OGEC ids, split with RCR/NNS/NRT/MPI threads, results so far, licences OK'd, next tasks](../project-memory/memory/omnimodal-generative-cortex.md)
- [open-prs: Which open PRs were left unmerged on purpose and why; how merge sweeps are done](../project-memory/memory/open-prs.md)
- [p2p-nexus-restructure: P2P-AI restructure for NEXUS nodes (NR ids): plan file, what's built, rules, split with licence thread](../project-memory/memory/p2p-nexus-restructure.md)
- [pc-run-queue: Order of queued PC runs on the owner's Windows PC (one at a time); who to notify when the PC frees up](../project-memory/memory/pc-run-queue.md)
- [peer-swarm-history: Which PR built each SWM task of the peer swarm (SWM-1..SWM-12), with test and PC-run pitfalls](../project-memory/memory/peer-swarm-history.md)
- [peer-swarm: Automatic peering + model slice swarms thread (2026-12-01): plan PEER-SWARM-PLAN.md, SWM ids, NEXUS-owned STUN separate from P2P-AI, status](../project-memory/memory/peer-swarm.md)
- [public-site: public NEXUS website rebuild (site/ on Vercel): builder layout, Vercel project facts, rules, status (thread "Rebuild the public NEXUS website", 2026-12-01)](../project-memory/memory/public-site.md)
- [public-website: public NEXUS website in site/ (Vercel project nexus-engine-docs): builder, rules, real-stack examples, PR #437 status](../project-memory/memory/public-website.md)
- [real-media-production: Real production backends and content safeguards in nexus-runtime (PRs #266, #269, #282); what exists, how models are installed, what is still open](../project-memory/memory/real-media-production.md)
- [real-run-test-plan: Plan for real-model/runtime/desktop testing (PR #247): where it lives, the 8 workstreams W1-W8, rules for parallel threads](../project-memory/memory/real-run-test-plan.md)
- [router9: 9router port into nexus-engine (new 9router tab + nexus-router9 crate); root causes found, decisions, status](../project-memory/memory/router9.md)
- [rubiks-cube-runtime: Rubik's Cube runtime thread: plan file, RCR ids, thread split, merged PRs through #443, next tasks](../project-memory/memory/rubiks-cube-runtime.md)
- [runtime-methods: Runtime methods plan (RTM ids), nexus-fit predictor, Q8 kernel lab, measured CPU efficiency facts](../project-memory/memory/runtime-methods.md)
- [security-scans: How the secret, dependency and hidden-character scans in nexus-engine are run and archived, and three pitfalls that produced false results on 2026-11-23](../project-memory/memory/security-scans.md)
- [serving-wiring: What of paged KV, batching, batched forward, speculative, prefix sharing, sharding and supervisor is on the served path (PRs #267 #268 #275 #280 #288 #290 #292), env flags, what is still not wired](../project-memory/memory/serving-wiring.md)
- [sweep-modes: native sweep modes (till answered, N cycles, incremental, full) + three-level retrieval config; PR #338 merged 2026-11-30; files, benchmark status, gh api PR recipe](../project-memory/memory/sweep-modes.md)
- [universal-nxm-plan: Unified multi-modal .nxm plan (docs only, 2026-11-23) - where it lives, UNX id naming and why, the owner decisions (all 18 decided 2026-11-24), traceability and merge pitfalls](../project-memory/memory/universal-nxm-plan.md)
- [universal-roadmaps: Universal roadmaps with totals in P2P-AI, P2P-AI-IDE, P2P-AI-Private (2026-12-05); owner goal map G-01..G-30](../project-memory/memory/universal-roadmaps.md)
- [unx-implementation: Code built for the universal .nxm plan and its master roadmap review: where it lives, how rows are verified, what is still open, merge habits](../project-memory/memory/unx-implementation.md)
- [w8-roadmap-verification: W8 (roadmap row verification) state: PR #250, F-32..F-38 registration trick, triage script, rows reviewed but not marked](../project-memory/memory/w8-roadmap-verification.md)
- [workflow-usage-limit: Multi-agent workflow runs can exhaust the account's 5-hour usage limit and stall the thread; how to order work around that](../project-memory/memory/workflow-usage-limit.md)

## Other linked documents (2026-12-07)

- [Private knowledge mesh (fourth mode Domain VI)](../features/knowledge-mesh.md), its [config](../configuration/nexus-mesh-toml.md) and [command](../commands/nexus-mesh.md)
- [Category database (catdb) for .dbrt / NEXUS models](../features/catdb-context.md), its [config](../configuration/catdb-json.md) and [command](../commands/nexus-catdb.md)
- [`.dbrt` architecture plan (`DBA-*`)](DBRT-ARCHITECTURE-PLAN.md), its [store benchmark](../research/dbrt-store-benchmark.md) and [command](../commands/dbrt-store-bench.md); [project overview 2026-12-08](../reports/20261208-project-overview-remaining.md)
- [P2PG stage worker test PKI (TEST ONLY)](../../crates/nexus-runtime/tests/fixtures/p2pg/README.md)
- [Decentralized public diagnostics: design, threat model and user notice (DIAG-6)](../roadmap/DIAGNOSTICS-UPLOAD-DESIGN.md)
- [PC pass list: desktop, P2P porting, remediation and release rows](../qa/pc-pass-desktop-p2p-release.md)
- [Single full PC pass: index of every thread's PC checks (December 2026)](../qa/single-pc-pass-2026-12.md)
- [Partial-row closure and residual tracker (2026-12-12)](PARTIAL-ROW-CLOSURE-2026-12-12.md)
- [Real measurement scripts (2026-12-07)](../commands/real-measurement-scripts.md)
- [tensor_dedup example tool (RTM-12)](../commands/tensor-dedup.md)
- [Universal NXM parity map status (generated)](./universal-nxm/07-parity-status.md)
- [MDC-18 decision card: the hardware gaps that block verification, with cost/rental paths (2026-12-11)](MDC-18-HARDWARE-GAPS.md)
- **Commands (EMB / Mirage / Sitelearn / E2E)**: [`nexus-embodb`](../commands/nexus-embodb.md), [`nexus-mirage`](../commands/nexus-mirage.md) (test pictures: [`mirage fixtures`](../../scripts/research/mirage/fixtures/README.md)), [`nexus-sitelearn`](../commands/nexus-sitelearn.md), [`p2p-desktop-gateway-e2e`](../commands/p2p-desktop-gateway-e2e.md)
- **Configurations**: [`embodb.json`](../configuration/embodb-json.md), [`sitelearn.json`](../configuration/sitelearn-json.md)
- **Features**: [`branding`](../features/branding.md), [`c2pa-content-credentials`](../features/c2pa-content-credentials.md), [`document-embedding`](../features/document-embedding.md), [`draft-model-speculation`](../features/draft-model-speculation.md), [`federation`](../features/federation.md), [`fourth-mode-domain-xiv-quality-layer`](../features/fourth-mode-domain-xiv-quality-layer.md), [`fourth-mode-ring-ipc`](../features/fourth-mode-ring-ipc.md), [`fourth-mode-xi-deep`](../features/fourth-mode-xi-deep.md), [`mirage-vision`](../features/mirage-vision.md), [`native-clip-vision`](../features/native-clip-vision.md), [`native-image-editing-and-adapters`](../features/native-image-editing-and-adapters.md), [`native-ocr`](../features/native-ocr.md), [`native-prequant-safetensors`](../features/native-prequant-safetensors.md), [`native-video-generation`](../features/native-video-generation.md), [`realtime-voice`](../features/realtime-voice.md), [`site-learning`](../features/site-learning.md), [`tool-share-connector`](../features/tool-share-connector.md), [`video-input`](../features/video-input.md)
- **Research studies**: [`dba3-rust-hot-path-benchmark`](../research/dba3-rust-hot-path-benchmark.md), [`dba12-server-runtime-study`](../research/dba12-server-runtime-study.md), [`emb16-treesitter-study`](../research/emb16-treesitter-study.md), [`emb17-vault-study`](../research/emb17-vault-study.md), [`emb9-emb12-studies`](../research/emb9-emb12-studies.md), [`mirage-vision-techniques-study`](../research/mirage-vision-techniques-study.md), [`nxllm-n5-structural-studies`](../research/nxllm-n5-structural-studies.md)

## How this index is kept true

- `scripts/master-roadmap-check.py` (also wired into CI's docs job through `scripts/docs-tests.py`)
  fails when: a non-`HistoryTest/` Markdown file is not linked here; a link on this page does not
  resolve; a link here points into `HistoryTest/`; or a feature id `F-NN` appears that the ledger in
  [PROJECT.md](../../PROJECT.md) does not register. It also skips `.claude/worktrees/` checkouts, so
  46 temporary worktrees never produce 9,000 duplicate findings, and (2026-12-12) the top-level
  `third_party/` folder (vendored upstream projects kept byte-identical, such as the fast-anything
  fork) and every `tests/fixtures/` folder (test input data, such as the NTI-45 converter fixtures).
- `docs/cross-project-index.md` is the map of every repository under `../` (the P2P-AI family, arena-nexus-engine, TandemForge and KernelPatch): which file is each one's index, what state it is in, where its `CLAUDE.md` lives, and the cross-project gaps found on 2026-12-04.
- New documents must be added to the matching section above in the same change that adds the file.
- Research pages are linked as research: a claim becomes "shipped" only when the parity map row and
  the ledger say so, with the code path named.


## Universal Expansions, Decepticon, NFL & Hardware Research (2026-12-17)

- [Decepticon Security Pentesting Integration Plan (`DCP-1`..`DCP-6`)](DECEPTICON-INTEGRATION-PLAN.md)
- [Universal Ecosystem & GUI Expansion Plan (`UEG-1`..`UEG-12`, `GUI-EXP-1`..`GUI-EXP-10`)](UNIVERSAL-ECOSYSTEM-AND-GUI-EXPANSION-PLAN.md)
- [Universal 10K Expansion Matrix (`UEG-10K-00001`..`10200`)](UNIVERSAL-10K-EXPANSION-MATRIX.md)
- [Universal 100K Expansion Index (`UEG-100K-000001`..`102000`)](UNIVERSAL-100K-EXPANSION-INDEX.md): [D01](universal-100k/D01.md), [D02](universal-100k/D02.md), [D03](universal-100k/D03.md), [D04](universal-100k/D04.md), [D05](universal-100k/D05.md), [D06](universal-100k/D06.md), [D07](universal-100k/D07.md), [D08](universal-100k/D08.md), [D09](universal-100k/D09.md), [D10](universal-100k/D10.md), [D11](universal-100k/D11.md), [D12](universal-100k/D12.md)
- [Universal 500K Expansion Index (`UEG-500K-000001`..`510000`)](UNIVERSAL-500K-EXPANSION-INDEX.md)
- [Universal Wave-2 500K Ecosystem Interop & Decentralized Failsafe Index (`UEG2-500K-000001`..`510000`)](UNIVERSAL-500K-WAVE2-ECOSYSTEM-INDEX.md)
- [Universal Wave-3 500K Polyglot P2P, LAN Mesh & TandemForge Dreaming/Autopilot Index (`UEG3-500K-000001`..`510000`)](UNIVERSAL-500K-WAVE3-POLYGLOT-TANDEM-INDEX.md)
- [Bandwidth-Over-Capacity Physics & 10-Wave Architecture Plan (`BW10-ENG-0001`..`5000`)](BANDWIDTH-PHYSICS-AND-10WAVE-PLAN.md)
- [Round-2 Deep Optimization 10-Wave Plan (`R2BW-ENG-0001`..`5000`)](BANDWIDTH-OPTIMIZATION-ROUND2-10WAVE.md)
- [Dense-to-MoE & 3-Tier Colibri/Engram Model Conversion Plan (`26oVpZpUFmg`)](MOE-ENGRAM-MODEL-CONVERSION-PLAN.md)
- [Universal Roadmap Source-Code Traceability (`D01..D12`)](UNIVERSAL-SOURCE-TRACEABILITY.md)
- [Research: Data-Centre Accelerators and CXL (`MDC-17`)](../research/mdc17-accelerators-and-cxl.md)
- [Research: Test Hardware Gaps & Short-Rental Decision Card (`MDC-18`)](../research/mdc18-hardware-gaps.md)
- [Engine Protocol v1 Specification (`ALR-1`)](../specs/engine-protocol-v1.md)
- [Alternative Engines Contributor Guide (`ALR-12`)](../guides/alternative-engines-guide.md)
- [Building from Existing Models](../features/building-from-existing-models.md)
- [Code Learning](../features/code-learning.md)
- [`nexus-codeingest` command](../commands/nexus-codeingest.md)
- [Local-only HTTP client](../features/local-only-http.md), [its check](../commands/check-local-http.md) and [the reviewed list](../files/local-http-reviewed.md)
- [System calls of the helper sandboxes](../files/helper-sandbox-calls.md)
- Release files: [`check_glibc.py`](../commands/check-glibc.md), [the release workflow](../configuration/release-workflow.md) and [the workflow-v1 test workflow](../configuration/workflow-v1-smoke-workflow.md)
- [Fourth mode reach audit, all 14 domains (2026-12-26)](../qa/fourth-mode-reach-audit-2026-12-26.md)
- [Engine modules that nothing uses yet](../qa/unused-modules-2026-12-26.md) (row PRC-78)
- [Native low-bit kernels](../features/native-lowbit-kernels.md)
- [Ollama generation timings](../features/ollama-generation-timings.md)
- [Ollama think control](../features/ollama-think-control.md)
- [Prompt cache telemetry](../features/prompt-cache-telemetry.md)
- [TPU big-model lessons](../research/tpu-big-model-lessons.md)
- [Bench review trust file](../files/bench-review-trust.md)
- [Kali Pentest Bundle Plan](KALI-PENTEST-BUNDLE-PLAN.md)
- [Implementation & Verification Status — 2026-12-18](../STATUS-2026-12-18.md)
- [RustyFiles MCP, Loop Engineering, Crypto Network & P2P Sync Plan (`RLC-*`)](RUSTYFILES-LOOP-CRYPTO-NETWORK-PLAN.md)
- [PyTorch conversion](../features/pytorch-conversion.md)
- [Study of the infinity and ICM videos](../research/infinity-and-icm-video-study.md)


## Cross-project agent workflows and world-model research
- [Connectome and JEPA Model Integration Plan (CWM-01..CWM-10)](CONNECTOME-JEPA-IMPLEMENTATION-PLAN.md): connectome-inspired LLMs, JEPA/world models, offline adapters, NXM/NXDB/DBRT/NNSR/OGEC integration and decentralized inference/training ([research survey & specialist families](../research/connectome-and-jepa-world-models.md)).
The shared architecture and staged integration plan for deterministic multi-agent workflows, secure P2P execution, model routing, RSCode-inspired performance research, connectome experiments, and JEPA world models is documented in [Cross-Project Agent Workflows, World Models, and Research Directions](../research/cross-project-agent-workflows-and-world-models.md) (and summarized in [cross-project-agent-workflows project memory](../project-memory/memory/cross-project-agent-workflows.md)). The concrete workflow-v1 runtime gates are tracked separately in [WFR-1..WFR-9](WORKFLOW-V1-RUNTIME-PLAN.md); the current API persists jobs but does not dispatch them. This is an architecture and staged implementation until each gate has code, tests, and recorded run evidence. Repository-specific adoption plans are linked from the cross-project index and each repository's own roadmap.
