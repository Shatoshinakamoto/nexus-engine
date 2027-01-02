# Open roadmap rows, one line each

Generated from `nexus-engine` at `73e5b939a` for [BUILD-GUIDE.md](BUILD-GUIDE.md). This page copies states; it does not change them.
It has no check boxes on purpose, so the roadmap counts do not move. Text is cut short: **read the source line before you start.**

**Lane** is a guess from keywords. Build = write code. Connect = the library exists, nothing uses it. Measure = run the study first, build only on a measured gain. Machine = needs the owner's PC or other hardware. Owner = needs a decision; do not build.

Total: 729 rows. Build 427, Connect 8, Machine 190, Measure 71, Owner 33.

## [docs/roadmap/universal-nxm/09-roadmap-goals-and-tasks.md](universal-nxm/09-roadmap-goals-and-tasks.md) (3)

| Row | Line | Lane | Goal | What the row says now |
|---|---|---|---|---|
| UNX-RUN-09 | 217 | Machine | Image backend | Partial (updated 2026-12-08, later; only the GPU path is left): |
| UNX-RUN-21 | 229 | Machine | Isolation feasibility spike: one CPU parser helper and one GPU backend under the intended profile on each operating system | Met on 2026-11-28 (Partial: the Windows measurement remains open): |
| UNX-QA-12 | 320 | Build | A fidelity threshold for conversions (`UNX-GAP-20`): a conversion below the stated threshold is not committed unless the user… | Source done on 2026-11-26 (gate; corpus basis still provisional): |

## [docs/roadmap/ALTERNATIVE-RUNTIMES-PLAN.md](ALTERNATIVE-RUNTIMES-PLAN.md) (11)

| Row | Line | Lane | Goal | What the row says now |
|---|---|---|---|---|
| ALR-1 | 130 | Owner | Engine protocol v1 spec in `docs/specs/`: OpenAI-compatible `/v1/chat/completions`, `/v1/completions`, `/v1/embeddings`;… | deferred (owner 2026-12-02) |
| ALR-3 | 132 | Owner | Supervisor starts engines: command allow-list in config, sandbox, port and token hand-off, health probe, restart limits,… | deferred (owner 2026-12-02). A checker for start commands exists as a library with unit tests… |
| ALR-4 | 133 | Owner | Conformance suite (Python, in `tests/engines/`): runs against any engine URL; checks protocol, streaming, cancellation, limits,… | deferred (owner 2026-12-02; --url/--token, 400/404/413 envelopes, and optional --stream SSE checks added to… |
| ALR-5 | 134 | Owner | Python reference engine in `engines/python/`: FastAPI or standard-library HTTP, PyTorch + transformers, safetensors/GGUF… | deferred (owner 2026-12-02) |
| ALR-6 | 135 | Owner | Kernel plugin C ABI (`include/nexus_kernels.h`): version, capability query, buffer alloc/free, matvec/matmul for Q8_0 / Q4 /… | deferred (owner 2026-12-02) |
| ALR-7 | 136 | Owner | First GPU kernel plugins: HIP (rocBLAS) and SYCL (oneDNN) for `MDC-11`; CUDA only if `MDC-10`'s Rust path proves slower. | deferred (owner 2026-12-02) |
| ALR-8 | 137 | Owner | Benchmark across engines: sweep harness gains an engine label and runs one matrix (engine x model format x device) with the same… | deferred (owner 2026-12-02) |
| ALR-9 | 138 | Owner | ONNX Runtime engine (`ALR-D3`) for embeddings, classifiers and Whisper with DirectML / OpenVINO / QNN / Core ML providers; feeds… | deferred (owner 2026-12-02) |
| ALR-10 | 139 | Owner | vLLM / SGLang adapters (`ALR-D4`): launch and register them as engines for multi-GPU serving comparisons. | deferred (owner 2026-12-02) |
| ALR-11 | 140 | Owner | Python bindings for the native runtime (PyO3, `nexus` Python package): load, generate, embed, inspect slices; wheels built in CI… | deferred (owner 2026-12-02) |
| ALR-12 | 141 | Owner | Contributor guide: how to write an engine, a kernel plugin, run conformance and benchmarks; desktop Settings › Engines page to… | deferred (owner 2026-12-02; protocol/security/conformance guide drafted at… |

## [docs/roadmap/DB-SELF-LEARNING-PLAN.md](DB-SELF-LEARNING-PLAN.md) (4)

| Row | Line | Lane | Goal | What the row says now |
|---|---|---|---|---|
| LRN-10 | 153 | Machine | Near-duplicate error clustering | real-log check failed 2026-12-12 (precision 0.064, LRN-PC-2): Jaccard removed, hints off by default, shapes… |
| LRN-PC-1 | 155 | Machine | Real agent with and without lessons (PC) | not started |
| LRN-PC-2 | 156 | Machine | LRN-10 precision/recall on real error logs (PC) | not started |
| LRN-PC-3 | 157 | Machine | Feedback on a person's real questions (PC) | not started |

## [docs/roadmap/DBRT-ARCHITECTURE-PLAN.md](DBRT-ARCHITECTURE-PLAN.md) (1)

| Row | Line | Lane | Goal | What the row says now |
|---|---|---|---|---|
| DBA-13 | 223 | Machine | Chat-quality eval of routed context on a real model (PC) | not started |

## [docs/roadmap/EMBODIED-INTELLIGENCE-DB-PLAN.md](EMBODIED-INTELLIGENCE-DB-PLAN.md) (7)

| Row | Line | Lane | Goal | What the row says now |
|---|---|---|---|---|
| EMB-9 | 245 | Measure | Blackboard tables: specialists post hypotheses with confidence; a controller picks | study done 2026-12-09: not built |
| EMB-12 | 248 | Measure | Cliché library: code patterns with their tests, applied through `code_replace` | study done 2026-12-09: not built |
| EMB-16 | 253 | Measure | Tree-sitter scanners for the code graph | study done 2026-12-09: not needed |
| EMB-43 | 277 | Build | Remote hands: scoped sandboxed tasks with signed receipts | partial in P2P-AI (scope grammar built; see P2P-AI plan) |
| EMB-44 | 278 | Build | Rehearsal service on spare nodes | design in P2P-AI |
| EMB-45 | 279 | Build | Errand recipe commons (k-anonymity) | design in P2P-AI (needs a pack-v2 recipes segment, not built) |
| EMB-47 | 281 | Build | Consent and identity across the network | partial in P2P-AI |

## [docs/roadmap/LATENCY-PLAN.md](LATENCY-PLAN.md) (3)

| Row | Line | Lane | Goal | What the row says now |
|---|---|---|---|---|
| LAT-10 | 55 | Machine | GQA group sharing in attention: score all query heads of one KV head per key row (one load, several dots). | tried on PC: bit-identical prototype, no consistent gain (SmolLM2 long prefill slower 2 of 3 rounds);… |
| LAT-D2 | 71 | Build | Desktop: replace fixed polling (`useAsync` intervals) with events where the bridge already emits them. | reviewed 2026-12-07, no change: the four polls (Models ps 10 s, Runtime sessions ps 2 s, Runtime health 15… |
| LAT-8 | 53 | Machine | Fuse sibling projections into one dispatch (Q/K/V, gate/up) and keep per-token buffers in the InferenceState (no vec! per block,… | partly: grouped dispatch built (matvec_tensor_group, bit-identity test) but opt-in… |

## [docs/roadmap/MULTI-DEVICE-COMPUTE-PLAN.md](MULTI-DEVICE-COMPUTE-PLAN.md) (17)

| Row | Line | Lane | Goal | What the row says now |
|---|---|---|---|---|
| MDC-3 | 192 | Machine | NUMA-aware pools: one worker pool per NUMA node, weights first-touched by the node that reads them, row shards kept on their… | ~ planner built 2026-12-25 (crates/nexus-runtime/src/numa_pools.rs: per-NUMA node pools, local row-shard… |
| MDC-4 | 193 | Machine | Compute backend interface in `nexus-runtime`: one trait for buffers, matvec/matmul, attention and copies, with CPU and `wgpu`… | ~ built 2026-12-10 (this PR): crates/nexus-runtime/src/compute.rs with the Compute trait (matvec… |
| MDC-5 | 194 | Owner | Per-device GPU safety (needs owner approval of `MDC-D5`): `gpu_safety` gains a device registry, per-device locks and caps, a… | blocked on owner approval |
| MDC-6 | 195 | Machine | Device enumeration and inventory (listing only): every adapter on every allowed backend, VRAM, driver, display flag, PCI… | ~ built 2026-12-10 (this PR): crates/nexus-runtime/src/device_inventory.rs walks every compiled-in backend… |
| MDC-7 | 196 | Machine | Upgrade `wgpu` 0.20 → current in `nexus-ternary-kernels` and `nexus-runtime`, keeping every `gpu_safety` rule; re-check… | ~ built 2026-12-11 (this PR): both crates move to wgpu 30.0.2 and naga 30.0.2 — the same versions cubecl… |
| MDC-8 | 197 | Machine | Whole model on one GPU (`wgpu`): run every layer of a Q8_0 / Q4 text model on one GPU in bounded submissions, KV cache in VRAM,… |  |
| MDC-9 | 198 | Machine | Placement planner for N devices: replaces the single 512 MiB budget with per-device budgets from measured VRAM and throughput;… | ~ built 2026-12-11 (2 PRs): crates/nexus-runtime/src/placement.rs (pure planning, no device created) with… |
| MDC-10 | 199 | Build | CUDA backend in Rust: our kernels through `cubecl-cuda` (if `MDC-19` says go), cuBLAS GEMM through `cudarc`, streams; candle… |  |
| MDC-11 | 200 | Machine | ROCm/HIP backend in Rust through `cubecl-hip` (if `MDC-19` says go); Linux first (ROCm on Windows has narrower GPU support;… |  |
| MDC-12 | 201 | Machine | Metal backend through candle's `metal` feature for media models and own Metal kernels for `.nxm` text. Separate macOS build. |  |
| MDC-13 | 202 | Build | NPUs and Windows ML through `ort` (Rust wrapper for ONNX Runtime) with DirectML, OpenVINO, QNN or Core ML execution providers,… | waits for a stable ort |
| MDC-14 | 203 | Machine | Multi-GPU tensor split for one matrix across GPUs on CUDA (NCCL) and ROCm (RCCL) only; `wgpu` keeps pipeline/expert splits. |  |
| MDC-15 | 204 | Machine | GPU farms: pipeline stages and expert hosts on paired machines over the swarm transport (`MDC-D7`, `MDC-SR-7`); stage placement… | ~ planner & verifier built 2026-12-25 (crates/nexus-runtime/src/farm_placement.rs: paired-only MDC-D7 gate,… |
| MDC-16 | 205 | Machine | Desktop: Devices panel on the Hardware page: every CPU node and GPU with role, VRAM, display badge, consent checkbox per device,… | ~ read-only Devices & placement card built 2026-12-25 (claude-ui/src/views/RuntimeGpu.tsx,… |
| MDC-17 | 206 | Measure | Research: data-centre accelerators (TPU, Inferentia/Trainium, Gaudi) and very large RAM (huge pages, CXL memory tiers): what… |  |
| MDC-19 | 207 | Machine | CubeCL spike: port the Q8_0 matvec and one attention kernel to CubeCL; run them through `cubecl-wgpu` on both owner GPUs (under… | ~ 2026-12-02: crate nexus-gpu-backends built; RX 7900 XT passes on Vulkan and DX12 (DX12 fastest); RX 580… |
| MDC-18 | 208 | Owner | Test hardware gaps: list what is needed for CUDA, Apple, NUMA and NPU evidence (for example a short rented GPU or multi-socket… | ~ decision card written 2026-12-11: MDC-18-HARDWARE-GAPS.md(MDC-18-HARDWARE-GAPS.md) lists each gap (7900 XT… |

## [docs/roadmap/NATIVE-FORMAT-LOADING-PLAN.md](NATIVE-FORMAT-LOADING-PLAN.md) (4)

| Row | Line | Lane | Goal | What the row says now |
|---|---|---|---|---|
| NFL-3 | 146 | Build | Big models directly | todo |
| NFL-7 | 150 | Build | Non-LLM folders | todo |
| NFL-8 | 151 | Measure | Research | todo |
| NFL-1b | 143 | Build | Direct-load switch beside the proxy mode picker (Chat footer and Runtime page): on/off, transcode policy, RAM cap; model picker… | in this PR (see section 7) |

## [docs/roadmap/NATIVE-TOOLS-INTEGRATION-PLAN.md](NATIVE-TOOLS-INTEGRATION-PLAN.md) (48)

| Row | Line | Lane | Goal | What the row says now |
|---|---|---|---|---|
| NTI-4 | 483 | Build | Native LLMLingua-2-style compressor as an opt-in Packer stage and catdb slot | not built 2026-12-12: NTI-3 did not pass (owner rule: build only what measures better); question-aware… |
| NTI-9 | 488 | Machine | Tool pruning by usage + 3-confirmation micro-skills + judge redirect | partial 2026-12-13: pruning −45% tokens; pass side unmeasurable (1.5B floor, never called a tool); 7B re-run… |
| NTI-10 | 489 | Machine | Native browser agent on the CAP-306 broker (indexed elements, action loop, approvals) | partly done 2026-12-12: mcp_nx::browser_agent + broker tabs/back/settle/isolated world/write gate/pop-up… |
| NTI-12 | 491 | Measure | Agent roster importer (agency-agents and same-shape files) + role routing | partly done 2026-12-12: pinned roster third_party/agency-agents + nexus-catdb roles import/pick/eval… |
| NTI-13 | 492 | Measure | Orchestration comparison (agentic-flow, oh-my-claudecode, superpowers, spec-kit, BMAD, Taskmaster) vs CWF/Develop | gap table done 2026-12-12 (item 09(../research/nti-items/09-orchestration-comparison.md), 9 projects incl.… |
| NTI-41 | 520 | Build | Develop tab "Speed up this project" card: scan → ranked list → port with the NEXUS model → verify → enable, with an approval… | done 2026-12-12 (main `c53961a9`): Develop › Quality › Speed up card (feature page §9); brid |
| NTI-44 | 523 | Measure | Real-model porting eval: NEXUS coder models as the agent on upstream's 15 example apps, scored like LiveCodeBench (pass@1 =… | done 2026-12-13 in the cloud (feature page §12): `scripts/research/nti44_porting_eval.py`, pas |
| NTI-53 | 532 | Machine | Explain layer for large machine-made artifacts: dependency outline marking checked / assumed / unexplained parts (documenter +… | done 2026-12-13 (study; owner review open as `NTI-PC-53`): prototype `nexus-codescan` example… |
| NTI-54 | 533 | Build | Merged into `NTI-24` (2026-12-12 second pass): the same inventory, now also checking that hybrid X25519+ML-KEM-768 TLS key… | merged |
| NTI-65 | 544 | Machine | Notebook view: pick sources, cited answers, optional podcast-style audio overview on native TTS (Open Notebook / NotebookLM idea) | done 2026-12-13 (study; owner listening open as `NTI-PC-65`): Qwen2.5-1.5B on the native runtime answers… |
| NTI-69 | 548 | Measure | Audit every approval surface (CLI, desktop cards, MCP gateway, browser agent): the raw action is shown first and any… | done 2026-12-12 (audit, 17 surfaces): fixed a `FILE:` approval that showed only line counts, unfiltered… |
| NTI-70 | 549 | Machine | Windows (and macOS) path for the `nexus-docconv` helper: AppContainer + Job Object like the S2 converter (`sandbox_windows.rs`),… | Windows path built 2026-12-25 (sandbox_windows::spawn_docconv + is_in_app_container(); helper refuses to… |
| NTI-77 | 556 | Measure | Browser agent screenshots in the screen atlas (`EMB-1`): one capped JPEG per step keyed by URL + layout hash, so a repeat visit… | built 2026-12-13 (7B gate not met, see the end of this cell): route memory in the screen atlas… |
| NTI-78 | 557 | Machine | Browser agent in the runtime and the desktop: an opt-in route and MCP-NX tool (`NEXUS_BROWSER_AGENT=1`) whose approvals are the… | partly done 2026-12-13 (desktop part, main): NEXUS Desktop Tools › Browser agent (feature… |
| NTI-87 | 566 | Build | Browser-agent fixes from the 7B gate (`NTI-10`, 14/20): resolve a relative `navigate` link against the current page and run the… | built 2026-12-12 (`resolve_relative`, repeat and "page did not change" notes, one send-back of an answer… |
| NTI-92 | 571 | Build | Root workspace rustls provider ring → aws-lc-rs for gateway, swarm and clients (follow-up of `NTI-24`) | built 2026-12-12, cloud gate met (feature page): new crate `nexus-tls` (aws-lc-rs 1.20.0 provider,… |
| NTI-93 | 572 | Measure | Hybrid post-quantum handshake (or TLS 1.3) for the Noise channels in `nexus-mesh` and push notify (follow-up of `NTI-24`) | design done 2026-12-12 (study(../research/nti93-noise-post-quantum.md)): snow's built-in HFS is pre-standard… |
| NTI-96 | 575 | Build | Register the `nexus://` scheme with the OS (`tauri-plugin-deep-link`) so an "Add to NEXUS" link clicked in a browser opens the… | done 2026-12-12 (`claude-rust/src-tauri/src/deep_link.rs`, `mcp_link::os_link_event`,… |
| NTI-98 | 577 | Build | Develop "Draft UI from screenshot" on a native vision model (follow-up of `NTI-67`): answer saved as a draft file the person… | built 2026-12-20 (`nexus draft-ui SHOT.png --model M` in `claude-rust/core/src/ui_draft.rs`: repetition… |
| NTI-99 | 578 | Build | Gemini-API surface in router9 (`/v1beta/models/*:generateContent` and `:streamGenerateContent`) so Gemini CLI can use NEXUS… | built 2026-12-13: `crates/nexus-router9/src/gemini.rs` + `/v1beta/models/*` route, key in `x-goog-api-key`… |
| NTI-101 | 580 | Build | `NTI-8` folding measured with a real model choosing its own follow-up queries (agent loop over the same 19 recorded outputs +… | not started |
| NTI-103 | 582 | Connect | MCP-NX destructive confirmation cards (CAP-289) in the desktop: a production route that lists pending cards to the shell only,… | built 2026-12-25 (`exec_gate.rs` pending/released card store hiding HMAC signatures when… |
| NTI-105 | 584 | Measure | Opt-in grounded front matter for converted documents: a local model on the NEXUS runtime fills title, authors, date, type,… | built 2026-12-13, gate NOT met (feature page §11): `nexus-docconv |
| NTI-106 | 585 | Machine | Hybrid Ed25519 + ML-DSA-65 for the other long-lived signed artifacts: catdb archives and lesson bundles, embodb packs, sitelearn… | part 1 done 2026-12-13 (feature page(../features/hybrid-signatures.md)); part 2 built 2026-12-25… |
| NTI-107 | 586 | Measure | Notebook view in NEXUS Desktop and CLI: the person picks catdb documents/categories as sources, answers come from those only,… | built 2026-12-13, gate NOT met (feature page): `nexus-catdb notebook ask |
| NTI-108 | 587 | Connect | Explain outline for large diffs in the Develop board and `nexus` CLI: checked / reached / assumed / unexplained marks per… | partly done 2026-12-13: library nexus_codescan::explain + nexus explain BASE..HEAD |
| NTI-109 | 588 | Machine | Real Windows isolation for untrusted code (run-code, desktop Run, Lean solutions): AppContainer or a restricted token plus a… | built for Python/JS `run-code` & desktop Run 2026-12-25 (`claude-rust/core/src/win_sandbox.rs`… |
| NTI-111 | 589 | Measure | Answer-only line against placeholder echoes for small local coding models in NEXUS's own agent prompts (from `NTI-7`: "# YOUR… | closed 2026-12-13, gate NOT met, not built: held-out LCB v5 easy 40, Qwen2.5-Coder-1.5B 5 → 4, SmolLM2-1.7B… |
| NTI-113 | 591 | Measure | Front matter authors (found by `NTI-105`): take signers from signature and contact lines of press releases and memos, strip… | built 2026-12-16; gate on NEW held-out set 3 NOT met 2026-12-20 (44 docs: overall 82.6 percent, authors 50… |
| NTI-114 | 592 | Measure | Notebook retrieval (found by `NTI-107`): rank sections by heading and body (heading words count more), show up to 6 passages… | built 2026-12-16; gate on the NEW 24-question set NOT met 2026-12-20 (7B: 13 of 20 in scope right = 65… |
| NTI-117 | 595 | Build | Open `model.yaml` files (MIT open standard, Draft 1.0): Hugging Face sources open in Discover, metadata and sampling hints… | done 2026-12-13 (`claude-rust/core/src/model_yaml.rs`, `hub.modelYaml`, Discover "Open model.yaml";… |
| NTI-123 | 601 | Build | Kaggle Models source (anonymous search; download with the person's Kaggle token after its licence is shown) | done 2026-12-14 (search + "Open on Kaggle" link-out; download NOT offered: file list needs a token, archives… |
| NTI-125 | 603 | Build | Cloud tab: OpenRouter model catalog (context, price, open-weight link) used through Connections | done 2026-12-13: `source_openrouter.rs` (fixed catalog address, allow-listed ids, prices per 1M tokens,… |
| NTI-132 | 610 | Measure | Browser-agent loop fixes, round 2 (found by the `NTI-87` re-run): a third identical action is refused instead of run, with the… | partly done |
| NTI-133 | 611 | Build | Route memory reach (found by the `NTI-77` gate): replay the first step from the start page and same-page `extract` steps when… | built 2026-12-16 (`key_of` & `replay_action` support `Action::Extract` as `key:extract`, `next_step` replays… |
| NTI-134 | 612 | Build | Browser-agent page finding (found by the `NTI-132` second held-out set, 0/10 with and without the guards): when no link on the… | built 2026-12-16 (`RunPages::start_list` highlights top-level `More`/`menu`/`company`/`about` links in… |
| NTI-138 | 616 | Connect | Kaggle download with the person's Kaggle token (found by `NTI-123`): only if Kaggle publishes a per-file SHA-256 (or the owner… | partly built: searching Kaggle is in the desktop, downloading is not. The download code is a library with… |
| NTI-144 | 617 | Build | Resume framing after Compact (found by `NTI-83`): when a session has compacted steps, the first turn says the task is being… | partly done 2026-12-24: resume framing implemented in claude-rust/core/src/agent_cli.rs (turns, verified by… |
| NTI-110 | 618 | Build | Browser agent as an opt-in runtime route and MCP-NX tool (`NEXUS_BROWSER_AGENT=1`) so an agent in chat can ask for a browser… | route + virtual tool built 2026-12-25 (NEXUS_BROWSER_AGENT=1, POST /v1/nexus/browser-agent/run, virtual… |
| NTI-145 | 624 | Measure | Front matter authors gate on a NEW held-out set 4 (at least 40 documents written before any run; set 3 is spent), after the… | built 2026-12-22; gate on NEW held-out set 4 NOT met (48 docs: overall 92.0 percent, authors 77.1 percent, 1… |
| NTI-146 | 625 | Measure | Notebook fact lookup (found by `NTI-114`): when the right page is shown but the passage holding the asked number or name is not,… | built 2026-12-21 (`window` in notebook.rs, run… |
| NTI-147 | 626 | Machine | Speed-up card on Windows with a windows-gnu Rust default (found by `NTI-PC-4`): Node ports fail to build because napi-build… | partly built 2026-12-22: RUSTUP_TOOLCHAIN now reaches the card's fast-anything run (CHECK_ENV_ALLOW), so… |
| NTI-148 | 627 | Build | Notebook retrieval follow-up (found by `NTI-146`): the two misses were questions whose passage was not shown at all… | built 2026-12-22 (`rank_words` in notebook.rs: parts of hyphen and underscore words also match;… |
| NTI-150 | 634 | Build | Broad child-safety screen false flag on technical text (found by `NTI-148`): the SWITCHABLE broad screen refuses a prompt whose… | none |
| NTI-151 | 635 | Build | Front matter authors: cut a title in front of a name that no list knows ("Dña.", "Captain", "Maître", "The Reverend": 6 of the 7… | none |
| NTI-152 | 636 | Build | Front matter: a company is never the author of an invoice, a chair or quoted president is not added beside the person who… | none |
| NTI-153 | 637 | Build | Front matter, what set 7 left (found by `NTI-152`): "Studio Associato" companies, an illustrator beside the writer, the chair… | none |
| NTI-154 | 638 | Build | Broad child-safety screen false flag on Spanish ordinals (found by `NTI-152`): "menores de 18 años" with "Sexta" (sixth) is… | none |

## [docs/roadmap/OMNIMODAL-GENERATIVE-CORTEX-PLAN.md](OMNIMODAL-GENERATIVE-CORTEX-PLAN.md) (4)

| Row | Line | Lane | Goal | What the row says now |
|---|---|---|---|---|
| OGEC-8 | 184 | Build | Flow-matching samplers and DiT token skipping (`OGEC-M4` for transformers) on FLUX.1-schnell / SD3-class models. | blocked: no DiT / flow-matching engine in the runtime (checked on main 2026-12-22; FLUX.1-schnell at 12 B… |
| OGEC-10 | 187 | Machine | Research: one backbone driving an image generator (MetaQuery-style connector from an LLM hidden state to the U-Net text… | blocked 2026-12-07 after research (section 9.20): needs a native diffusion trainer and a GPU slot |
| OGEC-11 | 188 | Machine | Research: full-duplex speech model (Moshi / Mimi class) natively. | blocked 2026-12-07 after research (section 9.21): Mimi codec runs natively on CPU (step 1); the 7B Moshi… |
| OGEC-12 | 189 | Measure | Research: joint audio-video generation / lip sync (`OGEC-C8`). | blocked 2026-12-07 after research (section 9.22): no allow-listed joint audio-video model fits; timestamps… |

## [docs/roadmap/PEER-SWARM-PLAN.md](PEER-SWARM-PLAN.md) (1)

| Row | Line | Lane | Goal | What the row says now |
|---|---|---|---|---|
| SWM-20 | 184 | Build | A NEXUS Desktop copy started with `--nexus-data-dir` keeps its peer swarm in its own data folder: own settings and consent, node… | ~ Built 2026-12-22 (community hub thread): launch plan in Rust and TypeScript,… |

## [docs/roadmap/RUBIKS-CUBE-RUNTIME-PLAN.md](RUBIKS-CUBE-RUNTIME-PLAN.md) (7)

| Row | Line | Lane | Goal | What the row says now |
|---|---|---|---|---|
| RCR-7 | 89 | Machine | Slice-swept serving for models larger than RAM. Tiles of all waiting sessions cross each slice while it is resident; slices… | PC pass: batched serving already reads each mapped weight page once per step for all running sessions; the… |
| RCR-9 | 91 | Connect | Width sub-models (mode B / C). Head and FFN-channel subsets as drafts or background readers; dynamic promotion to full width. | not connected: a library with unit tests since 2026-12-25 (crates/nexus-runtime/src/width_submodel.rs:… |
| RCR-10 | 92 | Machine | Slice placement. Stage-parallel workers pinned per NUMA node; CPU + GPU slice split once GPU covers whole layers; peers holding… | research |
| RCR-12 | 94 | Owner | Whisper and MusicGen decoders. Ring of decoder sessions over one loaded model; streaming audio windows appended at step… | measured 2026-12-08, parked: Whisper tiny, 4 windows: encoder batch 0.92x (slower), 24 decoder steps batch… |
| L106 | 106 | Machine | docs/roadmap/RUBIKS-CUBE-RUNTIME-PLAN.md:106 / RCR-10: measure on a 2-socket, GPU or multi-peer setup where slices own separate… | open |
| L115 | 115 | Machine | docs/roadmap/RUBIKS-CUBE-RUNTIME-PLAN.md:115 / RCR-3: measure expert-major MoE batching on models larger than RAM. The… | open |
| L126 | 126 | Machine | docs/roadmap/RUBIKS-CUBE-RUNTIME-PLAN.md:126 / RCR-13 part 3: slice count, ring mode and slice duty cycle in the desktop, once… | open |

## [docs/roadmap/RUNTIME-METHODS-PLAN.md](RUNTIME-METHODS-PLAN.md) (3)

| Row | Line | Lane | Goal | What the row says now |
|---|---|---|---|---|
| RTM-10 | 56 | Machine | Shared-prefix attention (Hydragen-style): sessions forked from one prefix compute prefix attention once per step (stacked… | research (2026-12-07, cloud lab): examples/shared_prefix_attn_lab.rs; outputs match within 1.1e-7; 8… |
| RTM-13 | 59 | Connect | Superposed drafts for "give me k alternatives" and short completions, gated by `RTM-6` width cost. | not connected: a library with unit tests since 2026-12-25 (crates/nexus-runtime/src/superposed_drafts.rs:… |
| RTM-15 | 61 | Measure | Workflow stations (assembly line): planner model, writer model and test runner as stations with work-in-progress limits sized by… | not connected: a library with unit tests since 2026-12-25 (crates/nexus-runtime/src/workflow_stations.rs:… |

## [docs/roadmap/STORAGE-AND-DIAGNOSTICS-PLAN.md](STORAGE-AND-DIAGNOSTICS-PLAN.md) (1)

| Row | Line | Lane | Goal | What the row says now |
|---|---|---|---|---|
| DRV-14 | 59 | Machine | Resource guard on the same monitor (owner request 2026-12-06): RAM, CPU and later GPU (behind the GPU safety rules) as sources… | ~ 2026-12-07: resource_monitor.rs (free RAM + CPU, 1 s samples, bounded) and the resource guard on it, used… |

## [docs/roadmap/SWEEP-MODES-ROADMAP.md](SWEEP-MODES-ROADMAP.md) (14)

| Row | Line | Lane | Goal | What the row says now |
|---|---|---|---|---|
| SWP-17 | 40 | Build | Parallel cycles across loaded engines or P2P peers (map step), then a merge step | Built (opt-in) |
| SWP-C8 | 54 | Build | `mode: auto` (Adaptive-RAG-style router choosing the mode per question) | Built (opt-in) |
| SWP-R2 | 60 | Build | HyDE query expansion before ranking | Built (opt-in) |
| SWP-R3 | 61 | Build | Dense slice index (native embeddings) fused with BM25 by reciprocal rank | Built (opt-in) |
| SWP-R4 | 62 | Build | RAPTOR-style two-level sweep (cluster summaries, then descend) | Built (opt-in) |
| SWP-R5 | 63 | Measure | Mamba/SSM state carry for incremental sweeps on hybrid models | Research |
| SWP-R6 | 64 | Measure | Quest-style query-aware KV page selection | Research |
| SWP-R7 | 65 | Build | Sampled k-way self-consistency vote | Built (opt-in) |
| SWP-R8 | 66 | Build | Per-token log-probs in `GenerationResult`, then a confidence floor in the stop rule | Built (opt-in) |
| SWP-R10 | 68 | Build | Answer-relevance check on grounded evidence (two-hop bridge stops) | Built (opt-in, default off) (2026-12-10: `sweep_exec` rejects a reply whose cited slice does not support the… |
| SWP-W1 | 91 | Machine | CALM-style early exit with calibrated confidence | Research (EXP-SWP-09: per-layer top-1 agreement with the last layer on real prompts; needs the PC pass) |
| SWP-W2 | 92 | Measure | LayerSkip early exit + self-speculative verification (for models trained with it) | Research (needs a LayerSkip-trained checkpoint; none is converted yet) |
| SWP-W3 | 93 | Measure | Mixture-of-Depths routing at inference (for MoD-trained models) | Research (no public MoD-trained checkpoint to convert; kept as research) |
| SWP-W5 | 95 | Machine | Next-layer expert prefetch (pre-gating heuristic) | Research (same-layer prefetch NRT-4 measured a net loss on the 671B PC run, 2026-12-01: 472 s vs 346 s to… |

## [docs/roadmap/WORKFLOW-V1-RUNTIME-PLAN.md](WORKFLOW-V1-RUNTIME-PLAN.md) (6)

| Row | Line | Lane | Goal | What the row says now |
|---|---|---|---|---|
| WFR-1 | 13 | Machine | Canonical workflow-v1 JSON Schema, typed Rust/Go validators and shared positive/negative fixtures. | partial (Rust schema registry/schemas/workflow-v1.schema.json, crates/nexus-proxy/src/workflow_contract.rs… |
| WFR-5 | 17 | Machine | Durable task attempts and signed worker leases. | partial (gateway store + /claim, /renew, /revoke, /leases/expire routes tested in workflow_v1_e2e; a lease… |
| WFR-6 | 18 | Machine | Gateway scheduler and dispatch lifecycle. | partial (MAX_ACTIVE_RUNS_PER_TENANT quota, atomic /cancel with 409 on terminal state, and… |
| WFR-7 | 19 | Machine | Tenant-isolated artifact service. | partial (gateway /artifacts upload/download, SHA-256 verification, traversal guard, size/quota caps,… |
| WFR-8 | 20 | Build | Worker-local execution enforcement and P2P adapter. | partial (live Go gateway/node dispatch, protocol matrix, wire capture & policy helpers merged in… |
| WFR-9 | 21 | Build | Approval binding, independent verification and adversarial end-to-end coverage. | partial (single-use approvals bound to one task, and verdicts that a worker cannot give on its own work, are… |

## [docs/reports/20261120-remediation-brainstorm-and-build-plan.md](../reports/20261120-remediation-brainstorm-and-build-plan.md) (2)

| Row | Line | Lane | Goal | What the row says now |
|---|---|---|---|---|
| L170 | 170 | Machine | docs/reports/20261120-remediation-brainstorm-and-build-plan.md:170 / 7. GPU preflight + bounded Q8 tiling /… | open |
| L172 | 172 | Measure | docs/reports/20261120-remediation-brainstorm-and-build-plan.md:172 / 9. Three-format and model benchmark / compiler, research… | open |

## [docs/roadmap/NXLLM-ROADMAP.md](NXLLM-ROADMAP.md) (3)

| Row | Line | Lane | Goal | What the row says now |
|---|---|---|---|---|
| L628 | 628 | Build | docs/roadmap/NXLLM-ROADMAP.md:628 / [~] Exit gate (recurring): each release-planning cycle records a dated review in the | open |
| L197 | 197 | Build | docs/roadmap/NXLLM-ROADMAP.md:197 / Exit gate: converting a stock `llama3.2:3b` Ollama blob produces a `.nexus` | open |
| L217 | 217 | Build | docs/roadmap/NXLLM-ROADMAP.md:217 / Exit gate: tokens/second within a stated factor of llama.cpp on CPU. | open |

## [docs/track2/agent-capability-roadmap.md](../track2/agent-capability-roadmap.md) (8)

| Row | Line | Lane | Goal | What the row says now |
|---|---|---|---|---|
| L142 | 142 | Build | docs/track2/agent-capability-roadmap.md:142 / 0. Truth baseline / Release/evaluation / Clean reproducible four-model run, honest… | open |
| L143 | 143 | Build | docs/track2/agent-capability-roadmap.md:143 / 1. Tool foundation / Agent/security / canonical calls, deterministic calculator,… | open |
| L144 | 144 | Build | docs/track2/agent-capability-roadmap.md:144 / 2. Durable projects / Storage/platform / workspace selection, transactional… | open |
| L145 | 145 | Build | docs/track2/agent-capability-roadmap.md:145 / 3. Safe execution / Platform/security / isolated test/build worker,… | open |
| L146 | 146 | Build | docs/track2/agent-capability-roadmap.md:146 / 4. Browser + MCP / Integrations/security / isolated browser broker, registered… | open |
| L147 | 147 | Build | docs/track2/agent-capability-roadmap.md:147 / 5. Fidelity and v2 packaging / Compiler/runtime / architecture contracts, exact… | open |
| L148 | 148 | Machine | docs/track2/agent-capability-roadmap.md:148 / 6. GPU and capacity / Runtime/performance / enforceable resource manager,… | open |
| L149 | 149 | Measure | docs/track2/agent-capability-roadmap.md:149 / 7. Knowledge and research / Retrieval/evaluation / authorized corpus ingestion,… | open |

## [docs/track2/fourth-mode-and-nextgen-format-brainstorm.md](../track2/fourth-mode-and-nextgen-format-brainstorm.md) (8)

| Row | Line | Lane | Goal | What the row says now |
|---|---|---|---|---|
| L614 | 614 | Build | docs/track2/fourth-mode-and-nextgen-format-brainstorm.md:614 / Phase 4A — Lock the `SafeTensors-NX` Cell-Major & `.nxm` v2… | open |
| L615 | 615 | Build | docs/track2/fourth-mode-and-nextgen-format-brainstorm.md:615 / Finalize the exact binary layout for 4096-byte page-aligned… | open |
| L616 | 616 | Build | docs/track2/fourth-mode-and-nextgen-format-brainstorm.md:616 / Specify the configurable `$M \times #B$` slicer and the two… | open |
| L617 | 617 | Build | docs/track2/fourth-mode-and-nextgen-format-brainstorm.md:617 / Phase 4B — Lock the Companion Fork Contracts (`Tokenizer-NX`,… | open |
| L618 | 618 | Build | docs/track2/fourth-mode-and-nextgen-format-brainstorm.md:618 / Specify the partitioned 32-bit `Tokenizer-NX` opcode space… | open |
| L619 | 619 | Build | docs/track2/fourth-mode-and-nextgen-format-brainstorm.md:619 / Phase 4C — Lock the Self-Growing `.nxdataset` Ledger, Teacher… | open |
| L620 | 620 | Build | docs/track2/fourth-mode-and-nextgen-format-brainstorm.md:620 / Define the deterministic verification gate that governs when a… | open |
| L621 | 621 | Build | docs/track2/fourth-mode-and-nextgen-format-brainstorm.md:621 / Specify the cryptographic envelope (`Ed25519` provenance… | open |

## [docs/track2/nexus-anti-degradation-and-repair.md](../track2/nexus-anti-degradation-and-repair.md) (6)

| Row | Line | Lane | Goal | What the row says now |
|---|---|---|---|---|
| L207 | 207 | Build | docs/track2/nexus-anti-degradation-and-repair.md:207 / Prerequisites: resolve the security/correctness blockers in existing… | open |
| L208 | 208 | Build | docs/track2/nexus-anti-degradation-and-repair.md:208 / Offline evidence prototype: an isolated synthetic SQLite/FTS store with… | open |
| L209 | 209 | Build | docs/track2/nexus-anti-degradation-and-repair.md:209 / Failure ledger and repair: minimal scoped records, review/expiry,… | open |
| L210 | 210 | Build | docs/track2/nexus-anti-degradation-and-repair.md:210 / Controlled deployment: host-owned learning modes, user-visible… | open |
| L211 | 211 | Measure | docs/track2/nexus-anti-degradation-and-repair.md:211 / Model research: evaluate N25–N30 and staged training separately from the… | open |
| L212 | 212 | Build | docs/track2/nexus-anti-degradation-and-repair.md:212 / Optional shared knowledge: only after specific consent, review, rights,… | open |

## [docs/track2/nexus-brain-desktop-continuous-learning.md](../track2/nexus-brain-desktop-continuous-learning.md) (12)

| Row | Line | Lane | Goal | What the row says now |
|---|---|---|---|---|
| L214 | 214 | Build | docs/track2/nexus-brain-desktop-continuous-learning.md:214 / Trust and correctness first: resolve documented isolation,… | open |
| L215 | 215 | Build | docs/track2/nexus-brain-desktop-continuous-learning.md:215 / Offline cognitive loop: same model plus structured… | open |
| L216 | 216 | Build | docs/track2/nexus-brain-desktop-continuous-learning.md:216 / Synthetic desktop fixture: mock frame/input adapter and disposable… | open |
| L217 | 217 | Build | docs/track2/nexus-brain-desktop-continuous-learning.md:217 / GUI Docker/log fixture: in the isolated VM, use a non-privileged… | open |
| L218 | 218 | Build | docs/track2/nexus-brain-desktop-continuous-learning.md:218 / Background knowledge jobs: implement host-owned… | open |
| L219 | 219 | Measure | docs/track2/nexus-brain-desktop-continuous-learning.md:219 / Practice and training research: only after data-rights review,… | open |
| L220 | 220 | Build | docs/track2/nexus-brain-desktop-continuous-learning.md:220 / Optional advanced experiments: evaluate B1–B11 individually and in… | open |
| L224 | 224 | Build | docs/track2/nexus-brain-desktop-continuous-learning.md:224 / Control: desktop observe and input default off, grants are… | open |
| L225 | 225 | Build | docs/track2/nexus-brain-desktop-continuous-learning.md:225 / Truthfulness: report selected log range, observable gaps and… | open |
| L226 | 226 | Build | docs/track2/nexus-brain-desktop-continuous-learning.md:226 / Learning: each category's off / idle-only / anytime behavior is… | open |
| L227 | 227 | Build | docs/track2/nexus-brain-desktop-continuous-learning.md:227 / Security and privacy: test untrusted screen/log instructions,… | open |
| L228 | 228 | Build | docs/track2/nexus-brain-desktop-continuous-learning.md:228 / Value: preregister strong same-model and existing-agent baselines,… | open |

## [docs/track2/nexus-evidence-mode.md](../track2/nexus-evidence-mode.md) (7)

| Row | Line | Lane | Goal | What the row says now |
|---|---|---|---|---|
| L200 | 200 | Build | docs/track2/nexus-evidence-mode.md:200 / 0. Containment and truth / Resolve authentication, cache/TTL, artifact ownership,… | open |
| L201 | 201 | Build | docs/track2/nexus-evidence-mode.md:201 / 1. Offline skeleton / Parse a bounded proposed manifest, capability discovery and event… | open |
| L202 | 202 | Build | docs/track2/nexus-evidence-mode.md:202 / 2. Local evidence / Ingest a small authorized static corpus into SQLite/FTS, retain… | open |
| L203 | 203 | Build | docs/track2/nexus-evidence-mode.md:203 / 3. Real model loop / Connect one supported text model with a versioned tool-call… | open |
| L204 | 204 | Build | docs/track2/nexus-evidence-mode.md:204 / 4. Sandboxed expansion / Add file parsers, browser and MCP plus optional image models… | open |
| L205 | 205 | Measure | docs/track2/nexus-evidence-mode.md:205 / 5. Experimental evidence programs / Prototype typed query/compute graph and compare… | open |
| L206 | 206 | Measure | docs/track2/nexus-evidence-mode.md:206 / 6. Optional federation and training / Reviewed knowledge sharing first; later study… | open |

## [docs/track2/nexus-intent-to-outcome-frontier.md](../track2/nexus-intent-to-outcome-frontier.md) (6)

| Row | Line | Lane | Goal | What the row says now |
|---|---|---|---|---|
| L198 | 198 | Build | docs/track2/nexus-intent-to-outcome-frontier.md:198 / Prerequisites: address documented authentication, isolation, calculator… | open |
| L199 | 199 | Build | docs/track2/nexus-intent-to-outcome-frontier.md:199 / Offline host contract: implement a tiny bounded schema, host-owned event… | open |
| L200 | 200 | Build | docs/track2/nexus-intent-to-outcome-frontier.md:200 / Measure prompt versus host checklist: establish whether normal prompting… | open |
| L201 | 201 | Build | docs/track2/nexus-intent-to-outcome-frontier.md:201 / Opt-in model training: evaluate an adapter with licensed data and… | open |
| L202 | 202 | Build | docs/track2/nexus-intent-to-outcome-frontier.md:202 / New model architecture only if justified: implement and train optional… | open |
| L203 | 203 | Build | docs/track2/nexus-intent-to-outcome-frontier.md:203 / Careful integration: extend to authorized project work, sandbox, browser… | open |

## [docs/track2/nexus-native-frontier-architecture.md](../track2/nexus-native-frontier-architecture.md) (6)

| Row | Line | Lane | Goal | What the row says now |
|---|---|---|---|---|
| L166 | 166 | Measure | docs/track2/nexus-native-frontier-architecture.md:166 / Now: specify datasets, protocol and offline simulators; resolve… | open |
| L167 | 167 | Build | docs/track2/nexus-native-frontier-architecture.md:167 / First model work: train only a small compatible adapter on authorized… | open |
| L168 | 168 | Measure | docs/track2/nexus-native-frontier-architecture.md:168 / Architecture research: try one new component at a time—state slots,… | open |
| L169 | 169 | Build | docs/track2/nexus-native-frontier-architecture.md:169 / System integration: only after offline gates, test local hosted tools… | open |
| L170 | 170 | Measure | docs/track2/nexus-native-frontier-architecture.md:170 / Optional training/personalization: first ship separate opt-in background… | open |
| L171 | 171 | Build | docs/track2/nexus-native-frontier-architecture.md:171 / Real-world claims: evaluate strong existing model-and-agent systems,… | open |

## [docs/track2/nexus-native-model-research.md](../track2/nexus-native-model-research.md) (5)

| Row | Line | Lane | Goal | What the row says now |
|---|---|---|---|---|
| L169 | 169 | Measure | docs/track2/nexus-native-model-research.md:169 / Fixture: synthetic, isolated file-search/calculator/service simulator. Generate… | open |
| L170 | 170 | Measure | docs/track2/nexus-native-model-research.md:170 / Splits: isolate task templates, simulated projects and tool/schema families;… | open |
| L171 | 171 | Measure | docs/track2/nexus-native-model-research.md:171 / Arms: A: base model with normal prompt; B: base with identical event schema and… | open |
| L172 | 172 | Measure | docs/track2/nexus-native-model-research.md:172 / Measurements: exact task success by independent simulator state, call/schema… | open |
| L173 | 173 | Measure | docs/track2/nexus-native-model-research.md:173 / Go/no-go: define improvement and regression tolerances *before* running;… | open |

## [docs/track2/nexus-relational-reasoning-frontier.md](../track2/nexus-relational-reasoning-frontier.md) (6)

| Row | Line | Lane | Goal | What the row says now |
|---|---|---|---|---|
| L174 | 174 | Build | docs/track2/nexus-relational-reasoning-frontier.md:174 / Foundation first: repair known correctness, authorization and isolation… | open |
| L175 | 175 | Build | docs/track2/nexus-relational-reasoning-frontier.md:175 / Test simple tools: host-backed bounded ledger, exact calculator and… | open |
| L176 | 176 | Build | docs/track2/nexus-relational-reasoning-frontier.md:176 / Train an optional adapter: only licensed/consented training data,… | open |
| L177 | 177 | Build | docs/track2/nexus-relational-reasoning-frontier.md:177 / Explore architecture if warranted: add trained slots or relation module… | open |
| L178 | 178 | Build | docs/track2/nexus-relational-reasoning-frontier.md:178 / Expand usability cautiously: test local document and code… | open |
| L179 | 179 | Build | docs/track2/nexus-relational-reasoning-frontier.md:179 / Monitor and repair: retain scoped failure-pattern metadata and… | open |

## [docs/track2/unified-nxm-format-consolidation-plan.md](../track2/unified-nxm-format-consolidation-plan.md) (13)

| Row | Line | Lane | Goal | What the row says now |
|---|---|---|---|---|
| L44 | 44 | Build | docs/track2/unified-nxm-format-consolidation-plan.md:44 / Endpoint: `POST /v1/nexus/format/verify`… | open |
| L45 | 45 | Build | docs/track2/unified-nxm-format-consolidation-plan.md:45 / What it executes today: | open |
| L46 | 46 | Build | docs/track2/unified-nxm-format-consolidation-plan.md:46 / Emits a deterministic GGUF v3 fixture… | open |
| L47 | 47 | Build | docs/track2/unified-nxm-format-consolidation-plan.md:47 / Compiles `.nexus` v1 via `compile_auto` (`QuantPolicy::TernaryHybrid`… | open |
| L48 | 48 | Build | docs/track2/unified-nxm-format-consolidation-plan.md:48 / Compiles FFN projections via `compile_ffn_to_cell_major`, verifies… | open |
| L49 | 49 | Build | docs/track2/unified-nxm-format-consolidation-plan.md:49 / On-disk verification (`{ "model": "<name>" }`) validates any `.nexus`… | open |
| L52 | 52 | Build | docs/track2/unified-nxm-format-consolidation-plan.md:52 / Delivered in Stage 2.1 & 2.2 (`UNX-FMT-02`, `UNX-CON-13`): | open |
| L53 | 53 | Build | docs/track2/unified-nxm-format-consolidation-plan.md:53 / Done 2026-11-24 (`UNX-FMT-02`,… | open |
| L54 | 54 | Build | docs/track2/unified-nxm-format-consolidation-plan.md:54 / Done 2026-11-25 (`UNX-CON-13`): Streaming `.nxm` v2 compiler… | open |
| L55 | 55 | Build | docs/track2/unified-nxm-format-consolidation-plan.md:55 / Remaining real-model gate (Stage 2.3): | open |
| L56 | 56 | Build | docs/track2/unified-nxm-format-consolidation-plan.md:56 / Validate real open-weight checkpoints (`Qwen2.5-1.5B/7B`,… | open |
| L59 | 59 | Build | docs/track2/unified-nxm-format-consolidation-plan.md:59 / Delivered in `v2.9`: `Tab 02 (Unified Models)` now presents one… | open |
| L60 | 60 | Build | docs/track2/unified-nxm-format-consolidation-plan.md:60 / Next UI step: Add per-row Execution Mode Switcher (`Standard / Native… | open |

## [docs/track2/universal-model-design.md](../track2/universal-model-design.md) (7)

| Row | Line | Lane | Goal | What the row says now |
|---|---|---|---|---|
| L561 | 561 | Build | docs/track2/universal-model-design.md:561 / Regression coverage for source metadata, stop strings, packed experts and | open |
| L563 | 563 | Build | docs/track2/universal-model-design.md:563 / Define a versioned capability/graph schema and conformance fixtures for | open |
| L565 | 565 | Build | docs/track2/universal-model-design.md:565 / Extend the toy container toward a single file with source and ternary | open |
| L568 | 568 | Build | docs/track2/universal-model-design.md:568 / Implement the three explicitly selectable tensor execution modes and their payload | open |
| L573 | 573 | Machine | docs/track2/universal-model-design.md:573 / Implement persistent GPU execution and explicit, measured multi-device | open |
| L575 | 575 | Build | docs/track2/universal-model-design.md:575 / Define and implement the model-integrated spatial context graph and its | open |
| L578 | 578 | Build | docs/track2/universal-model-design.md:578 / Add evidence-based configuration search and actual cross-backend execution, | open |

## [docs/roadmap/universal-nxm/07-nexus-parity-map.md](universal-nxm/07-nexus-parity-map.md) (13)

| Row | Line | Lane | Goal | What the row says now |
|---|---|---|---|---|
| PAR-B1 | 70 | Build | OpenAI-dialect chat | open |
| PAR-C5 | 90 | Build | Workspaces | open |
| PAR-D1 | 96 | Build | Model Context Protocol servers | open |
| PAR-D4 | 99 | Build | Agent builder, scheduled tasks | open |
| PAR-D5 | 100 | Build | Web search | open |
| PAR-G1 | 124 | Build | Text to image | open |
| PAR-G4 | 127 | Build | Adapters, control models, upscalers | open |
| PAR-G6 | 129 | Build | Gallery with settings stored in the result | open |
| PAR-K5 | 166 | Build | Multi-user with roles | open |
| PAR-L6 | 181 | Build | Quantise and convert with calibration data | open |
| BR-24 | 217 | Build | Image backend with adapters, control models, upscalers and masks | open |
| BR-25 | 218 | Build | Output validation and generation records embedded in outputs | open |
| BR-50 | 243 | Build | Calibrated quantisation and conversion through one pinned llama.cpp step and the native compiler, with a fidelity threshold | open |

## [docs/architecture/claude-desktop-redesign-plan.md](../architecture/claude-desktop-redesign-plan.md) (5)

| Row | Line | Lane | Goal | What the row says now |
|---|---|---|---|---|
| L756 | 756 | Machine | docs/architecture/claude-desktop-redesign-plan.md:756 / Installers build for Linux, Windows and macOS; SBOM attached; checksums… | open |
| L759 | 759 | Machine | docs/architecture/claude-desktop-redesign-plan.md:759 / Config migration from version to version, clean uninstall, and update… | open |
| L1063 | 1063 | Build | docs/architecture/claude-desktop-redesign-plan.md:1063 / 1. The Tauri app passes the same end-to-end, accessibility (axe) and… | open |
| L1070 | 1070 | Build | docs/architecture/claude-desktop-redesign-plan.md:1070 / 3. Signed installers and signed updates work for the Tauri builds on… | open |
| L1072 | 1072 | Build | docs/architecture/claude-desktop-redesign-plan.md:1072 / 5. Install size, memory after an hour of use and cold start are… | open |

## [docs/architecture/p2p-ai-porting-and-orchestration-plan.md](../architecture/p2p-ai-porting-and-orchestration-plan.md) (4)

| Row | Line | Lane | Goal | What the row says now |
|---|---|---|---|---|
| L48 | 48 | Machine | docs/architecture/p2p-ai-porting-and-orchestration-plan.md:48 / `bin/p2p-stage-worker` (optional C++20 `P2P-AI-Distributed/CPP`… | open |
| L55 | 55 | Build | docs/architecture/p2p-ai-porting-and-orchestration-plan.md:55 / 1. Unify `P2P-AI-Distributed/CPP` `ExecutionPlan`… | open |
| L63 | 63 | Build | docs/architecture/p2p-ai-porting-and-orchestration-plan.md:63 / Advanced Mode (`05 · Sliced Execution & P2P Swarm`): | open |
| L64 | 64 | Machine | docs/architecture/p2p-ai-porting-and-orchestration-plan.md:64 / Full Go Gateway TLS CA manager + 30-day expiry banner, API key… | open |

## [docs/architecture/rubiks-cube-runtime/evolutionary_roadmap_advanced_cube_topologies.md](../architecture/rubiks-cube-runtime/evolutionary_roadmap_advanced_cube_topologies.md) (1)

| Row | Line | Lane | Goal | What the row says now |
|---|---|---|---|---|
| L97 | 97 | Build | docs/architecture/rubiks-cube-runtime/evolutionary_roadmap_advanced_cube_topologies.md:97 / Step 5: Implement Width-Subspace… | open |

## [docs/architecture/rubiks-cube-runtime/omnimodal_generative_efferent_cortex_continuous_synthesis_specification.md](../architecture/rubiks-cube-runtime/omnimodal_generative_efferent_cortex_continuous_synthesis_specification.md) (1)

| Row | Line | Lane | Goal | What the row says now |
|---|---|---|---|---|
| L146 | 146 | Build | docs/architecture/rubiks-cube-runtime/omnimodal_generative_efferent_cortex_continuous_synthesis_specification.md:146 / Phase E —… | open |

## [docs/qa/single-pc-pass-2026-12.md](../qa/single-pc-pass-2026-12.md) (76)

| Row | Line | Lane | Goal | What the row says now |
|---|---|---|---|---|
| L50 | 50 | Machine | docs/qa/single-pc-pass-2026-12.md:50 / FM-PC-1: `cargo test -p nexus-ollama --test fourth_mode_cap_contracts`, `-p nexus-runtime… | open |
| L53 | 53 | Machine | docs/qa/single-pc-pass-2026-12.md:53 / FM-PC-2: CAP-028 segment encryption on Windows: the same test exercises ring's AES-GCM on… | open |
| L56 | 56 | Machine | docs/qa/single-pc-pass-2026-12.md:56 / FM-PC-3: CAP-541 slice latency in a release build on the PC (the test prints debug-build… | open |
| L58 | 58 | Machine | docs/qa/single-pc-pass-2026-12.md:58 / FM-PC-XI-1: CAP-545 `max_ram_mb` on Windows reads private bytes through… | open |
| L61 | 61 | Machine | docs/qa/single-pc-pass-2026-12.md:61 / FM-PC-XI-2: CAP-426 cross-machine replay: record a `.nxrepro` capsule in the cloud on the… | open |
| L65 | 65 | Machine | docs/qa/single-pc-pass-2026-12.md:65 / FM-PC-XI-3: CAP-418..420 on NTFS: `cargo test -p nexus-store --test… | open |
| L68 | 68 | Machine | docs/qa/single-pc-pass-2026-12.md:68 / FM-PC-XI-4: CAP-436 GPU probe on a real adapter: with the owner's yes for GPU work,… | open |
| L72 | 72 | Machine | docs/qa/single-pc-pass-2026-12.md:72 / FM-PC-XI-5: CAP-424 on a large model: start `/v1/nexus/sweep/stream` on a big `.nexus`… | open |
| L75 | 75 | Machine | docs/qa/single-pc-pass-2026-12.md:75 / FM-PC-XI-6: CAP-421 on Windows: run the runtime with a large model, leave it idle for 60… | open |
| L78 | 78 | Machine | docs/qa/single-pc-pass-2026-12.md:78 / FM-PC-XI-7: CAP-423 on the PC: with a large model, post a 64 x 8B plan to… | open |
| L81 | 81 | Machine | docs/qa/single-pc-pass-2026-12.md:81 / FM-PC-XI-8: CAP-411 wiring: once the desktop Stop button / CLI Ctrl+C call… | open |
| L83 | 83 | Machine | docs/qa/single-pc-pass-2026-12.md:83 / FM-PC-XI-9: CAP-430 stagnation escape: run the desktop agent with… | open |
| L84 | 84 | Machine | docs/qa/single-pc-pass-2026-12.md:84 / FM-PC-XI-10: power-budget scaling on Windows: the Windows reading is built… | open |
| L85 | 85 | Machine | docs/qa/single-pc-pass-2026-12.md:85 / FM-PC-XI-11: tenant root key in hardware: seal `tenancy.key` with the TPM (Windows CNG… | open |
| L86 | 86 | Machine | docs/qa/single-pc-pass-2026-12.md:86 / FM-PC-XI-13: dream verifier on Windows: today the verifier refuses to spawn outside Linux… | open |
| L87 | 87 | Machine | docs/qa/single-pc-pass-2026-12.md:87 / FM-PC-XI-12: desktop telemetry view: open the desktop (Electron and Tauri), Runtime >… | open |
| L88 | 88 | Machine | docs/qa/single-pc-pass-2026-12.md:88 / FM-PC-XI-14: anchor subspace on real models: fit `anchor_subspace::AnchorMap` for two… | open |
| L89 | 89 | Machine | docs/qa/single-pc-pass-2026-12.md:89 / FM-PC-XI-15: energy per task on the PC: `energy_task::RaplMeter` needs readable RAPL… | open |
| L90 | 90 | Machine | docs/qa/single-pc-pass-2026-12.md:90 / FM-PC-XI-16: tray + phone companion for CAP-439: build a small client that generates… | open |
| L94 | 94 | Machine | docs/qa/single-pc-pass-2026-12.md:94 / FM-PC-XI-17: CAP-435 ring IPC off the cloud box: on the Linux server (owner's P2P-AI… | open |
| L95 | 95 | Machine | docs/qa/single-pc-pass-2026-12.md:95 / FM-PC-XI-18: Domain XI deep grid column 16 (WebGPU / Vulkan co-execution, CAP-11877 + 25… | open |
| L96 | 96 | Machine | docs/qa/single-pc-pass-2026-12.md:96 / FM-PC-4: on Windows, `cargo test -p nexus-store --features sqlite-nx --test… | open |
| L99 | 99 | Machine | docs/qa/single-pc-pass-2026-12.md:99 / FM-PC-5: CAP-247 timing in a release build on the PC: run the store test with `--release… | open |
| L106 | 106 | Machine | docs/qa/single-pc-pass-2026-12.md:106 / FM-PC-VII-1 (added 2026-12-08): on Windows, `cargo test -p nexus-store --features… | open |
| L110 | 110 | Machine | docs/qa/single-pc-pass-2026-12.md:110 / FM-PC-VII-2 (added 2026-12-08): start nexus-proxy with `NEXUS_SQLITE_NX=1` and the… | open |
| L117 | 117 | Machine | docs/qa/single-pc-pass-2026-12.md:117 / FM-PC-7: on Windows, `cargo test -p nexus-runtime --test fourth_mode_swarm_sweep_caps --… | open |
| L120 | 120 | Machine | docs/qa/single-pc-pass-2026-12.md:120 / FM-PC-8: 600-slice sweep migration between two machines or two runtime processes: start… | open |
| L123 | 123 | Machine | docs/qa/single-pc-pass-2026-12.md:123 / FM-PC-9: hot core and Horizon-K on a real large model manifest: run `plan_hot_core` over… | open |
| L128 | 128 | Machine | docs/qa/single-pc-pass-2026-12.md:128 / FM-PC-30: on Windows 11, `cargo test -p nexus-fm-sys -- --test-threads=1` and | open |
| L135 | 135 | Machine | docs/qa/single-pc-pass-2026-12.md:135 / FM-PC-31: real sensors. | open |
| L139 | 139 | Machine | docs/qa/single-pc-pass-2026-12.md:139 / FM-PC-32: real NVMe numbers on A: for a 4 GiB weight file: | open |
| L143 | 143 | Machine | docs/qa/single-pc-pass-2026-12.md:143 / FM-PC-33 (GPU; owner said yes 2026-12-12; rules in docs/security/gpu-safety-rules.md).… | open |
| L160 | 160 | Machine | docs/qa/single-pc-pass-2026-12.md:160 / FM-PC-35: CAP-057 on two real LAN machines: run `plan_lan_partition` + `serve_export` /… | open |
| L162 | 162 | Machine | docs/qa/single-pc-pass-2026-12.md:162 / FM-PC-34: hardware-key tenant isolation (grid B CAP-909..916) against the PC's TPM 2.0 /… | open |
| L167 | 167 | Machine | docs/qa/single-pc-pass-2026-12.md:167 / FM-PC-11 (knowledge mesh, added 2026-12-07): `cargo test -p nexus-mesh --test… | open |
| L173 | 173 | Machine | docs/qa/single-pc-pass-2026-12.md:173 / FM-PC-11b (knowledge mesh, added 2026-12-08, CAP-215): desktop Runtime > Publish preview… | open |
| L174 | 174 | Machine | docs/qa/single-pc-pass-2026-12.md:174 / FM-PC-12 (optional, needs a second machine on the LAN): two nodes with one CA;… | open |
| L212 | 212 | Machine | docs/qa/single-pc-pass-2026-12.md:212 / FM-PC-20: on Windows, `cargo test -p nexus-runtime --test fourth_mode_ix_x_contracts`, | open |
| L216 | 216 | Machine | docs/qa/single-pc-pass-2026-12.md:216 / FM-PC-21: start `nexus-runtime` on the PC with a management token and call `POST… | open |
| L219 | 219 | Machine | docs/qa/single-pc-pass-2026-12.md:219 / FM-PC-IX-1 (added 2026-12-08): on Windows, run every IX-X test file of the evidence list | open |
| L224 | 224 | Machine | docs/qa/single-pc-pass-2026-12.md:224 / FM-PC-IX-2: CAP-340 at the scale the title names: a large expert (the 671B DeepSeek .nxm… | open |
| L227 | 227 | Machine | docs/qa/single-pc-pass-2026-12.md:227 / FM-PC-IX-3: CAP-358 click-through in NEXUS Desktop: pick a direct (runtime) model, tick… | open |
| L231 | 231 | Machine | docs/qa/single-pc-pass-2026-12.md:231 / FM-PC-IX-4: CAP-396 on the PC: `cargo test --release -p nexus-zk-audit --test… | open |
| L233 | 233 | Machine | docs/qa/single-pc-pass-2026-12.md:233 / FM-PC-IX-5: Windows has no `mlock` path for the profile journal savepoint buffers… | open |
| L235 | 235 | Machine | docs/qa/single-pc-pass-2026-12.md:235 / FM-PC-IX-6: deep grids column 16 (WebGPU / Vulkan co-execution) for Domains IX-X: the 80… | open |
| L244 | 244 | Machine | docs/qa/single-pc-pass-2026-12.md:244 / FM-PC-III-1: on Windows, `cargo test -p nexus-runtime --test fourth_mode_iii_v_caps --… | open |
| L247 | 247 | Machine | docs/qa/single-pc-pass-2026-12.md:247 / FM-PC-IV-1: in the same run, confirm the SQLite ledger round-trip (CAP-124) and the… | open |
| L250 | 250 | Machine | docs/qa/single-pc-pass-2026-12.md:250 / FM-PC-V-1: point `discover_and_verify_ollama` at the real Ollama store on the PC… | open |
| L254 | 254 | Machine | docs/qa/single-pc-pass-2026-12.md:254 / FM-PC-III-2 (2026-12-08): on Windows, `cargo test -p nexus-runtime --test… | open |
| L257 | 257 | Machine | docs/qa/single-pc-pass-2026-12.md:257 / FM-PC-III-3 (2026-12-08, CAP-114): desktop Runtime > Neural firing: Start capture, chat… | open |
| L261 | 261 | Machine | docs/qa/single-pc-pass-2026-12.md:261 / FM-PC-V-2 (2026-12-08): real pull: `pull_and_transcode` of a small HF safetensors file… | open |
| L264 | 264 | Machine | docs/qa/single-pc-pass-2026-12.md:264 / FM-PC-V-3 (2026-12-08): run the built-in capability scorecard against a real local model… | open |
| L266 | 266 | Machine | docs/qa/single-pc-pass-2026-12.md:266 / FM-PC-V-4 (2026-12-08): CAP-200 on Windows: serve a projection with `serve_projections`… | open |
| L273 | 273 | Machine | docs/qa/single-pc-pass-2026-12.md:273 / FM-PC-XII-1: on Windows, `cargo test -p nexus-runtime --test… | open |
| L277 | 277 | Machine | docs/qa/single-pc-pass-2026-12.md:277 / FM-PC-XIII-1: in the same run, confirm CAP-489 (`git bisect` in temporary worktrees) and… | open |
| L279 | 279 | Machine | docs/qa/single-pc-pass-2026-12.md:279 / FM-PC-XII-2: camera / microphone interlock (CAP-465, added 2026-12-08). With a webcam… | open |
| L284 | 284 | Machine | docs/qa/single-pc-pass-2026-12.md:284 / FM-PC-XII-3: CAP-470 GPU texture-to-tensor + SEG 6 patch projection (built 2026-12-12… | open |
| L288 | 288 | Machine | docs/qa/single-pc-pass-2026-12.md:288 / FM-PC-XII-4: extended XII topic 7 (CAP-1638, 1646, 1654, 1662, 1670, 1678, 1686, 1694,… | open |
| L294 | 294 | Machine | docs/qa/single-pc-pass-2026-12.md:294 / FM-PC-XII-5: deep-grid column 16 (WebGPU / Vulkan host-visible buffer co-execution) for… | open |
| L299 | 299 | Machine | docs/qa/single-pc-pass-2026-12.md:299 / FM-PC-XII-6: the Domain XII GPU test commands (owner's PC, on the A: drive checkout,… | open |
| L305 | 305 | Machine | docs/qa/single-pc-pass-2026-12.md:305 / FM-PC-XII-7 (LINUX SERVER, not the Windows PC): true DMA-BUF import… | open |
| L314 | 314 | Machine | docs/qa/single-pc-pass-2026-12.md:314 / FM-PC-XIII-2 (optional): run the static auditors over the real nexus-engine tree with a… | open |
| L323 | 323 | Machine | docs/qa/single-pc-pass-2026-12.md:323 / DBC-PC-1: on Windows, `cargo test -p nexus-catdb` and `cargo test -p nexus-runtime --test | open |
| L326 | 326 | Machine | docs/qa/single-pc-pass-2026-12.md:326 / DBC-PC-2: build the Tauri shell (`claude-rust/src-tauri`, not buildable in the cloud: no… | open |
| L329 | 329 | Machine | docs/qa/single-pc-pass-2026-12.md:329 / DBC-PC-3: Model Workshop › Category database: turn on (native confirmation appears and… | open |
| L332 | 332 | Machine | docs/qa/single-pc-pass-2026-12.md:332 / DBC-PC-4: research cache from the desktop: look up a link (missing), store a page for… | open |
| L338 | 338 | Machine | docs/qa/single-pc-pass-2026-12.md:338 / DBA-PC-1: on A:, run `scripts/dbrt_store_bench.py` at `--scale 64` (about 1.5 M… | open |
| L342 | 342 | Machine | docs/qa/single-pc-pass-2026-12.md:342 / DBA-PC-2 (needs DBA-1): chat-quality check of routed context with a real local model:… | open |
| L363 | 363 | Machine | docs/qa/single-pc-pass-2026-12.md:363 / FM-PC-VIII-1: on Windows, `cargo test -p nexus-proxy --test fourth_mode_mcp_nx_caps --… | open |
| L367 | 367 | Machine | docs/qa/single-pc-pass-2026-12.md:367 / FM-PC-VIII-2: CAP-314 on Windows: start `cmd /c "start /b ping -n 60 127.0.0.1 & ping -n… | open |
| L372 | 372 | Machine | docs/qa/single-pc-pass-2026-12.md:372 / FM-PC-VIII-3: CAP-300/304 on Windows: same as the Unix tests with `cmd /c` scripts… | open |
| L374 | 374 | Machine | docs/qa/single-pc-pass-2026-12.md:374 / FM-PC-VIII-4 (added 2026-12-08): CAP-314 Job Object. On Windows run | open |
| L379 | 379 | Machine | docs/qa/single-pc-pass-2026-12.md:379 / FM-PC-VIII-5 (added 2026-12-08): desktop cards and macros (CAP-292, CAP-320) in the real… | open |
| L384 | 384 | Machine | docs/qa/single-pc-pass-2026-12.md:384 / FM-PC-VIII-6 (added 2026-12-08): CAP-306 browser broker on Windows is not supported (the… | open |
| L388 | 388 | Machine | docs/qa/single-pc-pass-2026-12.md:388 / FM-PC-VIII-7 (added 2026-12-08): deep-grid column 16 (WebGPU), the 40 rows… | open |
| L393 | 393 | Machine | docs/qa/single-pc-pass-2026-12.md:393 / ARX-PC-1 (added 2026-12-08): live test of the arm's-length ARTEX adapter against a REAL, | open |

## [docs/reports/20261120-comprehensive-remediation-plan.md](../reports/20261120-comprehensive-remediation-plan.md) (4)

| Row | Line | Lane | Goal | What the row says now |
|---|---|---|---|---|
| L94 | 94 | Build | docs/reports/20261120-comprehensive-remediation-plan.md:94 / 3. Trust and durability (A8, A10; B2–B4; C1–C6; D2–D4):… | open |
| L95 | 95 | Build | docs/reports/20261120-comprehensive-remediation-plan.md:95 / 4. Model correctness (A2–A5, A9, A13; B6–B8, B11, B13):… | open |
| L96 | 96 | Machine | docs/reports/20261120-comprehensive-remediation-plan.md:96 / 5. Hardware and performance (A6–A7, A11; B9–B10, B12, B14): first… | open |
| L97 | 97 | Measure | docs/reports/20261120-comprehensive-remediation-plan.md:97 / 6. Agent foundation (A14; D1): implement calculator as a trusted… | open |

## [docs/research/cross-project-agent-workflows-and-world-models.md](../research/cross-project-agent-workflows-and-world-models.md) (17)

| Row | Line | Lane | Goal | What the row says now |
|---|---|---|---|---|
| L136 | 136 | Measure | docs/research/cross-project-agent-workflows-and-world-models.md:136 / Label routes production, experimental, mock-only, or… | open |
| L137 | 137 | Measure | docs/research/cross-project-agent-workflows-and-world-models.md:137 / Review threat model and resource budgets. | open |
| L140 | 140 | Measure | docs/research/cross-project-agent-workflows-and-world-models.md:140 / Durable job/event persistence and replay. | open |
| L141 | 141 | Measure | docs/research/cross-project-agent-workflows-and-world-models.md:141 / Lease-based worker claims, heartbeat, expiry,… | open |
| L142 | 142 | Measure | docs/research/cross-project-agent-workflows-and-world-models.md:142 / Cancellation/deadline propagation. | open |
| L143 | 143 | Measure | docs/research/cross-project-agent-workflows-and-world-models.md:143 / Per-tenant quotas and fair scheduling. | open |
| L144 | 144 | Measure | docs/research/cross-project-agent-workflows-and-world-models.md:144 / Artifact integrity/provenance and retention. | open |
| L145 | 145 | Measure | docs/research/cross-project-agent-workflows-and-world-models.md:145 / Verification gates with skipped/not-run semantics. | open |
| L148 | 148 | Measure | docs/research/cross-project-agent-workflows-and-world-models.md:148 / P2P Go gateway/node adapter. | open |
| L149 | 149 | Measure | docs/research/cross-project-agent-workflows-and-world-models.md:149 / 9router provider adapter with capability and cost metadata. | open |
| L150 | 150 | Measure | docs/research/cross-project-agent-workflows-and-world-models.md:150 / TandemForge UI adapter with diff-bound approval. | open |
| L151 | 151 | Measure | docs/research/cross-project-agent-workflows-and-world-models.md:151 / ARTEX evidence adapter with strict target-scope boundaries. | open |
| L152 | 152 | Measure | docs/research/cross-project-agent-workflows-and-world-models.md:152 / Optional Nexus Database adapter after contract tests. | open |
| L155 | 155 | Measure | docs/research/cross-project-agent-workflows-and-world-models.md:155 / RSCode-inspired workspace watcher/indexer benchmarks. | open |
| L156 | 156 | Machine | docs/research/cross-project-agent-workflows-and-world-models.md:156 / JEPA feasibility benchmark on available hardware. | open |
| L157 | 157 | Measure | docs/research/cross-project-agent-workflows-and-world-models.md:157 / Connectome Lab graph import and selected-circuit prototype. | open |
| L158 | 158 | Measure | docs/research/cross-project-agent-workflows-and-world-models.md:158 / Publish negative results and resource requirements. | open |

## [docs/roadmap/PARTIAL-ROW-CLOSURE-2026-12-12.md](PARTIAL-ROW-CLOSURE-2026-12-12.md) (45)

| Row | Line | Lane | Goal | What the row says now |
|---|---|---|---|---|
| L29 | 29 | Build | docs/roadmap/PARTIAL-ROW-CLOSURE-2026-12-12.md:29 / PRC-02 (BUILD) a 0.5B-3B model passes the large-project (40-module)… | open |
| L35 | 35 | Machine | docs/roadmap/PARTIAL-ROW-CLOSURE-2026-12-12.md:35 / PRC-03 (PC) npx connector rerun, low-integrity start with a data folder… | open |
| L41 | 41 | Machine | docs/roadmap/PARTIAL-ROW-CLOSURE-2026-12-12.md:41 / PRC-04 (PC) dictated message and read aloud in the PC window (shares the… | open |
| L48 | 48 | Machine | docs/roadmap/PARTIAL-ROW-CLOSURE-2026-12-12.md:48 / PRC-06 (HW) macOS sandbox run needs a Mac | open |
| L109 | 109 | Machine | docs/roadmap/PARTIAL-ROW-CLOSURE-2026-12-12.md:109 / PRC-09 (HW) a machine with more than 64 logical CPUs for the… | open |
| L158 | 158 | Machine | docs/roadmap/PARTIAL-ROW-CLOSURE-2026-12-12.md:158 / PRC-18d (PC) Mistral Small 3.1 24B (Apache-2.0, ~14 GB at Q4) through the… | open |
| L159 | 159 | Owner | docs/roadmap/PARTIAL-ROW-CLOSURE-2026-12-12.md:159 / PRC-18c (OWNER) LLaVA 1.5: Llama 2 licence opt-in needed before any fetch. | open |
| L173 | 173 | Machine | docs/roadmap/PARTIAL-ROW-CLOSURE-2026-12-12.md:173 / PRC-20b (PC) SDXL at 1024 x 1024: full-pipeline parity vs diffusers… | open |
| L181 | 181 | Owner | docs/roadmap/PARTIAL-ROW-CLOSURE-2026-12-12.md:181 / PRC-21c (OWNER) Ultravox: Llama licence opt-in needed before any fetch. | open |
| L189 | 189 | Build | docs/roadmap/PARTIAL-ROW-CLOSURE-2026-12-12.md:189 / PRC-22c (BUILD) Gemma 4 and SSM layers in the LoRA trainer (progress… | open |
| L195 | 195 | Machine | docs/roadmap/PARTIAL-ROW-CLOSURE-2026-12-12.md:195 / PRC-23 (PC) two-node slice-swept pipeline run on a model larger than free RAM | open |
| L201 | 201 | Owner | docs/roadmap/PARTIAL-ROW-CLOSURE-2026-12-12.md:201 / PRC-24 (OWNER) project directory entry: needs the public rendezvous server… | open |
| L208 | 208 | Machine | docs/roadmap/PARTIAL-ROW-CLOSURE-2026-12-12.md:208 / PRC-25b (PC) live realtime voice run with `NEXUS_REALTIME_THALAMUS=1`… | open |
| L214 | 214 | Machine | docs/roadmap/PARTIAL-ROW-CLOSURE-2026-12-12.md:214 / PRC-26 (PC) 671B timing on its new `.nexus` file (section 7.20) | open |
| L264 | 264 | Machine | docs/roadmap/PARTIAL-ROW-CLOSURE-2026-12-12.md:264 / PRC-30 (PC) desktop click-through (section 9.18) | open |
| L270 | 270 | Machine | docs/roadmap/PARTIAL-ROW-CLOSURE-2026-12-12.md:270 / PRC-31 (PC) two machines with a real model (section 8a) | open |
| L276 | 276 | Machine | docs/roadmap/PARTIAL-ROW-CLOSURE-2026-12-12.md:276 / PRC-32 (HW) a run between two separate sites or routers (true… | open |
| L283 | 283 | Machine | docs/roadmap/PARTIAL-ROW-CLOSURE-2026-12-12.md:283 / PRC-34 (PC) throughput per extra peer on real separate machines | open |
| L290 | 290 | Machine | docs/roadmap/PARTIAL-ROW-CLOSURE-2026-12-12.md:290 / PRC-35b (PC) expert shards of a real MoE model across two real machines… | open |
| L296 | 296 | Machine | docs/roadmap/PARTIAL-ROW-CLOSURE-2026-12-12.md:296 / PRC-36 (PC) media stages across two real machines (shares the SWM-11… | open |
| L303 | 303 | Machine | docs/roadmap/PARTIAL-ROW-CLOSURE-2026-12-12.md:303 / PRC-37b (PC) several trainers on separate machines share signed slice… | open |
| L381 | 381 | Build | docs/roadmap/PARTIAL-ROW-CLOSURE-2026-12-12.md:381 / PRC-47 (BUILD) same check on a 0.5-1.5B pair, then the loader overlay if it… | open |
| L387 | 387 | Machine | docs/roadmap/PARTIAL-ROW-CLOSURE-2026-12-12.md:387 / PRC-48 (PC) dedup ratio over the owner's model folders; build only if above… | open |
| L393 | 393 | Machine | docs/roadmap/PARTIAL-ROW-CLOSURE-2026-12-12.md:393 / PRC-49 (PC) PC curve (Windows energy counter needs a driver IOCTL) | open |
| L414 | 414 | Machine | docs/roadmap/PARTIAL-ROW-CLOSURE-2026-12-12.md:414 / PRC-54 (PC) first two uses: PC-DRV-5 and PC-DRV-6 comparisons | open |
| L420 | 420 | Machine | docs/roadmap/PARTIAL-ROW-CLOSURE-2026-12-12.md:420 / PRC-55 (PC) PC-DRV-5: 671B decode reads at least 30 % fewer bytes per… | open |
| L426 | 426 | Machine | docs/roadmap/PARTIAL-ROW-CLOSURE-2026-12-12.md:426 / PRC-56 (PC) 671B time to first token timing. 2026-12-09 single run was 1017… | open |
| L432 | 432 | Machine | docs/roadmap/PARTIAL-ROW-CLOSURE-2026-12-12.md:432 / PRC-57 (PC) the 30B "page file too small" case fails early or fits | open |
| L438 | 438 | Machine | docs/roadmap/PARTIAL-ROW-CLOSURE-2026-12-12.md:438 / PRC-58 (PC) PC-DRV-13: fuse half, speed holding where DRV-12 collapsed | open |
| L444 | 444 | Owner | docs/roadmap/PARTIAL-ROW-CLOSURE-2026-12-12.md:444 / PRC-59 (OWNER) settle the memory suspicion: overnight MemTest86 / TestMem5,… | open |
| L454 | 454 | Machine | docs/roadmap/PARTIAL-ROW-CLOSURE-2026-12-12.md:454 / PRC-63 (PC) PC-DRV-16b: `drive-latency` twice over the 671B shards on A:… | open |
| L460 | 460 | Machine | docs/roadmap/PARTIAL-ROW-CLOSURE-2026-12-12.md:460 / PRC-60 (HW) Windows CPU energy needs a driver IOCTL (or the owner's wall… | open |
| L466 | 466 | Machine | docs/roadmap/PARTIAL-ROW-CLOSURE-2026-12-12.md:466 / PRC-61 (PC) PC-DIAG-3: two archived benchmarks with energy | open |
| L495 | 495 | Machine | docs/roadmap/PARTIAL-ROW-CLOSURE-2026-12-12.md:495 / PRC-65 (BUILD) CI build part: GitHub Actions run again since December 2026… | open |
| L496 | 496 | Owner | docs/roadmap/PARTIAL-ROW-CLOSURE-2026-12-12.md:496 / PRC-66 (OWNER) signing certificates (see N4) | open |
| L508 | 508 | Machine | docs/roadmap/PARTIAL-ROW-CLOSURE-2026-12-12.md:508 / PRC-68 (PC) Windows import check (PC pass list) | open |
| L509 | 509 | Owner | docs/roadmap/PARTIAL-ROW-CLOSURE-2026-12-12.md:509 / PRC-69 (OWNER) vault import, when the owner asks for it | open |
| L515 | 515 | Machine | docs/roadmap/PARTIAL-ROW-CLOSURE-2026-12-12.md:515 / PRC-70 (HW) macOS installer needs a Mac | open |
| L521 | 521 | Owner | docs/roadmap/PARTIAL-ROW-CLOSURE-2026-12-12.md:521 / PRC-71 (OWNER) release certificate and the update feed host | open |
| L527 | 527 | Machine | docs/roadmap/PARTIAL-ROW-CLOSURE-2026-12-12.md:527 / PRC-72 (PC) Windows import check (see N2) | open |
| L528 | 528 | Owner | docs/roadmap/PARTIAL-ROW-CLOSURE-2026-12-12.md:528 / PRC-73 (OWNER) vault import, when the owner asks for it | open |
| L540 | 540 | Owner | docs/roadmap/PARTIAL-ROW-CLOSURE-2026-12-12.md:540 / PRC-74 (OWNER) principal-scoped multi-user authorization (AUD-NEX-05): the… | open |
| L547 | 547 | Build | docs/roadmap/PARTIAL-ROW-CLOSURE-2026-12-12.md:547 / PRC-75 (BUILD) keep signals inside the sandbox. A helper in `ReadOnly`,… | open |
| L553 | 553 | Machine | docs/roadmap/PARTIAL-ROW-CLOSURE-2026-12-12.md:553 / PRC-76 (PC) run the speech and voice helpers in the `GpuHelper` sandbox… | open |
| L561 | 561 | Measure | docs/roadmap/PARTIAL-ROW-CLOSURE-2026-12-12.md:561 / PRC-78 (BUILD) connect the 53 engine modules that no program, route or page… | open |

## [docs/security/audit-2026-12-05.md](../security/audit-2026-12-05.md) (1)

| Row | Line | Lane | Goal | What the row says now |
|---|---|---|---|---|
| L49 | 49 | Machine | docs/security/audit-2026-12-05.md:49 / AUD-NEX-06 Refuse hard-linked supervisor programs on Windows too (file index / link… | open |

## [RELEASE_CHECKLIST.md](../../RELEASE_CHECKLIST.md) (11)

| Row | Line | Lane | Goal | What the row says now |
|---|---|---|---|---|
| L90 | 90 | Build | RELEASE_CHECKLIST.md:90 / `rust` job green on pushed release commit | open |
| L91 | 91 | Build | RELEASE_CHECKLIST.md:91 / `js` job green | open |
| L92 | 92 | Build | RELEASE_CHECKLIST.md:92 / `e2e-validate` job green | open |
| L93 | 93 | Build | RELEASE_CHECKLIST.md:93 / `E2E tier 1..4` jobs green | open |
| L94 | 94 | Build | RELEASE_CHECKLIST.md:94 / `container-smoke` image build and mock endpoint checks green | open |
| L95 | 95 | Build | RELEASE_CHECKLIST.md:95 / Branch protection on `main` requires all checks | open |
| L138 | 138 | Build | RELEASE_CHECKLIST.md:138 / `docs/CHANGELOG.md` — promote `[Unreleased]` to `[0.1.0]` on release tag commit | open |
| L140 | 140 | Build | RELEASE_CHECKLIST.md:140 / This checklist 100% ticked after CI, Docker, and `cargo audit` pass on tag commit | open |
| L168 | 168 | Build | RELEASE_CHECKLIST.md:168 / `release.yml` published the GitHub release | open |
| L169 | 169 | Machine | RELEASE_CHECKLIST.md:169 / Linux, macOS, and Windows assets attached | open |
| L170 | 170 | Build | RELEASE_CHECKLIST.md:170 / Release notes mention the dual license and security reporting path | open |

## [docs/RELEASE-VALIDATION.md](../RELEASE-VALIDATION.md) (4)

| Row | Line | Lane | Goal | What the row says now |
|---|---|---|---|---|
| L240 | 240 | Machine | docs/RELEASE-VALIDATION.md:240 / `README.md` quick start works verbatim on a clean machine *(verified via unit/E2E suites;… | open |
| L245 | 245 | Build | docs/RELEASE-VALIDATION.md:245 / `docs/CHANGELOG.md` has the final `0.1.0` release tag entry *(currently tracks `[Unreleased]`… | open |
| L248 | 248 | Build | docs/RELEASE-VALIDATION.md:248 / `cargo audit` results recorded in `docs/SECURITY-LOG.md` *(2026-12-07: cargo-audit 0.22.0 over… | open |
| L307 | 307 | Build | docs/RELEASE-VALIDATION.md:307 / Full container-based runtime isolation + `cargo-audit` CVE report recorded prior to final… | open |

## [docs/roadmap/AUTONOMOUS-DISTILLATION-AND-LORA-SERVICE-PLAN.md](AUTONOMOUS-DISTILLATION-AND-LORA-SERVICE-PLAN.md) (7)

| Row | Line | Lane | Goal | What the row says now |
|---|---|---|---|---|
| DST-9 | 367 | Build | Gossip and block exchange of records (tell the CSH thread first) | open |
| DST-11 | 369 | Build | Private, IDE | open |
| DST-12 | 370 | Measure | Study: chunk-aligned on-policy distillation across tokenizers; build only with a measured gain | open |
| DST-15 | 373 | Machine | Lessons that build on each other. Today every lesson starts from the plain student and a kept adapter stays switched off, so the… | open |
| DST-16 | 374 | Measure | Lessons that make answers better. The first kept lesson that public benchmarks judged (DST-8, 2026-12-26) lost 13 points at the… | open |
| LTS-5 | 379 | Build | Publish an accepted adapter to the community hub with fit grades and lineage. Before an adapter that was trained on private or… | partial: nexus-distil share prepares the folder for nexus-share pack with the second yes… |
| LTS-9 | 383 | Machine | Study: confidential hardware with remote attestation for private data | open |

## [docs/roadmap/BASALT-OPTIMIZATIONS-PLAN.md](BASALT-OPTIMIZATIONS-PLAN.md) (12)

| Row | Line | Lane | Goal | What the row says now |
|---|---|---|---|---|
| BSL-18 | 238 | Measure | Qwen2.5-0.5B Q8_0 head, 256 greedy steps on 4 LCB prompts: the Cauchy-Schwarz bound (row and block level) never rules out a row… | studied, exact form: measured, no gain |
| BSL-7 | 243 | Build | yes: unit test bit-identical for 2..8 inputs; Qwen2.5-Coder-1.5B Q4_K_M served replies identical on/off; batch identity test on… | archive HistoryTest/runs/2026-12-13_141953Z_basalt-wave2_b1dc3c7; built, on inside the opt-in native K-quant… |
| BSL-9 | 244 | Build | yes: 80 tokens identical with tier + profile + releases on (Granite 4 Tiny); 7 unit tests | archive HistoryTest/runs/2026-12-13_145732Z_basalt-wave3_81a0c1a; built, opt-in (NEXUS_EXPERT_TIER=1,… |
| BSL-10 | 245 | Measure | yes (same check) | same run; built, opt-in: NEXUS_EXPERT_TRACE (routing trace) + scripts/research/bsl10_profile.py (command… |
| BSL-12 | 246 | Build | n/a (no runtime change) | same run; built as estimator: batch_width::moe_union_experts and moe_spilled_batch_cap (pure, unit-tested).… |
| BSL-14 | 247 | Owner | yes: same reply after a restart served from a chained 1,376-token prefix; 7 unit + 3 integration tests | archive HistoryTest/runs/2026-12-13_155225Z_basalt-wave4_b00a920; built inside the existing NXDB-32 prefix… |
| BSL-4 | 248 | Build | yes: bit-identical logits (chain vs token path, 4 batch arrangements); LCB 8/8 identical (lookup, suffix); MTP same 400 ids for… | archives HistoryTest/runs/2026-12-13_162102Z_basalt-wave5_1ad973d and… |
| BSL-16 | 249 | Build | no (lossy): LCB smoke 20 same pass@1 30 % on the same 6 problems, 17/20 completions identical | archive HistoryTest/runs/2026-12-13_201735Z_basalt-wave5_5d59a55; built, opt-in, lossy (NEXUS_KV_DTYPE=k8v5,… |
| BSL-13 | 250 | Build | R, NEXUS_ROUTE_TAIL_RESIDENCY=os | archive HistoryTest/runs/2026-12-13_212103Z_basalt-wave5_410fced; built, opt-in, lossy… |
| BSL-15 | 251 | Owner | not built: parked K/V lives in the RAM prefix cache; locking it (mlock / VirtualLock) only matters under paging, which the cloud… | not built: parked K/V lives in the RAM prefix cache; locking it (mlock / VirtualLock) only matters under… |
| BSL-3 | 252 | Build | yes: CLI 12/12 same 400 ids; LCB 8/8 identical (base, fixed k=3, chance) | archive HistoryTest/runs/2026-12-13_233701Z_basalt-wave5_0f17d7e; built, opt-in (NEXUS_SPEC_POLICY=chance… |
| BSL-17 | 253 | Build | yes: logits after prefill bit-identical on the synthetic model (4 cases); SmolVLM-256M 18/18 replies identical | archive HistoryTest/runs/2026-12-13_233709Z_basalt-wave5_0f17d7e; built, opt-in (NEXUS_PREFIX_MEDIA=1,… |

## [docs/roadmap/COMMUNITY-SHARING-HUB-PLAN.md](COMMUNITY-SHARING-HUB-PLAN.md) (27)

| Row | Line | Lane | Goal | What the row says now |
|---|---|---|---|---|
| CSH-28 | 329 | Measure | Proof records inside a package. A package may carry an evidence/ folder of signed records: benchmark results… | Planned, build 3rd |
| CSH-29 | 330 | Build | Share a trained or distilled adapter in one step (the hub half of LTS-5). After a kept distillation or LoRA job the person can… | Interface offered to the DST thread; waits on CSH-28 |
| CSH-30 | 331 | Build | Distillation ledger records over the block exchange (DST-9). A signer's records are content-addressed blocks, so seeders keep… | Waiting |
| CSH-31 | 332 | Machine | Scores for hardware like mine. A model listing shows the measured score and speed on this computer's hardware class, from host… | Planned; needs host-card rows in the export (asked) |
| CSH-32 | 333 | Machine | The smallest listed model that is good enough. Search sort "smallest first" among listings that meet a score floor: the hub-wide… | Sort done 2026-12-22 with CSH-45 (SortBy::Smallest, --sort smallest, "Smallest first" in the desktop next to… |
| CSH-33 | 334 | Measure | Scores in the IDE community panel. The benchmark block (NBS-29) and the commons score of packs (ENW-21 leftover) on the IDE's… | Planned; NBS thread asked to hand NBS-29 over |
| CSH-34 | 335 | Build | Quant facts on model listings. The quant kinds inside a GGUF (Q4_K_M, IQ2_XS, ...) are read at pack time into the signed compat… | Planned |
| CSH-35 | 336 | Build | Tool-call format on model listings (PRC-19): which tool-call format the model's chat template speaks, read at pack time | Check first |
| CSH-36 | 337 | Build | Pack intents in search. A pack listing names the intents of its skills ("export a PDF") from the allow-listed intent tags… | Planned |
| CSH-37 | 338 | Build | One score for packs. The hub refuses its own "works" votes for the two pack kinds and shows only the commons replay score | Planned |
| CSH-38 | 339 | Build | My other machines seed what I publish. A person's always-on machine keeps their packages available with no pledge to arrange | Waiting |
| CSH-39 | 340 | Measure | The nexus agent can search the hub. An MCP tool finds a skill or adapter when the agent lacks one; installing is always held for… | Study |
| CSH-40 | 341 | Build | Sheets in packages. .nxs sheets (plain text) are allowed as doc files, so a result sheet can sit beside the proof records | Waiting |
| CSH-41 | 342 | Build | Media job plans as workflow listings: one category workflows/media | Waiting |
| CSH-42 | 343 | Owner | Shared repository memory or agent lessons (Sheprd SHP-5, LRN) | Not planned |
| CSH-43 | 344 | Build | Real-gateway test of the commons score. csh_hub_check.sh starts the gateway with the embodied commons on, uploads a real pack… | Planned |
| CSH-47 | 353 | Build | Update notices. An installed item shows "a newer version is listed" (same publisher key and name). For text kinds the change is… | Planned, build 4th |
| CSH-49 | 355 | Build | "Works with" both ways. For a model I have: the listed adapters that fit it. For an adapter: the other listed variants of its… | Planned after CSH-44 |
| CSH-50 | 356 | Build | Votes from the desktop. "It worked" or "it did not", offered only after the item was used here | Planned |
| CSH-51 | 357 | Build | Keep-available button. "Keep this available for 14 days" signs a lease; recruit picks run by themselves when a publisher is away | Planned |
| CSH-52 | 358 | Build | Seeding storage budget. One cap for the seeding store; when full, the least recently requested unpledged items go first. Pledged… | Planned |
| CSH-53 | 359 | Build | Collections. A signed list of items ("starter kit for an 8 GB laptop") as a new kind, installed with one review | Planned |
| CSH-54 | 360 | Build | Trusted publishers. A list of keys the person trusts: a search filter and a notice when they publish | Planned |
| CSH-55 | 361 | Build | Report a listing from the desktop to the master's moderation queue (CSH-19) | Planned |
| CSH-56 | 362 | Build | The hub mirrors popular items by itself (CSH-14 leftover) within its storage cap | Waiting |
| CSH-57 | 363 | Build | Publisher page: every item of one key, the verified badge, first seen, conflicts | Planned |
| CSH-58 | 364 | Owner | Search on the hub's side for very large hubs | Not planned |

## [docs/roadmap/CONNECTOME-JEPA-IMPLEMENTATION-PLAN.md](CONNECTOME-JEPA-IMPLEMENTATION-PLAN.md) (9)

| Row | Line | Lane | Goal | What the row says now |
|---|---|---|---|---|
| CWM-02 | 21 | Build | Define world-model profile schema and example. | ~ |
| CWM-03 | 22 | Build | Build offline JEPA encoder/predictor adapter. |  |
| CWM-04 | 23 | Build | Reproduce Generational Connectome GPT learned/random/no-connectome controls. |  |
| CWM-05 | 24 | Build | Package specialist profiles and weights through NXM v2.1; reuse .nxn profile semantics where appropriate. |  |
| CWM-06 | 25 | Build | NXDB observation/episode/graph lineage integration. |  |
| CWM-07 | 26 | Build | P2P whole-request inference worker support. |  |
| CWM-08 | 27 | Build | Federated adapter experiment using existing NT/.nxu pipeline. |  |
| CWM-09 | 28 | Build | Embodied simulation integration. |  |
| CWM-10 | 29 | Build | Public model catalog and desktop model workshop integration. |  |

## [docs/roadmap/DECEPTICON-INTEGRATION-PLAN.md](DECEPTICON-INTEGRATION-PLAN.md) (1)

| Row | Line | Lane | Goal | What the row says now |
|---|---|---|---|---|
| DCP-6 | 20 | Machine | Live E2E smoke test against a local containerized Decepticon instance (authorized loopback target only) | Not done — PC/live-gated: needs Docker + a containerized Decepticon on the owner's machine (DCP-PC-1). The… |

## [docs/roadmap/FOCUSQUEUE-KAIROS-CONCEPTS-PLAN.md](FOCUSQUEUE-KAIROS-CONCEPTS-PLAN.md) (43)

| Row | Line | Lane | Goal | What the row says now |
|---|---|---|---|---|
| FQK-1 | 486 | Build | Credits package. (a) With this plan: credit rows in the three CREDITS.md files, a changelog line in each repository, this plan… | ~ parts (a) and (b) 2026-12-22; (c) to (e) open |
| FQK-2 | 487 | Build | Ask the author. The owner posts the letter in section 9 as a GitHub Discussion or issue on Kairos-IDE, or by any contact the… | ready to send, not sent |
| FQK-3 | 493 | Machine | "Choose your IDE" view, the default tile, and a safe Open for our own IDE (4.1, 4.2 and the launch rules in 4.3). The choice… | ~ built 2026-12-26 with its tests (docs/features/ide-chooser.md in nexus-engine). Windows run on the owner's… |
| FQK-4 | 494 | Machine | Kairos tile: find and open (way 1 in 4.3). An opt-in module with its own off switch kept by the app, not by the window, and left… | ~ 2026-12-26: the switch, the tile and its warning box, only in builds made for testing. On Windows the tile… |
| FQK-43 | 495 | Build | Find and open a Windows build of the fork through the external IDE contract (4.7). NEXUS side only, in the opt-in module of… | ~ 2026-12-26: the rules that do not depend on Windows, with tests that compare them with the contract page.… |
| FQK-5 | 496 | Machine | Fetch a pinned Kairos, verify, stop (way 2). This is new code: nothing in the engine fetches with git today, and the ARTEX… | after FQK-4 and, ideally, the author's reply |
| FQK-6 | 497 | Build | E, I; T export only | ~ 2026-12-26: NEXUS writes and reads the folder, with a card in the IDE / ADE tab… |
| FQK-7 | 498 | Build | Hand-off over MCP. No new tool: a budgeted mode on the existing coord_read and develop_read tools, which calls the FQK-16… | ~ 2026-12-26: read-only switch, budgets on both read tools, waiting list with Accept and Decline in the… |
| FQK-8 | 499 | Machine | Open from NEXUS. P2P-AI-IDE imports a hand-off folder picked in the system picker into the Agent workspace under the same ids.… | ~ 2026-12-26: built in P2P-AI-IDE (docs/features/project-handoff.md there). Open: once by hand on the… |
| FQK-9 | 500 | Owner | Hand a task to Kairos through its own command line. The first version only shows a command to copy. That command holds only… | owner decision (8.2), and after the FQK-1 source map |
| FQK-41 | 501 | Build | Our IDE says its version and whether it is running. A version flag, a single-instance rule (a second start focuses the first… | ~ 2026-12-26: built in P2P-AI-IDE (docs/features/single-instance.md there). Open: NEXUS reads the marker and… |
| FQK-42 | 502 | Build | Board record v2. A new ade/v2 record in the IDE and a develop-export/v2 file: a revision per record, a list of deleted ids, the… | ~ 2026-12-26: develop-export/v2 in the engine and the IDE. 1,000 generated boards there and back; v1 files… |
| FQK-10 | 508 | Build | E (shared by I, T) |  |
| FQK-11 | 509 | Build | E, then I, T |  |
| FQK-12 | 510 | Build | Fixed-context audit. Measure everything sent before the person's request for each agent kind (the CLI worker with lean mode on).… |  |
| FQK-13 | 516 | Build | Secret check on every memory write. A safety fix, on by default. Covered: engine coordinator rules, suggestions and memory notes… | ~ 2026-12-26: engine coordinator rules, suggestions, notes and all MCP writes; the IDE's notes and board;… |
| FQK-14 | 517 | Build | E, I; T after the owner's decision |  |
| FQK-15 | 518 | Build | E, I; T after the owner's decision |  |
| FQK-16 | 519 | Build | Budgeted start block. One small routine chooses which saved facts an agent sees when it starts. There is a token limit. Facts… |  |
| FQK-17 | 520 | Measure | Scoped one-line fact files (person, project, task): one bullet per fact, the person's own lines never rewritten, tools only… |  |
| FQK-18 | 521 | Build | Tool-free helper call. One function for small decisions (capture, matching, verdicts): fresh context, an asserted empty tool… |  |
| FQK-19 | 522 | Build | E, I; T after the owner's decision |  |
| FQK-20 | 523 | Build | Match new work to an existing task. First a keyword ranking that offers up to three "Continue this task?" choices with no model… |  |
| FQK-21 | 529 | Build | One focus list across projects. At most five items in total, picked from all projects, then the rest. The manual order is kept… |  |
| FQK-22 | 530 | Build | Task search with field words, and switchable ordering. It filters on each keystroke; a bare word that equals a state (or a… |  |
| FQK-23 | 531 | Build | One plan per task, a start card, a few commands every agent uses. A lasting task folder in the app data folder, outside the… |  |
| FQK-24 | 532 | Build | Honest status. Every agent row shows exactly one of requested, running, waiting on you, stopped, unknown, as a word plus an… |  |
| FQK-25 | 533 | Build | Needs-you records. One lasting record per situation, so repeats update the same record; agents may only propose a review; at… |  |
| FQK-26 | 534 | Build | Held turns and honest recall. IDE: each agent chat turn is journalled before it is sent; after a close or crash, pending changes… |  |
| FQK-27 | 535 | Build | E, T, then I |  |
| FQK-28 | 536 | Measure | E, T, then I | study first |
| FQK-29 | 537 | Build | T, E; I shows the receipt |  |
| FQK-30 | 538 | Build | I, then E; T branch only |  |
| FQK-31 | 539 | Build | Decision points bound to a checkpoint. It adds one thing: a checkpoint id on the existing decision record. In the IDE it uses… |  |
| FQK-32 | 540 | Build | A hand-over, nothing is built here. Two ideas go to the rows that own them. To NTI-63 (nexus schedule, built): after a missed… | hand to NTI-63 and SHP-20 |
| FQK-33 | 541 | Build | E, T, then I |  |
| FQK-34 | 542 | Build | I, then E, T |  |
| FQK-35 | 543 | Machine | UX lessons as an automated click-through audit. The twelve checks listed under this table, in each app's click-through harness.… |  |
| FQK-36 | 544 | Machine | Capacity advisor measured on the owner's PC: whole-machine load, model fit and live workers give "room for N more". Advice only.… | PC only |
| FQK-37 | 565 | Build | Signed, scoped facts between my own devices. Sharing between machines is the sources' idea; the signed form without a server is… | needs FQK-13, FQK-14 |
| FQK-38 | 566 | Build | My queue, order and plans on every machine. Each record type has its own conflict rule, taken from the NR-11 sync fabric or with… |  |
| FQK-39 | 567 | Owner | Team scope in Cluster Rooms (TandemForge only today; rooms already share a task board): a shared plan and facts with per-scope… | owner decision |
| FQK-40 | 568 | Build | Needs-you relay. A second device may answer only board decisions that a channel could already make. It may never answer a system… | agree with SHP-N9 |

## [docs/roadmap/LATENCY-IDEAS.md](LATENCY-IDEAS.md) (129)

| Row | Line | Lane | Goal | What the row says now |
|---|---|---|---|---|
| LAT-A4 | 27 | Build | MLA kv_b_proj: work on Q8 rows directly instead of dequantising 67 MB per layer per token on the 671B | todo |
| LAT-A5 | 28 | Build | Page the weights in with PrefetchVirtualMemory / madvise(WILLNEED) at load when the model fits in RAM | todo (cold-cache test needs a standby-list flush) |
| LAT-A6 | 29 | Build | Batched prefill for hybrid layers (ShortConv, Gated DeltaNet, Mamba-2): batch projections, run the recurrence per item in order | todo |
| LAT-A7 | 30 | Build | Gated DeltaNet: fuse the four state sweeps into two; split heads over the pool; same for Mamba-2 heads | todo |
| LAT-A10 | 33 | Build | Sampler: keep scratch buffers; exp over the vocabulary on the pool with the f64 sum kept serial | todo |
| LAT-A11 | 34 | Build | MoE: resolve expert tensor names once at load (no format! + map lookups per expert per token) | todo |
| LAT-A13 | 36 | Build | Gemma 2 soft-cap / Granite logit scale inside the LM-head row shards instead of one serial vocabulary pass | todo |
| LAT-A14 | 37 | Build | GGUF direct load: transcode K-quants in parallel row blocks, not one tensor at a time through a full f32 copy | todo |
| LAT-A15 | 38 | Build | Prefill sub-chunk 128 instead of 64 (the batch limit is already 128) | measured, not adopted: 1.00x SmolLM2, 0.98x Qwen (1,536-token prompt) |
| LAT-A16 | 39 | Build | Compressed KV (f16/int8): read pages in the attention kernel instead of rebuilding f32 copies every layer | todo |
| LAT-A17 | 40 | Build | Reuse page-pointer lists across tokens (4 Vecs per attention layer per token today) | todo |
| LAT-A18 | 41 | Build | Larger KV pages (64-256 tokens) | todo (coarser prefix reuse) |
| LAT-A19 | 42 | Build | run_shards: claim-once slots instead of two Vec<Mutex<Option>> per dispatch | todo |
| LAT-A20 | 43 | Build | Router top-k: select_nth_unstable + sort k, group bitmask, reused buffers | todo |
| LAT-A21 | 44 | Build | Per-layer plan with resolved tensor entries; no string hashing per projection | todo |
| LAT-A22 | 45 | Build | Snapshot adapter / gate / mass once per token instead of RwLock per projection | todo |
| LAT-A23 | 46 | Build | Repetition penalty: incremental distinct-token set, no vocabulary-sized Vec per token | todo |
| LAT-A24 | 47 | Build | MLA: store the latent once (K only); V is never read | todo |
| LAT-A25 | 48 | Build | Fuse residual add with the next RMSNorm's sum of squares; fuse Gemma post-norm | todo |
| LAT-A26 | 49 | Build | RMSNorm / softmax sums with several f64 lanes | todo (opt-in) |
| LAT-A27 | 50 | Build | In-place per-head Q/K norm; static ones slice for the Gemma 4 V-norm | todo |
| LAT-A28 | 51 | Build | Batched prefill scratch arenas (no Vec<Vec> per layer, no dsts Vec per row chunk) | todo |
| LAT-A29 | 52 | Build | Tokenizer build: borrow the vocabulary, intern merge pairs as ids | todo |
| LAT-A30 | 53 | Build | LFM2 short-conv: channel-major state or ring index; reused buffers | todo |
| LAT-A31 | 54 | Machine | Default matvec threads: physical cores instead of min(cpus, 8) | measured, not adopted: 12 threads on the 12-core PC was slower than 8 (Qwen 0.5B decode 0.85-0.90x, prefill… |
| LAT-B1 | 60 | Build | Prompt-prefix KV cache on by default (4-8 entries) | todo (memory decision) |
| LAT-B2 | 61 | Owner | Stream gate checks on every push and releases up to checked - HOLD_BACK, so the first frame comes after ~97 bytes, not 160 | owner decision (LAT-DEC4) |
| LAT-B3 | 62 | Owner | Run the DistilBERT stream check on a checker thread; release only checked text | owner decision (LAT-DEC4) |
| LAT-B4 | 63 | Build | Tool-enabled streams: stream plain text, buffer only after a <tool_call> opener | todo |
| LAT-B5 | 64 | Build | Offer prompt + reply to the prefix cache when a session ends | todo (needs B1) |
| LAT-B6 | 65 | Build | Weight digest at load: read-ahead in front of the hasher; hash in parallel with the rest of the load | todo |
| LAT-B8 | 67 | Build | Prompt gate: one blocking hop for all messages; optional allow-only verdict cache | todo |
| LAT-B9 | 68 | Build | Picture and audio decoding off tokio workers | todo |
| LAT-B10 | 69 | Machine | Seed the cached hardware profile with the startup probe (one wgpu probe, not two) | todo (touches GPU adapter listing only) |
| LAT-B11 | 70 | Build | Cache SpecOptions and the batched-forward decision at load | batched-forward decision done with A9; SpecOptions todo |
| LAT-B12 | 71 | Build | Vision chats: size-check without tokenising the whole prompt twice | todo |
| LAT-B13 | 72 | Build | DistilBERT windows scored in parallel (fail-closed on error) | todo |
| LAT-B14 | 73 | Build | /health, /v1/models directory scans in spawn_blocking | todo |
| LAT-B15 | 74 | Build | Adapter generation: whole-file and payload digests in one pass | todo |
| LAT-B16 | 75 | Build | Content classifiers: build the normalised views once per check; no format! per word pair | todo |
| LAT-B17 | 76 | Build | Cache encoded history messages (renderer, role, content hash) and the default system turn | todo |
| LAT-B18 | 77 | Build | Bind the listener first and build the gate in the background (requests wait, gate stays fail-closed); opt-in preload | todo |
| LAT-B19 | 78 | Build | SSE chunk: pre-serialised prefix/suffix, escape only the content | todo |
| LAT-B20 | 79 | Build | No format_chat string just for a length check | todo |
| LAT-B21 | 80 | Build | Stop-token ids precomputed (no ~10 string hashes per token, twice) | todo |
| LAT-B22 | 81 | Build | Precomputed per-token output bytes for the stream decoder | todo |
| LAT-B23 | 82 | Build | Stream gate: running character count; window start from the end | todo |
| LAT-B24 | 83 | Build | Partial-stop check: only suffixes shorter than the longest stop | todo |
| LAT-B25 | 84 | Build | Middleware: no per-request uppercase / path Strings; prefix map for routes; header values cached | todo |
| LAT-B26 | 85 | Build | Request parsing without serde's flatten/untagged buffering of multi-MB bodies | todo |
| LAT-B27 | 86 | Build | Batching mode: the scheduler calls the request sink directly (one less thread hop per token) | todo |
| LAT-B28 | 87 | Build | Security-event log: keep the file open or write from a background writer (same records) | todo |
| LAT-C1 | 93 | Build | Ternary AVX2 kernel: split +/- accumulators, 2-4x unroll, 16 codes per load | todo (kernel, tell RTM) |
| LAT-C2 | 94 | Build | Q4_0 fast path: F16C scale (exact); FMA vector accumulator (fast mode) | todo (kernel, tell RTM) |
| LAT-C3 | 95 | Build | F32 matvec: dispatch once per matrix, not per row; 4-accumulator FMA kernel in fast mode | todo (kernel, tell RTM) |
| LAT-C4 | 96 | Build | Multi-input kernels for ternary and Q4_0 (decode each row once for up to 8 inputs) | todo (kernel, tell RTM) |
| LAT-C5 | 97 | Build | Mamba-1: precompute -exp(A_log) at load | todo (needs a Mamba-1 model to measure) |
| LAT-C6 | 98 | Build | Shard threshold in weight bytes per shard, not elements | todo |
| LAT-C7 | 99 | Build | Vectorised exp / sigmoid for SwiGLU, GeGLU, softmax | todo (= LAT-13, opt-in) |
| LAT-C8 | 100 | Build | GQA: one K/V row read per KV head for all its query heads; caller-provided score scratch | todo (= LAT-10) |
| LAT-C9 | 101 | Build | Opt-in x86-64-v3 build profile | todo (needs A/B like LAT-7) |
| LAT-C10 | 102 | Build | Per-token vec! scratch out of the decode path (77 sites) or a faster allocator | todo (= LAT-8; allocator needs supply-chain review) |
| LAT-C11 | 103 | Build | Store recall: borrow embeddings, backfill missing ones once, fetch schemas only for top-k | todo |
| LAT-C12 | 104 | Build | Packer: one scoring pass for all intents, one IN (...) query, cached virtual-tools schema | todo |
| LAT-C13 | 105 | Build | Index on episodic_memories.source_artifact_id (FK scan on prune) | todo |
| LAT-C14 | 106 | Build | prepare_cached for store queries; optional WAL read pool | todo |
| LAT-C15 | 107 | Build | Weightpack: overlap read/hash with encode/decode; persistent workers | todo |
| LAT-C16 | 108 | Build | Weightpack tile decode: borrow raw streams, fill pre-sized buffers, hoist codec branch | todo |
| LAT-C17 | 109 | Build | rANS encoder: reciprocal instead of divide per symbol | todo |
| LAT-C18 | 110 | Build | Weightpack fallback DEFLATE level 9 -> 6 | todo |
| LAT-C19 | 111 | Build | Aligned scale / F32 weights at load instead of copies per call | todo (count hits first) |
| LAT-C20 | 112 | Build | moe_topk_select with select_nth_unstable | same as A20 |
| LAT-C21 | 113 | Build | TernaryMatrix::matmul_simd really SIMD (route to the grouped kernel) | todo |
| LAT-C22 | 114 | Build | nexus-ir: layer->tensor map built once (no O(layers x tensors) scan) | todo |
| LAT-C23 | 115 | Machine | CubeCL matvec: persistent input buffer, sync only before readback | GPU, needs owner yes |
| LAT-C24 | 116 | Machine | Prepared ternary GPU executor (no device per call) | GPU, needs owner yes |
| LAT-P1 | 122 | Build | SQLite calls (airlock intercept, pack_prompt) in spawn_blocking | todo |
| LAT-P3 | 124 | Build | Build the forwarded body without deep-cloning the whole request (images) | todo |
| LAT-P4 | 125 | Build | Swarm: skip DEFLATE for chunks that do not compress (sample first) or level 1, off the async thread | todo |
| LAT-P5 | 126 | Build | Buffered reads in the GGUF / ONNX header parsers (hundreds of thousands of syscalls today) | todo |
| LAT-P6 | 127 | Build | Swarm slice download: 2-4 chunks in flight, hash still in order | todo |
| LAT-P7 | 128 | Build | Router9: gather facts concurrently; reuse the /api/ps result | todo |
| LAT-P8 | 129 | Build | Proxy: connect timeout 5 s; streamed chats bounded by max + idle time, not the 30 s total | todo |
| LAT-P9 | 130 | Build | gate_upstream: read lock on the normal path | todo |
| LAT-P10 | 131 | Build | runtime_models: shared Arc list + name set; one refresher | todo |
| LAT-P11 | 132 | Build | Tool list: no clone + to_string just to count tokens; move instead of clone | todo |
| LAT-P12 | 133 | Build | Base64 images shared (Arc<str>) instead of copied 3-4 times | todo |
| LAT-P13 | 134 | Build | Line splitters keep a scan offset (no rescan + shift per chunk) | todo |
| LAT-P14 | 135 | Build | Router9: one timeout per chunk, heartbeat timer outside the loop, lazy label | todo |
| LAT-P15 | 136 | Build | Swarm have-bitmap write off the lock and off the async thread | todo |
| LAT-P16 | 137 | Build | get_blob: pipeline 2-3 chunks; exponential Busy back-off from 25 ms | todo |
| LAT-P17 | 138 | Build | Native inject: forward lines with no possible proxy keys as-is | todo |
| LAT-P18 | 139 | Build | Non-streaming OpenAI: validate, then forward the upstream bytes | todo |
| LAT-P19 | 140 | Build | Airlock intercept: one pass for NUL + token estimate; key extraction without a DOM; borrowed payload | todo |
| LAT-P20 | 141 | Build | Detect rules: one RegexSet pass over tensor names | todo |
| LAT-P21 | 142 | Build | Router9 config behind Arc (no deep clone per request) | todo |
| LAT-P22 | 143 | Build | Router9 token estimate with a counting writer | todo |
| LAT-P23 | 144 | Build | Router9: move the OpenAI body instead of cloning | todo |
| LAT-P24 | 145 | Build | Proxy /api/tags: Ollama and runtime catalog concurrently | todo |
| LAT-P25 | 146 | Build | Inject: watch channel instead of 50 ms polling | todo |
| LAT-P26 | 147 | Build | Exchange workers: Notify instead of 20 ms polling | todo |
| LAT-P27 | 148 | Build | Relay writer: drain queued records, flush once | todo |
| LAT-P28 | 149 | Build | Tool policies parsed once (fail closed kept); schemas cached by hash | todo |
| LAT-P29 | 150 | Build | Licence fingerprints with one Aho-Corasick pass | todo |
| LAT-P30 | 151 | Build | compile_nxm_v2: mmap + streaming hash, no whole-model copies (digest check kept) | todo |
| LAT-DX1 | 157 | Machine | Short loopback connect timeout (refused connects take ~1-2 s on Windows) | todo (PC timing check) |
| LAT-DX2 | 158 | Build | Bridge: answer "unavailable" at once for services the supervisor knows are down | todo |
| LAT-DX3 | 159 | Build | Coalesce chat deltas in Rust (~16 ms or 4 KiB) before the Tauri emit | todo (pairs with LAT-D1) |
| LAT-DX4 | 160 | Build | Log lines batched per frame into a ring buffer | todo |
| LAT-DX5 | 161 | Build | Log views: incremental merge, stable keys, visible rows only | todo |
| LAT-DX6 | 162 | Build | Skip the conversation vault write when nothing changed | todo |
| LAT-DX7 | 163 | Build | Command palette mounts only when open | todo |
| LAT-DX8 | 164 | Build | Delta handler: no full-string slice and no map over all conversations per token | todo |
| LAT-DX9 | 165 | Build | Cheaper store selectors (audit count memoised, showReceipts passed down) | todo |
| LAT-DX10 | 166 | Build | Apply startup results as they arrive, not after the slowest vault read | todo |
| LAT-DX11 | 167 | Build | Bridge: measure size without serialising; move values; encode the body once | todo |
| LAT-DX12 | 168 | Build | Develop: return the view from act; cache the parsed board | todo |
| LAT-DX13 | 169 | Build | Streaming Markdown: re-parse only the tail after the last closed block | todo |
| LAT-DX14 | 170 | Build | Composer in its own component (typing does not re-render the chat) | todo |
| LAT-DX15 | 171 | Build | MCP gateway connects its servers concurrently | todo |
| LAT-DX16 | 172 | Build | Supervisor probes the services concurrently at start | todo |
| LAT-DX17 | 173 | Build | Auto-scroll only when near the bottom, once per frame | todo |
| LAT-DX18 | 174 | Build | Audit log: read only the last entry at startup | todo |
| LAT-DX19 | 175 | Build | Keep-alive pool for bridge calls | todo (security review) |
| LAT-DX20 | 176 | Build | Debounce the token-savings ledger write | todo |
| LAT-DX21 | 177 | Build | Load the two Tauri modules together | todo |
| LAT-DX22 | 178 | Build | Site history explorer: 90 ms input debounce | todo |
| LAT-DX23 | 179 | Build | nexus-cli tools route: scoring columns only, prepared once, embeddings saved | todo |
| LAT-DX24 | 180 | Build | Bypass countdown in its own small component | todo |

## [docs/roadmap/LTX-CONCEPTS-PLAN.md](LTX-CONCEPTS-PLAN.md) (51)

| Row | Line | Lane | Goal | What the row says now |
|---|---|---|---|---|
| LTX-E1 | 122 | Machine | Media job planner. A new opt-in module prices a picture or video request in latent cells (width/8 x height/8 x frames), predicts… | ~ built, opt-in, SD-Turbo law measured in the cloud and confirmed on a Windows PC (sections 6.2, 6.5); runs… |
| LTX-E5 | 126 | Build | Measured-cell harness. A script runs real jobs under a hard memory cap and binary-searches the limit, records peak memory and… | ~ first version: scripts/real/media_plan_cells.py and the probe measure a grid, hold cells back for checking… |
| LTX-E6 | 127 | Build | Evict and retry once. On an allocation failure in a media engine, unload idle residents (RTM-9), retry one rung lower on the… |  |
| LTX-E7 | 128 | Build | Studio shows the plan: sizes and frame counts that do not fit are greyed out with the reason and the numbers; a memory meter; a… |  |
| LTX-E8 | 129 | Build | Join the frontier with nexus-fit: proven model loads and context sizes for language models |  |
| LTX-E9 | 134 | Machine | Lanes on the job registry. A lane per resource or provider (local CPU, local GPU, each provider); set once from the stored spec;… |  |
| LTX-E10 | 135 | Build | Provider job id and orphan cancel for jobs sent to a gateway, a peer or a 9router provider: store the id when the provider… |  |
| LTX-E11 | 136 | Build | Never-wait device lease for short side steps (prompt rewrite, thumbnail, classifier) on top of gpu_safety::lock(); on refusal… |  |
| LTX-N1 | 137 | Build | The same id and cancel contract on gateway jobs, with the id in the receipt, so a client that crashed does not leave paid work… |  |
| LTX-E12 | 142 | Build | Recipes as data. registry/media-recipes.json with a schema: id, mode, engine, adapter, trigger phrase, strength range, required… |  |
| LTX-D1 | 143 | Build | Studio home becomes a tool gallery: one entry per recipe, quick search, deep link nexus://studio/<tool> (allow-listed like… |  |
| LTX-E13 | 144 | Build | Prompt rewrite with rules. Off, auto or manual; local model by default; trigger phrase kept and re-checked; no second rewrite;… |  |
| LTX-E14 | 145 | Build | Assistant as a queue client. Job numbers per turn, stable ids with input equality so a retry returns the first job, a cap per… |  |
| LTX-E15 | 146 | Build | An adapter that does not match the model is reported, never skipped silently (check image_lora.rs first) |  |
| LTX-D2 | 147 | Build | Assets page over the output registry: path-free ids, thumbnails, "ask about this" |  |
| LTX-E16 | 152 | Build | LAN Remote core. One-time grant (5 minutes, single use) exchanged for a device session; revoke list; failed-exchange limit; no… |  |
| LTX-D3 | 153 | Build | Desktop Remote page: QR (reuse settings_pack::qr_rows), device list, revoke |  |
| LTX-N2 | 154 | Build | Beyond the LAN (LTX's stated non-goal): carry the Remote surface over the peer swarm's end-to-end channel, so no central relay… |  |
| LTX-E17 | 162 | Build | Windows with carry frames and a reference still for the native clip, to pass 16 frames under the same memory; measure drift with… | OGEC |
| LTX-E18 | 163 | Build | Learned motion: test a motion module of the AnimateDiff family (LongAnimateDiff, 16 to 64 frames) against Text2Video-Zero on the… | NRT |
| LTX-E19 | 164 | Build | Negative prompts for few-step models by steering the cross-attention output (NAG idea): measure prompt adherence against the… | NRT |
| LTX-E20 | 165 | Measure | Gradient-estimation denoise loop (fewer steps): benchmark on SD 2.1 and SDXL | NRT |
| LTX-E21 | 166 | Measure | Two stages: small first pass, latent upscale, short refine: benchmark on SDXL | NRT |
| LTX-E22 | 167 | Measure | Permissive fast picture model. Study Z-Image-Turbo (Apache-2.0, 6B, 8 steps) as the licence-clean partner of SD-Turbo (Stability… |  |
| LTX-E23 | 168 | Machine | LTX-2.x through a separate helper process (their Apache-2.0 pipelines), for machines with a 16 to 24 GB GPU: text, image and… |  |
| LTX-E24 | 169 | Owner | Research: what a native LTX-class engine needs (22B transformer, Gemma 4 12B encoder, video and audio VAE). Needs the GPU path,… |  |
| LTX-E25 | 170 | Build | Invisible marks (VideoSeal, AudioSeal) beside the signed mark, opt-in, with a detect route; documented as "not a signature" |  |
| LTX-E26 | 171 | Build | Licence ids ltx-2-community and ltx-2x-community in licence detection and pools (LIC): opt-in, not permissive, revenue notice… |  |
| LTX-E27 | 172 | Build | Control pre-processors with permissive weights (depth, pose) and training recipes as data for native LoRA training |  |
| LTX-E31 | 176 | Connect | Native diffusion transformer engine with flow-matching samplers (asked by the coordinator 2026-12-22; OGEC-8 waits on it). The… | ~ NRT, OGEC. Step 0 done 2026-12-22 (section 4.5.2): Sana-Sprint passes the gate at 1,024 pixels (28 s… |
| LTX-N3 | 178 | Measure | Research: spread guided tiles or decode bands of one job over peers (their "tiled data-parallel" and "distributed decoder"),… |  |
| LTX-X2 | 334 | Build | Generated contracts with a drift check: the route list becomes front-end types, and CI fails when the generated file differs… |  |
| LTX-X3 | 335 | Build | Write the service-boundary rule into the contributor guides: tests fake only at the side-effect boundary; one place logs… |  |
| LTX-X4 | 336 | Machine | A "measuring cells" page for PC runs (mains power, sleep block, background users, cold and warm) used by every thread that… |  |
| LTX-X5 | 337 | Build | Listing pattern for the NEXUS MCP gateway in editor directories: install configuration only, sign-in discovered from the server,… |  |
| LTX-X6 | 338 | Build | Updates: a periodic check and "never restart while a job runs" |  |
| LTX-X7 | 339 | Machine | Hardware floor notice: replace only the tools that cannot run; keep the rest of the app |  |
| LTX-I1 | 344 | Build | Conflict mender and marker check in the repository (LTX-X1), then a "Mend log conflicts" action in Source Control and in… | ~ script, tests and manual are in the repository; the Source Control action is open (section 6.1) |
| LTX-I2 | 345 | Build | Lanes for agent work. One local lane (the local model and sandbox), one lane per gateway; fixed at enqueue; after a crash the… |  |
| LTX-I3 | 346 | Build | Before a mission starts: will it fit and how long, with numbers; joins budgets.rs (SHP-14) and bandwidth_fit_advisor.rs |  |
| LTX-I4 | 347 | Build | Recipe gallery for development tasks: each recipe names its inputs, has quick search and a deep link |  |
| LTX-I5 | 348 | Build | Phone approvals: pair by QR over the LAN Remote core and allow or decline held runs and writes from the phone; revoke per device |  |
| LTX-I6 | 349 | Build | Numbered, idempotent mission steps: a retry returns the first step instead of running it twice |  |
| LTX-I7 | 350 | Build | One set of screens for the desktop app and the VS Code extension through a host adapter, with a lint rule that forbids direct… |  |
| LTX-T2 | 356 | Build | Proof frontier for models. Record which local model and context size finished which kind of step cleanly on this machine;… |  |
| LTX-T3 | 357 | Build | Lanes: one local-model lane (memory), provider lanes beside it, never-wait lease for small steps |  |
| LTX-T4 | 358 | Build | Staged time estimate and budget check before a mission, corrected per machine and model |  |
| LTX-T5 | 359 | Build | Refusals with numbers in the Model Registry ("needs 15.8 GB, this machine has 12.0 GB") |  |
| LTX-T6 | 360 | Build | Approvals page reachable from a paired phone |  |
| LTX-PC-3 | 576 | Build | LAN Remote pairing from a real phone (after LTX-E16) | open |
| LTX-PC-4 | 577 | Machine | Fast SD-Turbo kernels on the PC (a processor without AVX-512): speed against the default, and at most 1 of 255 apart. Exact… | open |

## [docs/roadmap/MODEL-BUILDING-TERMS-PLAN.md](MODEL-BUILDING-TERMS-PLAN.md) (4)

| Row | Line | Lane | Goal | What the row says now |
|---|---|---|---|---|
| MBT-9 | 295 | Measure | Fuse (new meaning) design: multi-teacher distillation across different families (FuseLLM style) and trained bridges (connectors)… | not started (study) |
| MBT-12 | 298 | Build | NXDB: Merge, Grow (experts from several models) and Bundle as partition-generation operations | owned by nexus-database NXDB-47 / NXDB-49 (renamed to these verbs 2026-12-13 07:13Z) |
| MBT-13 | 299 | Build | NXDB family table: vision-language, video / image generation and tool-capable models | owned by NXDB-41 (video and image generation), NXDB-42 (vision-language), NXDB-43 (tool-capable) (2026-12-13) |
| MBT-14 | 300 | Build | NXDB: heterogeneous / polyglot bundles and sliced full-audit sweeps over bundled families | owned by NXDB-44 (declared polyglot .nxm / .nexus), NXDB-45 (homogeneous and heterogeneous Bundle stores),… |

## [docs/roadmap/RUSTYFILES-LOOP-CRYPTO-NETWORK-PLAN.md](RUSTYFILES-LOOP-CRYPTO-NETWORK-PLAN.md) (4)

| Row | Line | Lane | Goal | What the row says now |
|---|---|---|---|---|
| RLC-07 | 75 | Build | Crypto / Ledger | Partial |
| RLC-08 | 76 | Build | Crypto / Ledger | Planned |
| RLC-09 | 77 | Build | Re-sync bundled nexus-p2p-network once desktop/crypto/RustyFiles updates land upstream | Planned |
| RLC-10 | 78 | Build | Polyglot Network | Planned |

## [docs/roadmap/SHEPRD-CONCEPTS-PLAN.md](SHEPRD-CONCEPTS-PLAN.md) (37)

| Row | Line | Lane | Goal | What the row says now |
|---|---|---|---|---|
| SHP-1 | 71 | Build | I, then E, T | ~ I built incl. UI 2026-12-22 (Path locks panel, person-only force unlock; the chat agent claims before each… |
| SHP-2 | 72 | Build | Turn checkpoints as hidden Git refs (refs/nexus/checkpoints/<branch>/<n>): a temporary index captures tracked + untracked… | ~ I built incl. UI 2026-12-22 (Checkpoints in Source Control; automatic checkpoints around agent turns,… |
| SHP-3 | 73 | Build | Agent worktrees. "New worktree for this agent / mission" (git worktree add under the app's data folder, never inside the repo),… | ~ I built incl. UI 2026-12-22 (Source Control > Agent worktrees; removal only after a report and a second… |
| SHP-4 | 74 | Build | Overlap reports ("pods"). Each agent announces plan PATH [SYMBOL]; the store reports other agents (other worktrees, and via… | ~ I built incl. UI 2026-12-22 (plans shared by a repository's worktrees, staged check, chat agent announces… |
| SHP-5 | 75 | Build | Repository memory shared across worktrees. Markdown is the source of truth, SQLite FTS index rebuildable; scoped reads (an… | ~ I built incl. UI 2026-12-22 (Agent workspace > Repository memory; notes shared by all worktrees; assistant… |
| SHP-6 | 80 | Build | Line-anchored review notes → one prompt. Notes on diff lines or files, numbered; "Send to agent" builds one prompt (path:line,… | ~ I built incl. UI 2026-12-22 (notes beside every diff, prompt into the chat box or Copy) |
| SHP-7 | 81 | Build | Annotate a page for the agent in the native browser (NTI-10): pick element / region, selector path + text + short HTML snippet +… |  |
| SHP-8 | 82 | Build | Test rail. nexus rail run -- <cmd> (and the IDE Run panel) streams per-test pass/fail into a side panel using the existing… | ~ I built 2026-12-22 (Run and test side panel, docs/features/test-rail.md in nexus-p2p-ide); E (nexus rail)… |
| SHP-9 | 83 | Build | Rewind and fork. Rewind a stopped chat to before a prompt (conversation and, optionally, files via SHP-2 checkpoints, with typed… | ~ I built incl. UI 2026-12-22 (Rewind and Fork in Agent chat; files only through the turn's start checkpoint… |
| SHP-10 | 84 | Build | Review service over MCP. Expose the Quality hub (QAH) as a review service an agent or another app can call, and accept external… |  |
| SHP-11 | 89 | Build | Durable turns. Journal each agent turn and queue (prompt, attachment paths, origin) before dispatch; after a crash everything… |  |
| SHP-12 | 90 | Build | Session daemon. Move Develop work loops and nexus agent sessions into a per-user daemon (supervisor.rs grows a session role) so… |  |
| SHP-13 | 91 | Build | Event stream with cursors. INSTANCE:SEQ cursors and wait commands over the coord / Develop stores so scripts and agents never… |  |
| SHP-14 | 96 | Build | Task budgets with one root ledger. turns / tokens / seconds; reserve a turn before dispatch, return it if delivery is refused;… | ~ I built incl. UI 2026-12-22 (Budget bar in Agent chat; reserve/release/settle in core agent_turn.rs,… |
| SHP-15 | 97 | Build | Proposed provider failover. When a provider returns a real usage-limit error (typed, not text-matched), offer "switch and share… |  |
| SHP-16 | 98 | Build | Traces. Redacted FTS index of agent sessions (NEXUS's own, and opt-in Claude Code / Codex session files) with "which session… |  |
| SHP-17 | 103 | Machine | Person-first machine lease queue. Exclusive driver lease on a machine (the owner's PC, a browser broker session, a VM) with… | ~ N built 2026-12-22 (SHP-N5, gateway coordinator queues) |
| SHP-18 | 104 | Build | Teleport a worktree (unpushed commits + uncommitted changes, secret-scanned) to another machine over nexus-swarm; smart dispatch… |  |
| SHP-19 | 105 | Build | Needs-you overview across machines: agents waiting first, then running, then done; answer from the row; snooze a busy chat until… |  |
| SHP-20 | 110 | Owner | Capped automations. Declarative steps (pull, run check, start agent with prompt) with required token and time caps, approval… |  |
| SHP-21 | 111 | Build | Declarative UI mods. A folder of JSON describing status items, side panels and palette commands, drawn in the app theme; no code… |  |
| SHP-22 | 112 | Build | One command catalog. One table generates the CLI subcommands, MCP tools and palette entries, so every Develop / coord action is… |  |
| SHP-23 | 113 | Machine | Demo mode with a scripted fake backend and a journal of what would have happened; used by the click-through screenshot harnesses… |  |
| SHP-24 | 114 | Build | Local merge queue for many threads. Threads offer commits; a private checkout assembles a replaceable future branch and runs the… |  |
| SHP-25 | 115 | Build | Nightly consolidation ("dreaming") for coordinator memory: summarise the day's notes and lessons (LRN) into proposals the person… |  |
| SHP-N1 | 129 | Connect | My fleet: a signed membership log. Each of a person's machines and phones signs add / remove / label operations with its node… | ~ built 2026-12-22: library internal/fleet + gateway carrier fleet_log.go (GATEWAY_FLEET_LOG, /v1/fleet/log,… |
| SHP-N3 | 131 | Connect | End-to-end tunnel inside relayed streams with a post-quantum hybrid handshake (X25519 + ML-KEM-768, FIPS 203) so the relay only… |  |
| SHP-N6 | 134 | Machine | Smart dispatch across my fleet. "Where should this run?" ranks my machines by free slots, hardware claims, fit card and network… | ~ read-only slice built 2026-12-22 in the Go gateway: POST /v1/fleet/dispatch answers a live member's signed… |
| SHP-N7 | 135 | Build | Teleport a workspace between my machines. Move a checkout with unpushed commits and uncommitted changes, secret-scanned,… |  |
| SHP-N8 | 136 | Build | Borrow a sandbox or VM on another of my machines with the same claim commands as a local one, when the local slots are full |  |
| SHP-N9 | 137 | Build | Phone and browser remote control. Pair with a code both sides confirm (dual approval); follow agents, answer their questions and… |  |
| SHP-N10 | 138 | Build | Typed host API when SSH is off. A host whose SSH is disabled by policy is still reachable for chats, terminals and files through… |  |
| SHP-N11 | 139 | Build | Fleet-wide traces and usage. Agent session index and token / credit usage replicated across my machines, bound to the host id… |  |
| SHP-N12 | 140 | Build | Shared workspace layout per node. One small document per node (bounded size and counts) listing its workspaces and agent tabs,… |  |
| SHP-N13 | 141 | Build | Read-only session sharing. A live link or a fixed snapshot of an agent conversation for a guest, end-to-end encrypted, admission… |  |
| SHP-N14 | 142 | Build | My fleet as local CI runners. Idle machines of my fleet take queued local-CI replay jobs (the owner's "prove CI locally before… |  |
| SHP-N15 | 143 | Machine | Forward a listening port of a remote agent's dev server to my machine over the tunnel, loopback only, opt-in per port, shown in… | ~ built 2026-12-22 in the Go agent (internal/reach/portforward.go, portforwardadmin.go; p2preach serve… |
