# Rubik's Cube runtime: plan for every model architecture and format

*Started 2026-11-30 at the owner's request ("plan these for all existing model architectures, which ones it is
useful for, which formats, what specifically changes and where in the runtime; create goals, todos and task
lists"). Ids: `RCR-<n>` tasks, `RCR-G<n>` goals. Branch of the first PR: `claude/project-thread-60hfpv`.*

**Source specs** (written by the owner, in [`docs/architecture/rubiks-cube-runtime/`](../architecture/rubiks-cube-runtime/)):

| File | What it holds |
|---|---|
| `01_RUBIKS_CUBE_EXECUTION_ARCHITECTURE.md` and its long form `rubik_s_cube_execution_architecture_tensor_slicing_theory.md` | The three axes (depth = layer blocks, width = head / FFN sub-slices, time = session slots), modes A (depth ring), B (width sub-models), C (hybrid 3D), Safe Mutation Windows. |
| `02_NEXUS_ENGINE_INTEGRATION_BLUEPRINT.md` and its long form `nexus_engine_integration_blueprint_core_algorithms.md` | Weight lattice, per-session arena, cube scheduler (incremental ring, work-stealing), delta context bus, micro-sweep batching, RoPE-safe injection. |
| `03_EVOLUTIONARY_ROADMAP_AND_TOPOLOGIES.md` and its long form `evolutionary_roadmap_advanced_cube_topologies.md` | Phases 1-4 (static ring, dynamic + mutation, per-session adapters, self-speculative cube folding), NUMA and hybrid CPU/GPU placement, the six-step developer checklist. |
| `nexus_neuro_synaptic_omnimodal_runtime_nxn_format_specification.md` | The Neuro-Synaptic Runtime and `.nxn` container. **Planned by its own thread** in `docs/roadmap/NEURO-SYNAPTIC-PLAN.md` (ids `NNS-<n>`); this plan lists only where `.nxn` depends on the lattice (section 7). |

Agreed split (2026-11-30, between the threads): this plan owns the slice lattice, sessions, ring / work-stealing
scheduler, mutation windows, per-session slice adapters, cube folding and slice placement. The Neuro-Synaptic
thread owns sparse threshold gating, predictive-coding reuse, `ThalamusMux`, `.nxn`, myelinated fast paths and
plasticity. Loading GGUF / safetensors and other formats directly in `nexus-runtime`, and the desktop selector
next to the middleware proxy option, belong to the "Load other model formats natively" thread; section 6 lists
what the lattice needs from it.

---

## 1. What the runtime already has (audit of the code, 2026-11-30)

Much of the cube's memory story is already true in `nexus-runtime`. Reading the code first keeps the plan from
rebuilding what exists.

| Spec idea | Status today | Where |
|---|---|---|
| One resident weight set shared by many sessions | **Done.** The `.nexus` file is memory-mapped once; every `GenSession` borrows the same `NexusEngine`. | `engine.rs` `NexusEngine::load_universal`, `GenSession<'e>` |
| Per-session isolated KV cache, paged | **Done.** `InferenceState` holds one paged `KvLayerCache` per layer (16-token pages) plus SSM state; prefix pages are shared copy-free. | `engine.rs` `InferenceState`, `KvLayerCache`, `PrefixCache`; `paged_kv.rs` |
| Many sessions interleaved token by token, weights read once per step for all of them | **Done for plain Llama-style layers.** Continuous batching admits sessions under a KV page budget and runs one `forward_batch` per tick across sessions. | `serving.rs` `scheduler_thread`, `batch.rs`, `engine.rs` `forward_batch` |
| Micro-sweep batching (one weight block serves several queued sessions while hot) | **Done in effect**: `forward_batch` is layer-major, so each layer's weights are read once for every item. | `engine.rs` `forward_batch`, `matvec_tensor_batch` |
| Speculative decoding | **Partial.** Prompt-lookup drafting plus greedy / stochastic verification; no self-drafting from the model's own layers. | `speculative.rs`, `GenSession` (`SpecOptions`) |
| LoRA adapters | **One adapter per engine**, set globally with `set_adapter`; every session sees the same one. | `lora_overlay.rs`, `engine.rs` `set_adapter`, `apply_adapter` |
| Slices of models larger than RAM | **For convert, fuse and training**, not for serving: sliced loads under a RAM budget, slice-swept LoRA training. | `nexus-ollama/src/big_model.rs`, `lora_train.rs` (NRT-10) |
| Layer-range execution (the depth axis) | **Added by RCR-1 in this PR.** | `cube.rs`, `engine.rs` `forward_token_layers`, `forward_batch_layers` |
| Mid-prompt injection, per-session adapters, width sub-models, cube folding, NUMA / GPU slice placement | **Missing.** | tasks below |

Name clash to avoid: `sweep_exec.rs` "sweeps" walk **data slices** (pieces of a document); `fourth_mode.rs`
moves a cursor over slice indexes without running a model. The cube slices are **weight slices** (layer ranges).

### Honest notes on the spec's claims (to be measured, not assumed)

1. **Memory.** Weights at 1x for N sessions: already true. KV cache still grows with every session's tokens (the
   spec says so too); SSM sessions stay constant size.
2. **Speed.** On one CPU, cutting the model into depth slices does not create compute. The gain comes from
   reading each weight once for many sessions (batching, which `forward_batch` does). A real pipeline gain needs
   several compute units each owning slices: NUMA nodes, CPU + GPU, or several machines (RCR-10). For models
   larger than RAM the gain is large: one disk read of a slice serves every waiting session (RCR-7).
3. **Width sub-models (mode B).** Running a subset of heads or FFN channels changes the model's output; it is
   usable as a draft that the full model verifies (RCR-8 / RCR-9), never as the final answer, unless a model is
   trained for it.
4. **"2.0x-2.8x" self-speculative, "~ns" ring rotation, "70%-92% MACs skipped".** These come from the spec and
   the literature (layer-skip self-speculation such as LayerSkip and Draft & Verify), not from this code. Each
   task below closes only with a measured number on a real model, archived in `HistoryTest/runs/`.

---

## 2. Goals

| Id | Goal | Measured by |
|---|---|---|
| `RCR-G1` | One resident model serves 4 / 8 / 12 sessions with weights at 1x and a hard KV budget. | tokens/s, tokens/s per GB RSS, p50/p95 latency for 1, 4, 8, 12 sessions vs today's continuous batching, real model. |
| `RCR-G2` | Live mid-prompt steering: new context enters a running session between slice sweeps without restarting it or its neighbours. | A real model changes behaviour after an injection; neighbours' output bit-identical to an undisturbed run. |
| `RCR-G3` | Per-session virtual models: different `.nxu` adapters per session over one base. | Mixed-adapter batch equals separate single-adapter runs; RAM per adapter. |
| `RCR-G4` | Serve models larger than RAM to many sessions: each weight slice is read once per tick for all sessions. | Disk bytes read per generated token per session vs session count; DeepSeek V2-Lite under a RAM cap, then the 671B on the owner's PC. |
| `RCR-G5` | Self-speculative speed-up with no draft model ("cube folding"). | Acceptance rate and tokens/s vs plain decode; greedy output identical. |
| `RCR-G6` | Use the lattice in other modalities where it pays (diffusion, Whisper, MusicGen, vision prompts). | Per-modality tests below. |
| `RCR-G7` | Place slices on hardware: NUMA nodes, CPU + GPU, several peers. | Throughput on a multi-socket or GPU machine vs single pool. |

---

## 3. Task list

Status: `done`, `in PR`, `next`, `planned`, `research`. Each task is one or more small PRs, merged lowest number
first after local tests, and closes only with test evidence in `HistoryTest/runs/`.

| Id | Task | Spec step | Where in the code | Done when | Status |
|---|---|---|---|---|---|
| `RCR-1` | **Depth axis.** Layer-range forward for every native layer kind; `LayerSlice` plan balanced by weight bytes; `CubeTile` carrying residuals between slices; `cube_begin` / `cube_advance` / `cube_finish`. | Step 1 (tensor view), Step 2 (state is already per session) | `cube.rs` (new); `engine.rs` `forward_token_layers`, `forward_batch_layers`, `forward_batch_head` | Sliced and staggered runs bit-identical to whole passes for dense, MoE, Mamba, hybrid (`tests/cube_slices.rs`). | **done** (PR #360) |
| `RCR-2` | **Cube scheduler.** Mode A deterministic ring and mode B work-stealing over `CubeTile`s inside the serving scheduler; sessions at the same slice share one batched pass; per-slice duty cycle telemetry; `NEXUS_CUBE_SLICES`, `NEXUS_CUBE_MODE`. | Step 3, Step 6 | `serving.rs` `scheduler_thread`, new `cube_sched.rs`, `/api/ps` stats | Output equals serial runs (seeded); measured against today's batching on Qwen 2.5 0.5B with 1/4/8/12 sessions, cloud and PC. | [x] Closed 2026-12-12 (partial-row review): cube scheduler part 1 merged; benchmark shows no single-socket gain, so the scheduler stays a library with unit tests: the server does not use it, and the variables `NEXUS_CUBE_SLICES` and `NEXUS_CUBE_MODE` named in this row were never built (no code reads them). no remaining work. Earlier status: part 1 done (#361); benchmark done (section 3a): no single-socket speed gain, so serving wiring is folded into RCR-4 (mutation windows) |
| `RCR-3` | **Batched path breadth.** Layer-range form of `forward_embeddings_block` (image blocks), batched MoE (expert-major: sessions routed to one expert share its read), batched Gemma / Phi variants (shared with `NRT-4`). | Step 1 | `engine.rs` `forward_embeddings_block`, `run_sparse_moe_block`, `forward_batch` | Bit-identity tests per family; tokens/s for MoE with 4+ sessions. | [x] Closed 2026-12-12 (partial-row review): batched MoE, Gemma 2/3/4, Phi, Granite variants, NNS gate on batched prefill and image blocks through layer slices are done. no remaining work. Earlier status: part 1 done: batched MoE (expert-major), batched Gemma 2/3/4, Phi, Granite variants, NNS gate honoured on batched prefill; part 2 done: image blocks through layer slices (`embeddings_block_layers`) |
| `RCR-4` | **Safe Mutation Windows.** `GenSession::inject(tokens or chat turn)` applied at the next step boundary as a delta prefill at positions `cursor..cursor+k` (RoPE continues, no recompute); mailbox per session; route `POST /v1/nexus/sessions/{id}/inject`; streamed clients see an `injected` event. | Step 4 | `engine.rs` `GenSession` (new `inject`, `pending_delta`), `serving.rs` intake, `server.rs` route | Real model follows an injected instruction mid-answer; other sessions unchanged (bit-identical). | done: session API (#365), batched serving mailbox (#366), HTTP route `POST /v1/nexus/sessions/{id}/inject` (part 3); other chat templates done by `MPI-1` (user-turn markers derived from every structured template, real Granite 4 / Gemma 3 / DeepSeek-V2 runs) |
| `RCR-5` | **Per-session adapters.** Move the adapter from `NexusEngine` to the session (`Arc<LoraOverlay>` on `InferenceState`); batched pass applies each item's own adapter; adapter cache by `.nxu` digest. | Step 5, phase 3 | `engine.rs` `apply_adapter`, `linear_batch`; `lora_overlay.rs`; `serving.rs` request field | Mixed-adapter batch equals separate runs; per-adapter RAM reported. | done: session adapters and mixed batches (#371), library by digest and `nexus_adapter` (#410), `/api/chat` / `/api/generate` and per-adapter MLA merge cache (part 3) |
| `RCR-6` | **Rollback checkpoints.** Undo an injection or a drafted branch: KV truncate (exists) plus SSM state snapshots at slice boundaries. | phase 2 | `engine.rs` `KvLayerCache::truncate`, `InferenceState` snapshot | Rollback restores bit-identical continuation for attention and SSM models. | done (session API): `GenSession::checkpoint` / `rollback` / `fork`, copy-on-write KV pages; undo over HTTP, in the batching scheduler, desktop app, and middleware proxy all done (PR #435) |
| `RCR-7` | **Slice-swept serving for models larger than RAM.** Tiles of all waiting sessions cross each slice while it is resident; slices paged in and out with the `big_model` sliced loads and `madvise` hints; RAM budget from the memory arbiter. | phase 1 + hardware notes | `cube.rs`, `nexus-ollama/src/big_model.rs`, `memory_arbiter.rs`, `hardware.rs` `TierPlanner` | DeepSeek V2-Lite under a RAM cap below its size, N sessions; disk bytes per token per session fall about N times; then the 671B on the PC (A:). | [~] Partial 2026-12-26 (the 671B run on the PC is open; measured with 1.2 GB of memory for a 1.9 GB model: 1,565 MiB read per token with one session, 782 with two, 391 with four, 931 to 236 ms per token, same numbers as without the limit; batched serving does this already, so no new code was needed, [run](../../HistoryTest/runs/2026-12-26_175528Z_runtime_920c0dd/RUN.md); the 671B with several chats is on the PC list) |
| `RCR-8` | **Cube folding (self-speculative).** Draft with an early exit after slice k (LM head on the partial residual) and verify with the full depth in one batched pass; reuse `verify_greedy_speculative_step`. | phase 4 | `speculative.rs`, `cube.rs`, `GenSession` spec path | Greedy output identical; acceptance and tokens/s measured on two real models. | done: `NEXUS_SPECULATIVE=early-exit`, lossless on real models; slower than plain decoding on CPU so far (off by default) |
| `RCR-9` | **Width sub-models (mode B / C).** Head and FFN-channel subsets as drafts or background readers; dynamic promotion to full width. | Step 5 | `engine.rs` attention / MLP blocks (masked heads), `structured_ffn.rs`, `width_submodel.rs` | Only if RCR-8 shows the layer-skip draft is not enough; quality and speed measured. | [x] Closed 2026-12-26 (built and wired as `NEXUS_SPECULATIVE=width`, `the_program_takes_the_width_and_page_switches`; same text in every run but 0.39 to 0.76x the speed on two models, so it stays off, [run](../../HistoryTest/runs/2026-12-26_175528Z_runtime_920c0dd/RUN.md)). Earlier: built the planner 2026-12-25 |
| `RCR-10` | **Slice placement.** Stage-parallel workers pinned per NUMA node; CPU + GPU slice split once GPU covers whole layers; peers holding slices (with the network-training pipeline). | hardware notes | `hardware.rs`, `gpu_inference.rs`, `cube_sched.rs` | Throughput gain on a 2-socket or GPU machine, archived. | research |
| `RCR-11` | **Diffusion.** Requests at the same denoising step share one UNet / DiT pass; prompt or guidance changes at step boundaries (the diffusion form of a mutation window); per-request LoRA; block-wise UNet forward for FLUX-size models under a RAM cap. | modality | `image_diffusion_candle.rs` (denoise loop), future SDXL / FLUX files from `NRT-7` | Fixed-seed pictures identical to unbatched runs; throughput with 4 requests; step-boundary prompt switch demo. | [x] Closed 2026-12-12 (partial-row review): measured (1.12-1.13x for two guided requests, bit-identical) and parked as below the bar for a single-user desktop; step-boundary prompt switch done (MPI-7). no remaining work. Earlier status: measured 2026-12-08, parked: two guided SD 2.1 base requests in one batch-4 U-Net pass are bit-identical and 1.12-1.13x faster than two batch-2 passes at 512 px on 4 vCPU ([run](../../HistoryTest/runs/2026-12-08_195207Z_runtime-rcr-bench_33249fe/RUN.md)). Below the bar for a step-synchronised request scheduler on a single-user desktop; revisit for multi-user image serving (P2P gateway). Step-boundary prompt switch is done (`MPI-7`). |
| `RCR-12` | **Whisper and MusicGen decoders.** Ring of decoder sessions over one loaded model; streaming audio windows appended at step boundaries (Whisper); text-condition change mid-piece (MusicGen). | modality | `speech_asr_candle.rs` `decode_window`, `audio_musicgen_candle.rs` `step` | Concurrent transcriptions equal serial ones; throughput measured. | [~] Partial 2026-12-26 (measured, not built: a batch of four windows gains 1.13x). measured 2026-12-08, parked: Whisper tiny, 4 windows: encoder batch 0.92x (slower), 24 decoder steps batch 1.25x, about 1.13x per window overall, outputs identical ([run](../../HistoryTest/runs/2026-12-08_195207Z_runtime-rcr-bench_33249fe/RUN.md)). Not built (small gain, single-user desktop); revisit with a bigger Whisper or multi-user serving. |
| `RCR-13` | **Desktop surface.** Execution-mode settings (slice count, ring mode, session cap), live session lanes and slice duty cycle, an "inject" box on a running chat. The format and runtime selector next to the middleware proxy option is built by the formats thread; this adds the cube settings to it. | Step 6 | `claude-rust` / `claude-ui` settings and chat views, `server/desktop_routes.rs` | Click-through test on Windows and cloud. | done (2026-12-08 review): parts 1-2 (live session lanes, KV meter, chats-at-once setting) plus the inject box (`MPI-12`). Slice / ring settings are not built: the ring was measured slower than the batched pass on one machine (section 3a, `RCR-10` PC run), so serving never switched to it and there is nothing to set |
| `RCR-14` | **Benchmarks and telemetry.** tokens/s, tokens/s per GB, latency, KV fragmentation, injection latency for 1/4/8/12 sessions and slice counts 1/2/4/8; auto-tune the slice count. | Step 6 | `benchmarks/`, `serving.rs` stats | Report in `docs/reports/`, runs on cloud and PC. | done: [report](../reports/20261201-rubiks-cube-benchmarks.md), cloud and PC; KV telemetry in `/api/ps`; slice auto-tune in the benchmark script |
| `RCR-15` | **Hand-offs.** `.nxn` columns name `LayerSlice` ranges (Neuro-Synaptic thread); direct GGUF / safetensors engines expose the same layer-range entry points (formats thread). | - | section 6 and 7 | Both threads confirm the interface. | **done** (2026-12-01): formats proven by test, NNS confirmed |

### Todos for the next PRs (RCR-2 first)

- [x] RCR-1 layer-range forward, slice plan, tiles, equivalence tests on four layer families.
- [x] RCR-2: write `cube_sched.rs` (ring + work-stealing) as a pure scheduler with unit tests, like `batch.rs`.
- [x] RCR-2: benchmark decided against wiring the ring into serving for speed (section 3a); slice boundaries enter serving with RCR-4.
- [x] RCR-2: benchmark on a real Qwen 2.5 0.5B `.nexus` in the cloud (section 3a).
- [x] RCR-10: same matrix on the owner's PC (A:), 12 cores: batched pass still fastest (section 3a).
- [ ] RCR-10: measure on a 2-socket, GPU or multi-peer setup where slices own separate memory. (Needs hardware the cloud does not have: on the PC list, 2026-12-26.)
- [x] RCR-4: `GenSession::inject_tokens` / `inject_text` / `inject_user_turn` + tests with a real model.
- [x] RCR-4 part 2: injection mailbox in the batching scheduler (`submit_batched`, `Injector`), replay after preemption.
- [x] RCR-4 part 3: route `POST /v1/nexus/sessions/{id}/inject`; streamed chats opt in with `nexus_inject` and get a CSPRNG session id in their first frame.
- [x] RCR-4: turn markers for Gemma, Granite, GLM, Phi, Harmony, Mistral templates (ChatML and Llama 3 done; remaining templates completed by `MPI-1` in `docs/roadmap/MID-PROMPT-INJECTION-PLAN.md`).
- [x] RCR-5 part 1: per-session adapter in `InferenceState`; mixed-adapter batch and scheduler tests (dense, DeepSeek MLA).
- [x] RCR-5 part 2: adapter library keyed by `.nxu` digest with sizes (`GET /v1/nexus/adapters/library`), adapter choice per request (`nexus_adapter`).
- [x] RCR-3 part 1: batched MoE and batched Gemma / Phi / Granite variants, bit-identical (section 4.3, 4.4).
- [x] RCR-3 part 2: layer-range form of `forward_embeddings_block` (`embeddings_block_layers` + `finish_embeddings_block`).
- [x] RCR-3: measure expert-major MoE batching on models larger than RAM. **Answered 2026-12-26 (`BML-13`)**: it depends on the length of the prompt. With DeepSeek-V2-Lite (10.4 GB) and 6 GB of memory one pass is 1.45x as fast as single tokens for 18 tokens, 2.5x for 69 and about 8x for 289 (that last single-token time is an estimate); the short prompts below had little to share. The runtime now chooses by length ([how prompts are read](../features/prompt-blocks.md)); a long prompt on the 671B itself has not been measured (that model is no longer on the PC). History: The native-runtime thread saw batched prefill of the mapped 671B at 423 s to the first token vs 205 s token by token on 96 GB RAM (16B Lite in RAM: 2.7x faster); a profile is pending. Re-measured 2026-12-01 on the owner's PC (377.8 GB model, 96 GB RAM): batched 260 s and 346 s vs 176-197 s token by token; a 32-thread page-in prefetch made it worse (472 s) ([run](../../HistoryTest/runs/2026-12-01_144858Z_runtime-deepseek-671b_169dfa6/RUN.md), native-runtime thread). That thread's next change makes single-request prefill skip the batched pass when the model is larger than half of RAM (`NEXUS_BATCHED_FORWARD=1` overrides) and prefetch opt-in; multi-session serving still batches.
- [x] RCR-5 part 3: `nexus_adapter` on `/api/chat` and `/api/generate`, per-adapter MLA `kv_b_proj` merge cache.
- [x] RCR-6: session checkpoints (`checkpoint`, `rollback`, `fork`), bit-identical continuation on attention, MoE, Mamba and hybrid models.
- [x] RCR-8: early-exit self-speculation (`SpecOptions::early_exit`), greedy output identical on Qwen 2.5 0.5B, Gemma 2 2B, Granite 3 MoE; acceptance up to 0.87 at exit 22/24, but no speed gain on CPU yet.
- [x] RCR-14: served-path benchmark (1/4/8/12 sessions, injection and undo latency, KV fragmentation) and slice axis 1/2/4/8 with auto-tune, cloud and PC.
- [x] RCR-2 follow-up: Granite 3 MoE ran 1.9x faster on the 8-slice ring than on the batched whole pass; cause was serial expert work in the batched MoE pass. Experts now run on parallel threads: whole pass 15.7 to 28.7 tok/s, level with the ring, bit-identical.
- [x] RCR-8: checked whether reusing the draft's lower layers in verification (verify only layers exit..L) would pay off. Not on these models: drafts accept only at deep exits (0.87 at 22/24 on Qwen, about 0 at half depth), and a deep-exit draft costs nearly a full step. Cost per round with exit 22/24 and 2 drafts: about 2.75 token-passes of drafting plus a short batched verify, for about 2.6 tokens kept, so at best break-even on CPU. A gain needs models trained for early exit (LayerSkip-style) or a GPU where batched verification is nearly free; parked until then.
- [x] RCR-6: undo over HTTP (`/v1/nexus/sessions/{id}/undo`, `nexus_rollback` stream notice) and inside the batching scheduler (checkpoints per request, KV rows returned).
- [x] RCR-6: undo in the desktop app and the middleware proxy (mid-prompt injection thread, PR #435).
- [x] RCR-13 part 1: desktop **Runtime > Sessions** tab: live session lanes (running of `max_running`), peak, finished, preempted, refused, injections, KV page use and fragmentation, polled from `/api/ps` every 2 s; the scheduler now reports `running` / `max_running` and zeroes its live gauges when idle. Parser checked against a real reply captured from `nexus-runtime serve`.
- [x] RCR-13 part 2: session cap in the desktop. The desktop launched the runtime without batching, so chats never shared the model; `serve --max-sessions N` (1 to 64) now turns the scheduler on and Settings › Services › NEXUS runtime › **Chats served at once** writes it.
- [ ] RCR-13 part 3: slice count, ring mode and slice duty cycle in the desktop, once serving uses the ring (section 3a: it should not on one CPU). Windows click-through of the Sessions tab and setting.
- [x] RCR-15: formats side proven by `directly_loaded_models_slice_like_compiled_ones` (GGUF and safetensors loaded directly slice bit-identically); Neuro-Synaptic thread confirmed 2026-12-01 that `.nxn` columns name half-open `[layer_start, layer_end)` ranges like `LayerSlice`, and its NNS-5 predicted mode falls back to dense for states with an adapter.

### Decisions taken (owner prefers auto-decide; each can be changed)

1. Cube scheduling is **not connected to the server**: RCR-2's benchmark showed no gain on one computer, so there is
   no switch for it (`NEXUS_CUBE_SLICES` was planned and never built); batching stays as it is.
2. An injection during a chat is added as a **new user turn** in the model's chat template by default; raw token
   injection is an option for agents.
3. Width sub-models (RCR-9) are **drafts only**; no user-visible answer comes from a partial-width pass.
4. The spec's `WeightSliceDescriptor { tensor_ptr: *const u8 }` is implemented as **layer indexes into the
   verified mapping** (no raw pointers, no `unsafe`), which keeps the integrity check at load meaningful.

---

## 3a. First measurement (2026-11-30): the depth ring on one 4-core machine

Greedy decode tokens/s, Qwen 2.5 0.5B q8_0 `.nexus`, 16 tokens per session, cloud container with 4 vCPU,
`crates/nexus-runtime/examples/cube_bench.rs` via `benchmarks/cube_bench_matrix.sh`. All modes produced the same
token ids (same SHA-256 per session count). Run: [`2026-11-30_225412Z_runtime-cube_f12f56c`](../../HistoryTest/runs/2026-11-30_225412Z_runtime-cube_f12f56c/RUN.md).

| Sessions | Serial (each alone) | Whole batched pass (today) | Pipeline 2 slices, 2 thr/stage | Pipeline 4 slices, 2 thr/stage | Pipeline 4 slices, 1 thr/stage |
|---|---|---|---|---|---|
| 4 | 13.7 | **25.5** | 18.8 | 16.4 | 10.6 |
| 8 | 14.5 | **35.3** | 26.4 | 25.7 | 15.8 |
| 16 | 14.1 | **37.4** | 31.8 | 34.5 | 20.4 |

**Reading.** Sharing weight reads is what pays: batching 16 sessions is 2.6x serial. Cutting the model into slices
with one worker per slice comes close at 16 sessions (34.5 vs 37.4) but does not beat the batched pass on one
4-core socket, as section 1 predicted. **Decision:** serving keeps the batched pass; the cube scheduler is not
switched on in serving for speed. The ring's value on one machine is mutation windows (RCR-4), per-session
adapters (RCR-5) and models larger than RAM (RCR-7). Pipeline speed is re-measured on the owner's PC (more cores,
A:) and on multi-socket or GPU hardware under RCR-10.

### Re-measured on the owner's PC (2026-12-01, RCR-10)

AMD Ryzen 9 5900X (12 cores, 24 threads), 96 GiB RAM, Windows, model Llama 3.2 1B q8_0 `.nexus` on the A: drive,
16 tokens per session, 33 runs. All modes produced the same ids per session count. Run: [`2026-12-01_093359Z_runtime-cube_cb207cb`](../../HistoryTest/runs/2026-12-01_093359Z_runtime-cube_cb207cb/RUN.md).

| Sessions | Serial | Whole batched pass (8 thr) | Best pipeline (slices x thr/stage) |
|---|---|---|---|
| 4 | 9.95 | **25.74** | 24.84 (8 x 2) |
| 8 | 9.81 | **39.42** | 20.52 (4 x 2) |
| 16 | 8.08 | **30.15** | 26.68 (8 x 2) |
| 32 | 9.76 | **52.47** | 35.02 (4 x 2) |

At 32 sessions the whole pass with 12 threads gave 42.53, below 8 threads (memory bandwidth, not cores, is the
limit). **Reading:** with 3x the cores the batched pass still wins on one socket, so the decision above stands.
A pipeline gain is expected only where slices sit on separate memory (NUMA nodes, GPU, peers), which stays open
under RCR-10.

## 4. Per-architecture plan

Features: **Z** depth slices (RCR-1/2/7), **T** session ring (RCR-2), **M** mutation windows (RCR-4/6),
**A** per-session adapters (RCR-5), **W** width sub-models (RCR-9), **F** cube folding (RCR-8),
**H** hardware placement (RCR-10).

### 4.1 Summary matrix

| Architecture (native today) | Z | T | M | A | W | F | H | Verdict |
|---|---|---|---|---|---|---|---|---|
| Dense decoder (Llama, Qwen 2/2.5/3, Mistral, Granite 3, GLM-4, gpt-oss dense) | yes | yes | yes | yes | draft | yes | yes | **Primary target.** |
| Gemma 1-4 dense, Phi-3/4 (soft-cap, post-norms, sliding window) | yes | yes | yes | yes | draft | yes | yes | Same, after their batched path (RCR-3 / NRT-4). |
| Sparse MoE (Mixtral, Qwen3-MoE, gpt-oss, grown MoE) | yes | yes | yes | yes | experts | yes | yes | **High value**: experts are a natural width axis; sessions routed to one expert share its read. |
| DeepSeek V2/V3 MLA + MoE (Lite, 671B) | yes | yes | yes | yes | no | yes | yes | **Highest value for RCR-7**: tiny latent KV per session, model larger than RAM. |
| Mamba, Mamba-2 (SSM) | yes | yes | append | yes | no | yes | yes | Useful; injections can be undone with session checkpoints (RCR-6). |
| Hybrid attention + SSM (Jamba, Granite 4) | yes | yes | append | yes | no | yes | yes | As SSM. |
| Vision-language (Gemma 3 + SigLIP) | text part | yes | yes + images | yes | draft | yes | yes | Useful; vision encoder stays outside the ring. |
| Text embeddings (EmbeddingGemma, Qwen3-Embedding; BERT later) | big models only | batch | no | yes | no | no | yes | **Low**: no decode loop; plain batching is enough. |
| Rerank (cross-encoder, future) | big models only | batch | no | yes | no | no | yes | Low, as embeddings. |
| Diffusion text/image-to-image (SD-Turbo; SD 1.5, SDXL, FLUX later) | blocks | steps | step-boundary | yes | no | no | yes | **Useful** in its own form (RCR-11). |
| Whisper speech-to-text | decoder | yes | windows | yes | no | possible | yes | Useful (RCR-12). |
| MusicGen text-to-music | yes | yes | condition change | yes | no | possible | yes | Useful (RCR-12). |
| ViT / DistilBERT safety classifiers | no | batch | no | no | no | no | no | **Not useful**: one small forward pass. |
| Piper TTS, kNN-VC voice cloning | - | - | - | - | - | - | - | **Not applicable** while they are external processes (licence / Python by design). |
| Refused today: Qwen3.5 Gated DeltaNet, LFM2, Gemma 4 E-series / 26B MoE | yes | yes | append | yes | no | yes | yes | Inherit everything once `NRT-3` adds them to `forward_token_layers`. |

### 4.2 Dense decoder transformers

- **Useful because** decode is memory-bound: every token reads every weight. Several sessions per slice share
  that read; mutation windows give live steering; adapters give many specialised assistants on one base.
- **Formats:** `.nexus` v1 (compiled from GGUF, safetensors, Ollama store, LM Studio, PyTorch through the
  sandboxed converter), `.nxm` v2 with embedded weights, `.nxu` adapters, ternary `.nexus`.
- **What changes:** nothing in the files. The runtime cuts `manifest.layers` into ranges at load (RCR-1),
  schedules tiles (RCR-2), keeps an adapter per session (RCR-5).
- **Where:** `engine.rs` `forward_token_layers` / `forward_batch_layers` (done), `serving.rs` scheduler,
  `GenSession` (inject), `apply_adapter` / `linear_batch` (per-item adapter).

### 4.3 Gemma and Phi variants

- **Useful** as dense. Sliding-window layers make injection cheap (only the window matters).
- **Done (RCR-3 part 1, 2026-12-01):** the batched layers now run every per-family step of the token path
  (sandwich post-norms, GeGLU, attention and final soft-caps, sliding windows, embedding / residual / logit scales,
  Gemma 4 layer scale, K-as-V), so these models share weight reads in batched serving and cube tiles,
  bit-identical to `forward_token` (synthetic Gemma 2 and Granite fixtures plus real Gemma 2 2B).
- **Where:** `engine.rs` `forward_batch_layers`, `forward_batch_head` (add `logit_scale`, `final_softcap`).

### 4.4 Sparse MoE

- **Useful because** experts are a width axis that already exists: each session activates top-k experts, so
  grouping the tile by expert reads each active expert once for all sessions that chose it. For grown MoE and
  gpt-oss this is the main batched gain.
- **Formats:** `.nexus` v1 with `expert.N.*` roles; GGUF packed experts (`ffn_*_exps`) converted to per-expert
  tensors; MXFP4 (gpt-oss) dequantised.
- **Done (RCR-3 part 1, 2026-12-01):** `batch_moe_block` groups the batch by routed expert and reads each
  selected expert once for every item that chose it, then sums each item's experts in its own routing order
  (bit-identical to `run_sparse_moe_block`, counters included). With the NNS gate or adaptive expert count on, each
  item runs the token block. **Still open:** cutting big layers by expert groups in the slice plan.
- **Where:** `engine.rs` `run_sparse_moe_block`, `route_experts`; `nexus-ollama/src/big_model.rs` slice kinds.

### 4.5 DeepSeek V2 / V3 (MLA + MoE)

- **Useful because** the absorbed MLA cache is a small latent per token, so many sessions cost little KV, and
  the 671B model is far larger than RAM: RCR-7 reads each slice once per tick for every session instead of once
  per session.
- **Formats:** `.nexus` v1 (Lite, converted), linked GGUF shard sets inside `.nxm` v2.1 composites (671B,
  `A:\nexus-600b` on the PC), sliced loads.
- **What changes:** slice-swept serving (RCR-7); width slicing of absorbed MLA heads is not planned (the
  absorption mixes heads into the latent projection).
- **Where:** `engine.rs` `run_mla_attention_block`, `cube.rs`, `big_model.rs`, `memory_arbiter.rs`.

### 4.6 SSM (Mamba, Mamba-2) and hybrids (Jamba, Granite 4)

- **Useful:** constant-size state per session, so the ring scales to many sessions with almost no KV growth.
- **Limits:** the recurrent state cannot be "un-seen", so an injection is an append; undo needs a state snapshot
  (RCR-6, **done**: `GenSession::checkpoint` copies the small SSM state and shares KV pages). Width slicing
  changes the recurrence (no).
- **Where:** `engine.rs` `run_mamba_ssm_block`, `run_mamba2_block` (already reachable through
  `forward_token_layers`), `InferenceState::ssm_states` snapshots.

### 4.7 Vision-language (Gemma 3 now; Qwen-VL, Pixtral later)

- **Useful** for the text decoder exactly as dense. The SigLIP encoder runs once per picture and stays outside
  the ring (a cheap, one-off forward).
- **New capability:** a picture can be injected mid-conversation at a mutation window (its soft tokens enter as
  a delta prefill block with bidirectional attention inside the block).
- **What changes:** a layer-range form of `forward_embeddings_block` (RCR-3, **done**: `embeddings_block_layers`
  and `finish_embeddings_block`, bit-identical to the whole block, causal and bidirectional) and an image variant
  of `inject` (RCR-4).
- **Where:** `engine.rs` `forward_embeddings_block`, `GenSession::prefill` image spans, `vision_gemma3.rs`.

### 4.8 Embeddings and rerank

- **Low value:** no autoregressive loop, no long-lived sessions, nothing to steer mid-way. Throughput comes from
  batching many documents per pass, which a multi-item tile already gives. Z slices only matter for an encoder
  larger than RAM (rare).
- **Where:** `engine.rs` `embed_text` could take a batch of documents through `cube_begin` / `cube_advance`; no
  separate task unless a benchmark asks for it.

### 4.9 Diffusion (SD-Turbo now; SD 1.5, SDXL, FLUX with `NRT-7`)

- **Useful, in a different shape.** There is no KV cache; the "time" axis is the denoising step. Requests at the
  same step share one UNet / DiT pass (batch dimension), a prompt or guidance change can be applied between steps
  (the diffusion mutation window; prompt-switch schedules are a known technique), and style LoRAs per request are
  the most common diffusion workflow. FLUX-class DiTs larger than RAM can run block by block (Z slices).
- **Not useful:** cube folding (no token drafts) and width sub-models.
- **Formats:** diffusers folders (`unet/`, `vae/`, `text_encoder/` safetensors), single-file checkpoints,
  later `.nxm` diffusion components (`NRT-7`).
- **What changes / where:** `image_diffusion_candle.rs` denoise loop becomes a step scheduler over requests;
  candle's `UNet2DConditionModel::forward` is one call, so block-wise execution needs our own forward over its
  sub-modules (honest cost: a reimplementation of the UNet forward order).

### 4.10 Whisper and MusicGen

- **Whisper:** decoder sessions share the loaded model; each keeps its self-attention and cross-attention
  caches. Streaming audio adds a new window at a step boundary. Where: `speech_asr_candle.rs` `run`,
  `decode_window`.
- **MusicGen:** a decoder over EnCodec codebooks, so the ring, adapters and a text-condition change mid-piece
  apply directly. Where: `audio_musicgen_candle.rs` `step`.

### 4.11 Not useful or not applicable

- ViT and DistilBERT safety classifiers: one small forward pass per item; nothing to rotate.
- Piper TTS and kNN-VC voice cloning: separate processes by design; reconsider only if a native TTS lands.

---

## 5. Format matrix

| Format | Reaches the lattice how | What changes for the cube | Where |
|---|---|---|---|
| `.nexus` v1 | Directly: `NexusEngine` maps it; layers are `manifest.layers`. | Nothing in the file; slice plan at load. | `engine.rs`, `cube.rs` |
| `.nxm` v2 (embedded weights) | Through the embedded `.nexus`. | Nothing. | `nexus-ollama/src/universal.rs`, `engine.rs` `load_universal` |
| `.nxm` v2.1 composite, linked GGUF components | Through sliced loads (RCR-7). | Slice records may later carry a precomputed slice plan (optional metadata). | `nexus-ollama/src/big_model.rs`, `composite_v21.rs` |
| `.nxu` signed updates (LoRA) | Per-session adapter (RCR-5). | None; target names already checked by `nxu::is_allowed_target`. | `lora_overlay.rs`, `nxu.rs` |
| GGUF, safetensors, Ollama, LM Studio, PyTorch | Today by conversion to `.nexus`. Direct loading is the formats thread's work. | That engine must expose the same three entry points (`token_embedding`, layer range, head) so `cube.rs` works unchanged. | formats thread; `cube.rs` interface |
| Diffusers folders, Whisper / MusicGen folders (candle) | Through the candle wrappers. | Per-wrapper step scheduler (RCR-11 / RCR-12). | the candle wrapper files |
| `.nxn` (Neuro-Synaptic container) | Columns name `z_slice_range` / `x_slice_range`. | Those ranges are `LayerSlice` ranges (and later width ranges). | Neuro-Synaptic thread, section 7 |

## 6. What the lattice needs from the "Load other model formats natively" thread

1. Any engine that runs a GGUF or safetensors model in-process exposes: token embedding, "run layers `a..b` on a
   residual with this state", and "output norm + head". `cube.rs` only uses those three plus the layer count and
   per-layer byte sizes.
2. The desktop's runtime / format selector next to the middleware proxy option gets a "Rubik's Cube" section
   later (RCR-13): slice count, ring mode, session cap.

## 7. Dependencies of the Neuro-Synaptic plan on this one

| `.nxn` / NNSR piece | Needs |
|---|---|
| Cortical column `z_slice_range` | `LayerSlice` (RCR-1) |
| Column `x_slice_range` | width slicing (RCR-9) |
| Full-duplex voice + tool execution at interrupts | mutation windows (RCR-4) |
| Plasticity deltas per session | per-session adapters (RCR-5) |
| Thalamus routing to active slices | cube scheduler (RCR-2) |

## 8. Security (applies to every task)

- All slice coordinates, counts, positions and state indices are validated before any weight read; misuse fails
  closed (CWE-20, CWE-125, CWE-664; NIST SI-10). Done in RCR-1.
- Injection (RCR-4) is untrusted prompt text: same byte caps as prompts, chat-template rendering, the existing
  prompt-injection markings, rate limits per session; only the session's owner may inject (deny by default,
  NIST AC-3; token-protected route as other management routes).
- Per-session adapters (RCR-5) load only verified `.nxu` files (signature and base binding already in `nxu.rs`).
- Isolation between sessions: a session's KV pages and adapter are never visible to another session; shared
  prefix pages are read-only (copy on write, existing).
- Resource caps: tiles, slice counts, sessions and injection sizes are bounded (CWE-400, NIST SC-5).

## 9. Progress log

| Date | Task | Result | Evidence |
|---|---|---|---|
| 2026-11-30 | RCR-1 | Layer-range forward, slice plan and tiles; sliced and staggered sessions bit-identical to whole passes on dense, MoE, Mamba and hybrid fixtures; misuse refused. | `crates/nexus-runtime/tests/cube_slices.rs`; [`2026-11-30_223428Z_runtime-cube_088ac04`](../../HistoryTest/runs/2026-11-30_223428Z_runtime-cube_088ac04/RUN.md), [`2026-11-30_223505Z_runtime-cube_088ac04`](../../HistoryTest/runs/2026-11-30_223505Z_runtime-cube_088ac04/RUN.md) |
| 2026-11-30 | RCR-2 part 1 | `cube_sched.rs`: mode A ring (admit at cycle boundaries) and mode B work-stealing (reclaim on the next tick), caps per cube / queue / slice, yield and resume, report-before-next-tick rule. Driving 4 sessions of different lengths through sliced dense, MoE, Mamba and hybrid models gives greedy output identical to serial runs in both modes. | [`2026-11-30_224037Z_runtime-cube_e76d6c6`](../../HistoryTest/runs/2026-11-30_224037Z_runtime-cube_e76d6c6/RUN.md) (14 passed, 0 failed) |
| 2026-11-30 | RCR-2 benchmark | Real Qwen 2.5 0.5B: identical outputs in all modes; batched pass 37.4 tok/s at 16 sessions vs 34.5 best sliced pipeline vs 14.1 serial; no single-socket gain from the ring. | [`2026-11-30_225412Z_runtime-cube_f12f56c`](../../HistoryTest/runs/2026-11-30_225412Z_runtime-cube_f12f56c/RUN.md) |
| 2026-11-30 | RCR-4 part 1 | `GenSession::inject_tokens`, `inject_text`, `inject_user_turn`: injected context enters at the next step boundary as a delta prefill. Equal to a longer prompt on dense, Mamba and hybrid fixtures; sibling sessions unchanged; real Qwen 2.5 0.5B told to count to 40 stops at "1, 2, 3, 4," and answers "DONE" after an injected user turn; fake markers in content stay text. | [`2026-11-30_230537Z_runtime-cube_253d1b6`](../../HistoryTest/runs/2026-11-30_230537Z_runtime-cube_253d1b6/RUN.md) (823 passed, 0 failed) |
| 2026-11-30 | RCR-4 part 2 | Injection into requests served by the continuous-batching scheduler: per-request mailbox, injected tokens charged to the paged-KV budget, logged and replayed after recompute preemption. Output equals a serial session injecting at the same point, with 6 concurrent requests and preemption. | [`2026-11-30_232343Z_runtime-cube_8dfe8b8`](../../HistoryTest/runs/2026-11-30_232343Z_runtime-cube_8dfe8b8/RUN.md) (70 passed, 0 failed) |
| 2026-11-30 | RCR-4 part 3 | HTTP route `POST /v1/nexus/sessions/{id}/inject`: streamed chats opt in with `nexus_inject`, get a CSPRNG session id in the first frame, and list applied points in the final frame; `generate_chat_injectable` gives the same output with batching on or off. | [`2026-11-30_234000Z_runtime-cube_898c007`](../../HistoryTest/runs/2026-11-30_234000Z_runtime-cube_898c007/RUN.md) (905 passed, 0 failed) |
| 2026-12-01 | RCR-5 part 1 | Per-session LoRA adapters: `InferenceState::set_adapter`, `begin_session_with_adapter`, `submit_batched_with_adapter`. A session with its own adapter equals an engine with that adapter installed (dense and DeepSeek MLA); one batched pass serves mixed adapters; the batching scheduler serves them too. | [`2026-11-30_235636Z_runtime-cube_d816b3c`](../../HistoryTest/runs/2026-11-30_235636Z_runtime-cube_d816b3c/RUN.md) (914 passed, 0 failed) |
| 2026-12-01 | RCR-4 cancel | `RunningRequest::cancel`, `Canceller`, `GenSession::cancel`: the scheduler ends a cancelled request at its next step boundary (asked for by the omnimodal barge-in and mid-prompt injection threads). | [`2026-12-01_020223Z_runtime-cube_89b4a7b`](../../HistoryTest/runs/2026-12-01_020223Z_runtime-cube_89b4a7b/RUN.md) (831 passed, 0 failed) |
| 2026-12-01 | RCR-5 part 2, RCR-15 | Adapter library per model keyed by update digest, management routes `/v1/nexus/adapters/library`, `nexus_adapter` on `/v1/chat/completions` (equals the same update installed engine-wide; no leak into later requests). Directly loaded GGUF / safetensors models slice bit-identically; NNS confirmed the `.nxn` column range shape. | [`2026-12-01_094858Z_runtime-cube_bb23805`](../../HistoryTest/runs/2026-12-01_094858Z_runtime-cube_bb23805/RUN.md) (1010 passed, 0 failed); after rebase on MPI-4 [`2026-12-01_095357Z_runtime-cube_8cbbcb2`](../../HistoryTest/runs/2026-12-01_095357Z_runtime-cube_8cbbcb2/RUN.md) (1011 passed, 0 failed); PC benchmark [`2026-12-01_093359Z_runtime-cube_cb207cb`](../../HistoryTest/runs/2026-12-01_093359Z_runtime-cube_cb207cb/RUN.md) |
| 2026-12-01 | RCR-3 part 1 | Expert-major batched MoE; batched Gemma / Phi / Granite variants; activation gate honoured on batched prefill. Real Granite 3 MoE, Gemma 2 2B, Qwen 2.5 0.5B bit-identical; Granite 3 MoE 3.0x at 16 sessions (7.3 to 22.0 tok/s, 4 vCPU). | [`2026-12-01_101200Z_runtime-cube_de9d944`](../../HistoryTest/runs/2026-12-01_101200Z_runtime-cube_de9d944/RUN.md); full suite [`2026-12-01_101714Z_runtime-cube_de9d944`](../../HistoryTest/runs/2026-12-01_101714Z_runtime-cube_de9d944/RUN.md) (1017 passed, 0 failed) |
| 2026-12-01 | RCR-3 part 2 | `embeddings_block_layers` / `finish_embeddings_block`: an image's soft tokens run through layer slices, bit-identical to the whole block (causal and bidirectional, plain and Gemma 2 style), same state for the next token. | [`2026-12-01_102740Z_runtime-cube_3eebedb`](../../HistoryTest/runs/2026-12-01_102740Z_runtime-cube_3eebedb/RUN.md) (1028 passed, 0 failed) |
| 2026-12-01 | RCR-5 part 3 | `nexus_adapter` on `/api/chat` and `/api/generate` (streamed equals non-streamed, equals engine-wide install, no leak); DeepSeek MLA session adapters cache one merged `kv_b_proj` per digest, dropped with the adapter. | [`2026-12-01_104002Z_runtime-cube_480e787`](../../HistoryTest/runs/2026-12-01_104002Z_runtime-cube_480e787/RUN.md) (1035 passed, 0 failed) |
| 2026-12-01 | RCR-6 | `GenSession::checkpoint` / `rollback` / `fork`: rollback after an injection continues token-identically (dense, MoE, Mamba, hybrid; greedy and sampled; real Qwen 2.5 0.5B, Gemma 2 2B, Granite 3 MoE). | [`2026-12-01_105000Z_runtime-cube_95c6738`](../../HistoryTest/runs/2026-12-01_105000Z_runtime-cube_95c6738/RUN.md); full suite [`2026-12-01_105504Z_runtime-cube_95c6738`](../../HistoryTest/runs/2026-12-01_105504Z_runtime-cube_95c6738/RUN.md) (1043 passed, 0 failed) |
| 2026-12-01 | RCR-8 | Early-exit drafts (first N layers + shared head) verified by the full model: all 18 configurations on Qwen 2.5 0.5B, Gemma 2 2B and Granite 3 MoE give the same greedy text as plain decoding. Acceptance 0.87 / 0.57 / 0.42 at the deepest exit, ~0 at half depth. Slower than plain decoding on 4 vCPU in every case (best Qwen 10.56 vs 12.72 tok/s), so it stays off by default. | [`2026-12-01_111818Z_runtime-cube_93bb610`](../../HistoryTest/runs/2026-12-01_111818Z_runtime-cube_93bb610/RUN.md); full suite [`2026-12-01_111824Z_runtime-cube_93bb610`](../../HistoryTest/runs/2026-12-01_111824Z_runtime-cube_93bb610/RUN.md) (1051 passed, 0 failed); after rebase [`2026-12-01_144820Z_runtime-cube_82b4e9f`](../../HistoryTest/runs/2026-12-01_144820Z_runtime-cube_82b4e9f/RUN.md) (1056 passed, 0 failed) |
| 2026-12-01 | RCR-6 undo | `Injector::request_undo`, `POST /v1/nexus/sessions/{id}/undo`, `nexus_rollback` notice: after an undo the request continues exactly as if the injection was never sent (serial dense / Mamba / hybrid, batched with siblings, real Qwen 2.5 0.5B over HTTP). | [`2026-12-01_150652Z_runtime-cube_0c08649`](../../HistoryTest/runs/2026-12-01_150652Z_runtime-cube_0c08649/RUN.md); full suite [`2026-12-01_150652Z_runtime-cube_0c08649-2`](../../HistoryTest/runs/2026-12-01_150652Z_runtime-cube_0c08649-2/RUN.md) (1062 passed, 0 failed); after merging main [`2026-12-01_151246Z_runtime-cube_e7aacc0`](../../HistoryTest/runs/2026-12-01_151246Z_runtime-cube_e7aacc0/RUN.md) (1067 passed, 0 failed) |
| 2026-12-01 | RCR-14 | Benchmark matrix: served path (Qwen 2.5 0.5B cloud 15.3 to 25.7 tok/s; Llama 3.2 1B PC 10.5 to 37.0 tok/s at 1 to 12 sessions), injection within 1-2 ticks, undo within about 1 tick, KV fragmentation about 14 %; whole pass fastest for dense models, 8-slice ring 1.9x faster for Granite 3 MoE. PC run found a one-bit corruption in an old model file (refused by the integrity check). | cloud [`2026-12-01_153845Z_runtime-cube_a179ac3`](../../HistoryTest/runs/2026-12-01_153845Z_runtime-cube_a179ac3/RUN.md); PC [`2026-12-01_153100Z_runtime-cube_a179ac3`](../../HistoryTest/runs/2026-12-01_153100Z_runtime-cube_a179ac3/RUN.md) |
| 2026-12-01 | RCR-14 MoE | Batched MoE experts on parallel threads (`SerialMatvecGuard` keeps each expert's matvecs on its thread): Granite 3 MoE whole pass 15.7 to 28.7 tok/s at 8 sessions, bit-identical, level with the 8-slice ring. | [`2026-12-01_160040Z_runtime-cube_2d137b9`](../../HistoryTest/runs/2026-12-01_160040Z_runtime-cube_2d137b9/RUN.md); full suite [`2026-12-01_160041Z_runtime-cube_2d137b9`](../../HistoryTest/runs/2026-12-01_160041Z_runtime-cube_2d137b9/RUN.md) (1097 passed, 0 failed) |
| 2026-12-01 | RCR-13 part 1 | Desktop Runtime > Sessions tab (lanes, KV meter) on `/api/ps`; `running` / `max_running` gauges, zeroed when idle. Parser checked on a real reply (4 running, KV 20 of 4096 pages, then 0 when idle). | live [`2026-12-01_161637Z_runtime-cube_76f0b7d`](../../HistoryTest/runs/2026-12-01_161637Z_runtime-cube_76f0b7d/RUN.md); claude-ui [`2026-12-01_161614Z_claude-ui_76f0b7d`](../../HistoryTest/runs/2026-12-01_161614Z_claude-ui_76f0b7d/RUN.md) (224 passed); smoke [`2026-12-01_161645Z_claude-ui_76f0b7d`](../../HistoryTest/runs/2026-12-01_161645Z_claude-ui_76f0b7d/RUN.md) (225 passed); full suite [`2026-12-01_161610Z_runtime-cube_76f0b7d`](../../HistoryTest/runs/2026-12-01_161610Z_runtime-cube_76f0b7d/RUN.md) (1097 passed, 0 failed) |
| 2026-12-02 | RCR-13 part 2 | `serve --max-sessions N` turns batching on (range-checked, set once); desktop setting **Chats served at once** writes it. Live: 6 requests with `--max-sessions 4` and no `NEXUS_BATCHING` ran with peak 4 running, all 6 finished. | live [`2026-12-02_004849Z_runtime-cube_e087356`](../../HistoryTest/runs/2026-12-02_004849Z_runtime-cube_e087356/RUN.md); claude-ui [`2026-12-02_004901Z_claude-ui_e087356`](../../HistoryTest/runs/2026-12-02_004901Z_claude-ui_e087356/RUN.md) (225 passed); smoke [`2026-12-02_004912Z_claude-ui_e087356`](../../HistoryTest/runs/2026-12-02_004912Z_claude-ui_e087356/RUN.md) (225 passed); full suite [`2026-12-02_004844Z_runtime-cube_e087356`](../../HistoryTest/runs/2026-12-02_004844Z_runtime-cube_e087356/RUN.md) (1115 passed, 0 failed) |
| 2026-12-08 | RCR-4, RCR-7, RCR-11, RCR-12, RCR-13 | Review of the open rows from the cloud: RCR-4 templates closed by `MPI-1`; RCR-13 closed (ring serving was never adopted, so no ring settings); RCR-7 moved to the PC pass (needs a RAM cap and the 671B); RCR-11 and RCR-12 measured before building: shared diffusion pass 1.12x, batched Whisper about 1.13x, both bit-identical and parked under the owner's build-only-what-helps rule. RCR-9 / RCR-10 stay research (GPU / NUMA work is parked). | [run](../../HistoryTest/runs/2026-12-08_195207Z_runtime-rcr-bench_33249fe/RUN.md) |
