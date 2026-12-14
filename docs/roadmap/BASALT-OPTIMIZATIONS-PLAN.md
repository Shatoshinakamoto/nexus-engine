# Basalt optimizations plan (`BSL-*`)

- **Status:** plan only (2026-12-12). No runtime code changed yet. Implementation starts after the threads running on
  2026-12-12 finish, as the owner asked.
- **Upstream:** [jesdga95/basalt](https://github.com/jesdga95/basalt), MIT, pinned at commit
  `2b9ba7fdab2bb7a40b72f200caa8006355ed7b76` (2026-12-12T19:15:49Z). Pin record:
  [`third_party/basalt.UPSTREAM.json`](../../third_party/basalt.UPSTREAM.json). Upstream check:
  [`docs/commands/basalt-upstream.md`](../commands/basalt-upstream.md).
- **Owner rules that apply:**
  - Build only items whose measured benchmarks show a real improvement. List them first, test, then build.
  - LiveCodeBench-style testing ([`docs/qa/livecodebench-method.md`](../qa/livecodebench-method.md)) is the main
    model-test method.
  - New or unstable code goes in separate opt-in files.
  - GPU work follows [`docs/security/gpu-safety-rules.md`](../security/gpu-safety-rules.md).
  - Every borrowed idea or line of code is credited ([`CREDITS.md`](../../CREDITS.md), `NOTICE`, `CITATION.cff`,
    `references.bib`).

---

## 1. What Basalt is

Basalt is a local LLM inference engine by Jesús Gulfo and contributors. It is written in C++20 and CUDA, with a Python
server that speaks the OpenAI and Anthropic APIs. It targets NVIDIA Blackwell GPUs (sm_120 / sm_121). Its main idea
is running large mixture-of-experts (MoE) models on one consumer card: attention and the hottest experts stay in
VRAM, and the remaining experts are computed on the CPU from RAM or straight from the model file. On top of that it
adds speculative decoding (MTP, block drafters, suffix lookup), batched slots, and a conversation cache in RAM and on
disk.

The repository is about 1,400 source files and about 343,000 lines (C++/CUDA/Python, tests excluded), with about
6,400 commits since 2026-09-24. It changes daily, which is why section 6 sets up tracking.

NEXUS is a different shape: a Rust runtime, CPU first, with GPU work only through `wgpu` under `gpu_safety`. Most of
Basalt's CUDA kernels cannot be ported directly. Its **core** (`src/core`, `src/spec`, `src/kernels/cpu`,
`src/platform`) is mostly CPU and host code, though, and that is where most of the value for NEXUS is.

## 2. Licence and what reuse it allows

Checked at the pinned commit on 2026-12-12 (file hashes are in the pin record).

| Part of Basalt | Licence | What NEXUS may do | What NEXUS must do |
|---|---|---|---|
| Basalt itself (`LICENSE`, © 2026 Jesús Gulfo) | MIT | Copy, adapt, translate to Rust, relicense the combined work as MIT OR Apache-2.0 | Keep the copyright line and MIT text with any substantial portion (NOTICE + `third_party/licenses/basalt-MIT.txt`) |
| Code Basalt took from **Strata** (Niko1221, the project Basalt forks) | MIT | Same | Also keep Strata's copyright line |
| ggml / llama.cpp parts (`include/basalt/ggml/`, `src/kernels/cpu/ggml/`, `src/prefill/mmq/`, kernels adapted from it) | MIT | Same | ggml's notice, already in NEXUS's `NOTICE` |
| Files adapted from **Infernix**, **NInfer**, **ingine-batch** (for example `head_topk.cu`, `moe_fp4_gemm.cuh`, `nvfp4_grouped_mma.cuh`) | Apache-2.0 | Same, compatible with NEXUS's dual licence | Keep their copyright and NOTICE text, state changes (Apache-2.0 §4) |
| EXL3 / sushi format readers, Project Maya cache rows | MIT | Same | Their copyright lines |
| Model packs on Hugging Face, chat encodings, `stb_image.h`, `marked.js`, FFmpeg declarations | Various (model licences, MIT, public domain) | **Not taken.** Out of scope | n/a |

**Rule for every `BSL` item that ports code:** before copying, read the header of every source file involved. If it
says "Adapted from X", the X licence applies too and is added to `NOTICE` and `third_party/licenses/`. The full table
of Basalt's own third parties is its `THIRD_PARTY_LICENSES` (hash pinned). Ideas without code (most items below) are
credited in `CREDITS.md` §2 and need no licence text.

## 3. Starting point in NEXUS (what already exists)

| Area | NEXUS today | Measured facts we already have |
|---|---|---|
| Prompt-lookup drafting | `crates/nexus-runtime/src/speculative.rs` (`PromptLookupDrafter`: one 6-gram key, most recent earlier match, linear scan); `spec_adaptive.rs` (RTM-6, one acceptance rate, opt-in); `spec_auto_off.rs` (AR-10); `auto_plan.rs` (drafting only when eta >= 0.65) | PC 5900X lookup k4 never below 1.0x, up to 1.42x; cloud with drafting 0.94-0.97x (memory `runtime-methods`) |
| CPU thread pool | `spin_pool.rs` (LAT-5, spin then park), `matvec_pool.rs`, `cpu_topology.rs` (physical cores known) | Rayon dispatch was 47-97 us; spin pool 1.35-2.16x PC decode (LAT round 1) |
| CPU kernels | `crates/nexus-ternary-kernels/src/{fast_kernels,kquant,simd}.rs`, batched multi kernel (RTM-7) | Cloud decode is kernel-bound (eta about 0.21); PC is memory-bound (eta 0.71-0.75) |
| MoE experts | `engine.rs` `batch_moe_block`, DRV-5 hot expert RAM copies (`enable_hot_expert_cache`), NNS-9 elastic precision, `residency.rs` (RTM-9), `swarm_experts.rs` | No VRAM expert tier; no expert profile; no measured hit rates |
| Model file reads | `ordered_reader.rs` (`MADV_WILLNEED`), `direct_load.rs`, `native_io.rs` | 671B .nxm sliced loads work; native generation from 671B not yet |
| KV cache | `paged_kv.rs`, `kv_store.rs` (opt-in FP16 / int8 with centered keys), in-RAM prefix cache in `engine.rs` | No disk tier for conversations |
| Batching | `batch.rs` (CB-01), `batch_width.rs` | No batch-identity check tool |
| Quality and tests | `scripts/lcb/nexus_lcb.py` (pass@1, Wilson CI, paired bootstrap), `fidelity_gate.rs`, `qa_eval_gate.rs` | First LCB smoke: Qwen2.5-Coder-1.5B Q4_K_M 5/20 |

## 4. Techniques found, mapped to NEXUS code

Each row is a candidate only. **Kind:** *exact* = same greedy tokens as before; *lossy* = output may change and needs
a quality gate. **Where:** C = can be measured in the cloud; PC = needs the owner's Windows PC (Ryzen 9 5900X, SMT,
AVX2, NVMe on A:); GPU = GPU work, owner-approved only under `gpu_safety`.

### 4.1 Speculative decoding (core: `src/spec`)

| Id | Basalt technique (source at the pin) | NEXUS code it would change | Kind | Where | Why it may help |
|---|---|---|---|---|---|
| **BSL-1** | **Indexed suffix drafter**: every trigram and every 8-gram of the history maps to its 8 most recent end positions in two open-addressing hash tables that double as the history grows; a proposal checks both tables' candidates, extends each match backwards, and takes the longest (most recent on ties). Amortized O(1) appends, microsecond proposals. `include/basalt/spec/suffix_drafter.hpp`, `src/spec/suffix_drafter.cpp` | `speculative.rs` `PromptLookupDrafter` (new opt-in file `spec_suffix.rs`, chosen by `NEXUS_SPECULATIVE=suffix`) | exact | C, then PC | Longer and more matches than one fixed 6-gram; code edits and refactors (LiveCodeBench, the `nexus` CLI agent) quote their input a lot |
| **BSL-2** | **Cost-aware draft policy**: per round, maximize expected committed tokens per millisecond. Acceptance is learned per match-length bucket (4 buckets, decayed counts, prior from match length). Round cost is a fast scale times a slow per-window-size base, with unmeasured sizes inferred from measured ones. Drafting is used only when it beats plain decode by a margin (5 %). `timed = false` gives a deterministic, clock-free mode. `include/basalt/spec/draft_policy.hpp`, `controller.hpp` | `spec_adaptive.rs` (RTM-6 has a single acceptance rate), `spec_auto_off.rs`, `auto_plan.rs` | exact | C, then PC | Fixes the cloud case where drafting cost 3-6 %; the per-bucket model turns drafting off for short weak matches instead of for the whole session |
| **BSL-3** | **Chance-binned windows** for drafters that state each draft's chance (block drafters with a confidence head): pick the window after the drafts are known, from E(t) per millisecond. `draft_policy.hpp` (`kChanceBins = 9`) | `tree_spec.rs`, `speculative.rs` | exact | C | Only useful once NEXUS has such a drafter (BSL-4). Parked behind BSL-4 |
| **BSL-4** | **Native MTP / next-n drafter** (Qwen3.x, DeepSeek, GLM MTP layers are run as the drafter; per-position acceptance learned) | `engine.rs` (load the `nextn`/MTP tensors that `fit_facts.rs` now skips), `speculative.rs` | exact | C (small Qwen3 with MTP), PC | Self-drafting with no second model. Larger build; study item until BSL-1/2 results are in |

### 4.2 CPU execution (core: `src/kernels/cpu`, `src/core/spin_wait.hpp`, `src/platform`)

| Id | Basalt technique | NEXUS code | Kind | Where | Why it may help |
|---|---|---|---|---|---|
| **BSL-5** | **Epoch-tagged flat job batch**: `head` is one 64-bit word (epoch, jobs, index); a claim is a CAS that only works for the epoch the worker woke for, so a batch ends with its last job, not with its slowest worker returning to the park. **Spin, then yield** (`spin_wait.hpp`: pause first, then `yield` on every check) instead of spin, then park. `include/basalt/kernels/cpu/pool.hpp`, `src/kernels/cpu/pool.cpp` | `spin_pool.rs` | exact | C, then PC | A descheduled worker no longer holds up the token; yielding returns the core to the thread being woken |
| **BSL-6** | **One worker per physical core** (never two workers on SMT siblings; `--pool-affinity all/auto/p-cores`) and **cgroup CPU quota** as the thread cap (`cpu_quota.hpp`: v2 `cpu.max`, v1 CFS) | `cpu_topology.rs` (already knows physical cores), `matvec_pool.rs` thread count, `NEXUS_MATVEC_THREADS` | exact | PC (12 cores / 24 threads), C (container quota) | LAT round 1 found 12 threads slower than the default on the PC; sibling pairs halve bandwidth per worker. The quota stops oversubscription in containers (the cloud measured 0.4x at 8 threads on 4 vCPU) |
| **BSL-7** | **Multi-token row kernels**: one read of a weight row serves every token of a verify window or batch, and each token's result is bitwise the single-token kernel's. Float vector accumulator per row, reduced once at the end. AVX2 paths for NVFP4, MXFP4, IQ-quants, Q2 (VNNI/AVX-512 paths exist too, but the 5900X has neither). `src/kernels/cpu/{nvfp4,mxfp4,iq,q2}_avx2*.cpp`, `expert.hpp` | `nexus-ternary-kernels` `fast_kernels.rs` (batched multi kernel, RTM-7), `kquant.rs`; NFL K-quant kernels | exact | C, then PC | Makes speculative verify and batching cheaper on memory-bound machines. New formats (MXFP4 for gpt-oss, NVFP4) feed the native-format-loading plan |
| **BSL-8** | **Per-window time parts**: header-only timers split a decode window's host time into gpu_wait, cpu_offload, launch, and "side" work done outside any window. `include/basalt/core/window_clock.hpp` | `telemetry_bus.rs`, `latency_lab` example, `/api/ps` stats | n/a (measurement) | C | Tells every later item where the time went, so a speed claim has a cause |

### 4.3 MoE expert tiers and model-file I/O (core: `src/core/expert_*`, `file_reads`, `tier_policy`)

| Id | Basalt technique | NEXUS code | Kind | Where | Why it may help |
|---|---|---|---|---|---|
| **BSL-9** | **Expert tier policy**: a per-layer LRU of hot experts; an expert earns a faster tier after `kPromoteUses = 12` CPU uses, with counts halving every 128 tokens; adaptive rounds between windows swap the most-routed experts in for the least-routed ones (decay 0.85, 96 swaps a round). The policy is CUDA-free (`tier_policy.hpp`) and tested with synthetic id streams. | DRV-5 hot expert cache in `engine.rs` (`enable_hot_expert_cache`: copy on the n-th read, no decay), `residency.rs`, NNS-9 elastic precision | exact (placement only) | C (OLMoE / Qwen1.5-MoE), PC (Qwen3-30B-A3B, DeepSeek 671B slices) | Half-life counts follow topic changes; DRV-5 never forgets. Same tier logic later serves a GPU tier |
| **BSL-10** | **Expert profile**: (layer, expert) pairs ranked by routing frequency over a whole trace, saved in the model file's `profile` section (`--expert-profile-save`), used to fill the tier at start instead of "first experts routed" | `.nxm` metadata (new optional section), `fit_card.rs`, `nexus-fit` | exact | C, PC | Warm start: the first tokens find their experts resident |
| **BSL-11** | **Direct expert reads**: experts that live only in the file are read whole into RAM-tier places with unbuffered I/O (`O_DIRECT` / `FILE_FLAG_NO_BUFFERING`), aligned straight into the slot, misaligned through a staging buffer, off the compute thread, so the OS file cache does not compete with the tier. Windows: one `PrefetchVirtualMemory` call for all ranges in bounded batches. `file_reads.hpp`, `src/platform/direct_file.cpp`, `memory_advise.cpp` | `ordered_reader.rs`, `direct_load.rs`, `native_io.rs`, 600B sliced loads | exact | PC (NVMe A:, 671B) | No page-fault-at-a-time reads, no double caching of a 700 GB file |
| **BSL-12** | **MoE batch union cap**: R rows touch about `E (1 - (1 - k/E)^R)` distinct experts a layer, so batching spilled-MoE slots costs close to linear; cap slots by that curve | `batch_width.rs`, `batch.rs` | exact | C | Avoids batch sizes that are slower than running turns in sequence |
| **BSL-13** | **Lossy route tail skip** (opt-in in Basalt too): drop a routed expert only when it is not resident and every entry naming it ranks in its token's tail by router weight | `neuro_gate.rs` expert mass (NNS-SR-2) | lossy | C, PC | Saves file reads for 600B-class models. Needs the LCB + KLD gate; only switchable, never default |

### 4.4 KV cache and conversations (core: `src/core/conversation_*`, `kv_*`)

| Id | Basalt technique | NEXUS code | Kind | Where | Why it may help |
|---|---|---|---|---|---|
| **BSL-14** | **Conversation store on disk** under the RAM cache: a parked conversation is one file for its tokens and live state, plus shared content-addressed files, one per block of K/V cells and one per checkpoint, each named by its token prefix and bytes. A later turn writes only its new blocks. Every name binds the model file and every setting that changes the bytes. Reads fail closed (header, section table and every 1 MiB of payload hashed). LRU byte budget, always leaves 4 GiB free. Restore by longest stored prefix, also after a restart. `conversation_store.hpp`, `conversation_cache.hpp`, `docs/running.md` | `engine.rs` prefix cache, `paged_kv.rs`, `kv_store.rs`, `serving.rs` (new opt-in file `kv_disk_store.rs`) | exact | C, PC | Agent sessions (`nexus` CLI, Develop tab) resend long prefixes; time to first token drops to a file read |
| **BSL-15** | **Page-locked parked conversations**: K/V parked in RAM is locked (`mlock` / `VirtualLock`) while parked, so the OS does not page it out first | `engine.rs` prefix cache, `xiv_pin_os.rs` (mlock already wrapped) | exact | PC | Removes the burst of major faults on a conversation switch |
| **BSL-16** | **K8V5 KV format**: keys as Q8_0, values as Q5_1, on Hadamard-rotated channels. `include/basalt/kernels/kv_k8v5.cuh` | `kv_store.rs` (`NEXUS_KV_DTYPE`, today f32 / fp16 / int8) | lossy | C | About 1.7x smaller than int8 V; long-context decode is KV-read bound |
| **BSL-17** | **Media checkpoint**: also checkpoint right before a prompt's last image block, so a changed question reuses the projected image rows | `vision*.rs`, prefix cache | exact | C | Saves an image encode on follow-up questions |

### 4.5 LM head and sampling

| Id | Basalt technique | NEXUS code | Kind | Where | Why it may help |
|---|---|---|---|---|---|
| **BSL-18** | **Screened head argmax**: a 2-bit copy of every head row scores all rows cheaply; only rows near the best are rescored exactly. In Basalt it is a draft head. Note: upstream reverted its proxy head for DeepSeek's verifier in 0.7.3 (it cost 6-8 % decode). NEXUS variant to test: keep it **exact** by rescoring every row whose proxy score plus a computed error bound can reach the best exact score. `q80_screen.hpp`, `head_proxy.cuh` | `engine.rs` LM head (`lm_head_rows`, `linear`), `sampler.rs` (greedy path) | exact (bound version) | C | The head is a large share of small-model decode (Qwen2.5-0.5B: about 136M of 494M weights). Bound check makes it safe |

### 4.6 Method and test practice

| Id | Basalt technique | NEXUS code | Kind | Where | Why it may help |
|---|---|---|---|---|---|
| **BSL-0** | (enabler, NEXUS-own) **LCB speed mode**: `nexus_lcb.py gen` also records completion tokens, wall time and tokens/s per sample, and `compare` adds a greedy token-identity check between two runs | `scripts/lcb/nexus_lcb.py` | n/a | C | Every exact item needs "same tokens, faster" measured on the main test set |
| **BSL-19** | **Row invariance and batch identity**: a row's bits never depend on how many rows share its call; tools check each session alone vs batched in order, reversed and in pairs, bitwise (`docs/architecture/batching.md`, `tools/batch_identity.py`, `greedy_identity.py`) | `batch.rs` tests, new `tests/batch_identity.rs` | n/a | C | Lets BSL-5/7/12 claim "exact" with proof |
| **BSL-20** | **Quality suite** for lossy items: mean KLD, top-1 agreement and PPL ratio against a stored reference, assistant rows only, bootstrap by whole conversation, paired A/B (`docs/precision/quality-suite.md`) | `fidelity_gate.rs`, `qa_eval_gate.rs`, LCB `compare` | n/a | C | Second gate next to LCB pass@1 for BSL-13/16 |
| **BSL-21** | **AVX-VNNI integer dot products** (upstream `1a6de9db`, 2026-12-13 UTC, after the pin): `vpdpbusd` / `vpdpwssd` replace `vpmaddubsw` + `vpmaddwd` + `vpaddd` in the EXL3 CPU rows, bit-exact because the sums provably never saturate. `src/kernels/cpu/exl3_avx2_rows.inc`, `exl3_avx2_vnni.cpp` (MIT, no Apache header) | `nexus-ternary-kernels` integer matvec (Q8_0 / K-quant / ternary), runtime-detected | exact (needs the same no-saturation proof per kernel) | C | Added 2026-12-13 from the upstream check. Cloud Xeon has AVX-VNNI; the owner's 5900X (Zen 3) does not, so the gain would be cloud and newer CPUs only. Study, not built |

### 4.7 Studied and not planned (for now)

- **CUDA kernels** (NVFP4 / MXFP8 grouped expert GEMM, tensor-core attention, CUDA graphs, PDL, persistent kernels,
  fused head top-k): NEXUS uses `wgpu`, and multi-device GPU work (MDC-5..19) is parked. Ideas are recorded for a later
  GPU expert tier (BSL-9 reuses the same policy), only with the owner's yes and under `gpu_safety`.
- **Elastic KV reservoir, VRAM lending, peer-card expert copies, layer split pipelines:** GPU memory management;
  revisit with the GPU tier.
- **SSD-streamed n-gram embedding table** (`ple_reader.hpp`, model-specific), **STQ-Trellis / EXL3 formats**
  (belong to the native-format-loading plan, not to speed), **`.basalt` pack format, Python server, web console,
  vision encoder:** not taken.

## 5. Benchmark-gated rollout

### 5.1 Gates

Every item starts as an **opt-in lab** (an `examples/bsl_*.rs` harness or an opt-in file behind a `NEXUS_BSL_*`
variable, default off). It becomes default only when its gate passes and the result is archived in `HistoryTest/`.

| Kind | Gate to ship (all required) |
|---|---|
| exact | 1. **Same greedy tokens** as main on the LCB standard set (v6, 100 problems, seed 0), checked with BSL-0. 2. **Faster:** median of 3 reps at least **+5 % decode tokens/s** (or -5 % TTFT for BSL-14/15/17), on the cloud box **and** on the PC; the cloud alone is not enough because single cloud runs vary about 25 %. 3. **No loss elsewhere:** no other bench in `latency_lab` / `nexus-fit --bench` slower by more than 2 %. |
| lossy | Exact gates 2 and 3, plus: 4. LCB pass@1 paired delta (bootstrap 95 % interval) not below zero by more than 1 point, and 5. BSL-20 mean KLD under the threshold set at the item's start. Lossy items never become defaults; they stay switchable. |
| measurement / tests | Merged when their own tests pass; they change no output. |

A failed item is recorded as "measured, no gain" in this file with its run folder, and its lab code stays opt-in or is
removed. That follows the owner's 2026-12-06 rule and the latency thread's practice.

### 5.2 Order

| Wave | Items | Why first | Needs |
|---|---|---|---|
| 0 | BSL-0, BSL-8, BSL-19 | The measuring tools every other wave uses | Cloud |
| 1 | BSL-1, BSL-2, BSL-18, BSL-5 | Exact, CPU only, cloud-measurable, small code, aimed at decode tokens/s | Cloud, then one PC slot |
| 2 | BSL-6, BSL-7 | Need the PC's SMT and memory-bound behaviour to show | PC slot |
| 3 | BSL-9, BSL-10, BSL-11, BSL-12 | MoE and big-model work; depends on small MoE test models and the A: drive | Cloud (small MoE), PC (A:) |
| 4 | BSL-14, BSL-15, BSL-17 | Conversation reuse; larger code with integrity and disk rules | Cloud, PC |
| 5 | BSL-4, BSL-3, BSL-13, BSL-16 | Larger builds or lossy items | Cloud, PC |

### 5.3 Test models and runs

- Cloud: SmolLM2, Qwen2.5-0.5B/1.5B, Qwen2.5-Coder-1.5B Q4_K_M (the LCB smoke baseline), and for MoE a small model such
  as OLMoE-1B-7B (models from `scripts/real/fetch_models.py`, pinned by revision and SHA-256).
- PC: the same, plus Qwen3-30B-A3B and the 671B DeepSeek slices on A:, following the PC recipe in memory
  `runtime-methods` (worktree on A:, never touch `D:\Github\nexus-engine`).
- Every run is archived with `scripts/history_test.py` (`--kind bench` or `eval`) and linked from this file.

### 5.4 PC checks (for the PC queue)

| Id | Check |
|---|---|
| BSL-PC-1 | Wave 1 items: LCB standard set tokens/s and token identity, 3 reps, against main. Also (BSL-OSUB): `NEXUS_POOL_YIELD` `all` vs `0` on the 5900X idle, with two runtimes at once, and beside a cargo build |
| BSL-PC-2 | BSL-6 affinity modes (all / one per physical core) and BSL-7 multi-token kernels, `latency_lab` + LCB |
| BSL-PC-3 | BSL-9/10/11 on Qwen3-30B-A3B and the 671B slices on A: (drive safeguards DRV-* apply) |
| BSL-PC-4 | BSL-14/15 conversation store: TTFT on a multi-turn agent trace, disk budget and 4 GiB floor honoured |
| BSL-PC-5 | BSL-4: Qwen3.5 (0.8B and 9B/27B if on A:) on the 5900X, LCB standard set, 3 reps: base vs `NEXUS_SPECULATIVE=mtp` (k 1/2/3, with and without `NEXUS_MTP_VOCAB=32768`) vs suffix + bucket + `NEXUS_SPEC_RECURRENT=1`; same tokens and tok/s. Also `bsl4_verify_cost` (is a 2-token verify near 1x one token there?) and the 709-token prefill A/B (`NEXUS_BATCHED_FORWARD=0/1`). BSL-3 (added 2026-12-13): the same matrix with `NEXUS_SPEC_POLICY=chance` at `NEXUS_SPEC_DRAFT` 3 and 6 (does the policy draft longer windows where verify is cheap, and beat the best fixed k?) |
| BSL-PC-6 | BSL-16: `NEXUS_KV_DTYPE` f32 vs int8c vs k8v5 on the 5900X, Qwen2.5-Coder-1.5B Q8_0 and one 7B, LCB standard set: pass@1 (paired `compare`), tok/s (`speed`), plus `examples/bsl16_kv_fidelity` at 4K prefix (long contexts are where KV size and read speed matter) |
| BSL-PC-7 | BSL-13: a MoE larger than free RAM on the 5900X (Qwen3-30B-A3B with a memory limit, or the 671B DeepSeek slices on A:): `NEXUS_ROUTE_TAIL_SKIP` off / `on` / R = k/2 with `NEXUS_EXPERT_TIER=1 NEXUS_ROUTE_TAIL_RESIDENCY=tier` (Windows): tok/s, `route_tail` counters, LCB smoke paired `compare` against off |

## 6. Upstream tracking

- **Pin record:** [`third_party/basalt.UPSTREAM.json`](../../third_party/basalt.UPSTREAM.json): pinned commit, its
  date, the SHA-256 of `LICENSE` and `THIRD_PARTY_LICENSES`, the upstream paths each `BSL` item watches, and a `taken`
  list (empty until code or a design is ported; each entry then names the item, the upstream files and commit, the
  NEXUS files and the licence).
- **Check for new improvements:** `python3 scripts/upstream/basalt_upstream.py status` compares the pin with upstream
  `main`, and for each `BSL` item lists the upstream commits since the pin that touched its watched paths. It also lists
  new release notes (`docs/changelog/*.md`) and fails if `LICENSE` or `THIRD_PARTY_LICENSES` changed, so a licence
  change is never missed. It changes no files.
- **After review:** `python3 scripts/upstream/basalt_upstream.py pin --commit <sha>` moves the pin and records the
  date. Then update this plan (new rows or new ideas for existing rows), `CREDITS.md` if something new is taken, and
  the project memory note `basalt-upstream`.
- **When:** at the start of each wave, and before porting any code (port from the newest reviewed commit).

## 7. Security notes for the build phase

- Ported code is reimplemented in safe Rust where possible; any `unsafe` (SIMD intrinsics, `mlock`, unbuffered I/O)
  gets a `SECURITY:` comment and bounds checks (CWE-119, CWE-787).
- BSL-14 reads files the engine wrote earlier but that could be altered on disk: treat them as untrusted (CWE-502,
  CWE-345). Hash every section, bind names to the model and settings, cap sizes and counts (CWE-400), refuse links
  (CWE-59), keep the store inside the model's cache folder (CWE-22), and never store prompts in clear in file names.
- BSL-1 hash tables grow with the history: cap their bytes per token and in total (CWE-400).
- BSL-11 unbuffered I/O needs aligned buffers; misaligned reads go through a staging buffer, never an unchecked
  pointer cast.
- BSL-13 and BSL-16 change output, so they stay switchable and never on by default.
- The upstream check runs `git` as an argument vector (no shell, CWE-78), with a constant URL, TLS verification on, and
  no credentials (`GIT_TERMINAL_PROMPT=0`).

## 8. Credits

Basalt is credited in [`CREDITS.md`](../../CREDITS.md) §2 ("Basalt (study and planned port, 2026-12-12)"),
`CITATION.cff` and `docs/references/references.bib` (`gulfo2026basalt`). Since the first designs landed (2026-12-13,
BSL-1/2/5) Basalt's MIT text is in `third_party/licenses/basalt-MIT.txt`, `NOTICE` names the NEXUS files, each file has
an `Attribution:` header line, and the pin's `taken` list records item, upstream files and commit. Any Apache-2.0
notice an upstream file header requires is added with the item that uses that file (none so far: the three files used
are Basalt's own MIT code).

## 9. Build status

Updated 2026-12-13 (owner: "Start building the plan and implementing"). Upstream re-checked first: 33 commits past the
pin, none touch a wave 0/1 path (BSL-4 and BSL-14/15 only), so the pin stays at `2b9ba7f` for wave 1.

Cloud matrix: Qwen2.5-Coder-1.5B-Instruct Q8_0, native `nexus-runtime serve`, LCB v6 smoke set first 8 problems,
temperature 0, 768 tokens, fresh server per config, 3 reps (order base, lookup, suffix, suffix+policy, epoch in each
rep). Archive: [`HistoryTest/runs/2026-12-13_113736Z_basalt-wave1_d7ea98d`](../../HistoryTest/runs/2026-12-13_113736Z_basalt-wave1_d7ea98d/RUN.md). Ratios are total completion
tokens per wall second (prefill included), B over A, per rep; "vs lookup" compares with the existing prompt-lookup
drafter in the same rep, which removes most of the base run's first-in-rep slowness.

| Item | Status | Same tokens | vs base, reps 1/2/3 (median) | vs lookup, reps 1/2/3 | Next |
|---|---|---|---|---|---|
| BSL-0 | **done** (`nexus_lcb.py speed`, 1 new test, 26/26) | n/a | n/a | n/a | none |
| BSL-1 | **built, opt-in** (`NEXUS_SPECULATIVE=suffix`, `spec_suffix.rs`, 10 unit tests) | 24/24 | 1.049 / 1.025 / 1.107 (1.049) | 1.000 / 1.006 / 1.000 | Same as prompt lookup on this set; BSL-PC-1 |
| BSL-2 | **built, opt-in** (`NEXUS_SPEC_POLICY=bucket`) | 24/24 | 1.108 / 1.085 / 1.300 (**1.108**) | **1.057 / 1.065 / 1.175** | Passes the cloud +5 % bar on the smoke subset; needs the LCB standard set and BSL-PC-1 before it can be a default |
| BSL-5 | **built, opt-in** (`NEXUS_MATVEC_POOL=epoch`, `spin_pool_epoch.rs`, 3 unit tests) | 24/24 | 1.048 / 0.986 / 1.107 (1.048) | 0.999 / 0.968 / 1.000 | No measured gain on the idle 4-vCPU box (expected: the gain is from descheduled workers). Kept as a switch; BSL-PC-1 on the 5900X |
| BSL-18 | **studied, exact form: measured, no gain** | n/a | n/a | n/a | Qwen2.5-0.5B Q8_0 head, 256 greedy steps on 4 LCB prompts: the Cauchy-Schwarz bound (row and block level) never rules out a row (151,936 of 151,936 kept). Lossy top-K rescore: top-16 finds the argmax in 248/256 steps, top-64 in 256/256. New lossy candidate **BSL-18b** (switch only, never default; needs LCB delta + KLD). Study tool `crates/nexus-runtime/examples/bsl18_logit_dump.rs` |
| BSL-8 | **done, opt-in** (`NEXUS_STEP_CLOCK=1`, `step_clock.rs`, parts in `/api/ps`) | n/a | n/a | n/a | Qwen2.5-Coder-1.5B Q8_0, 4 LCB problems: matvec 80.5 %, head 12.9 %, attention 3.2 %, other 3.2 %, sample 0.2 %, 113 ms/step. The head's 13 % backs BSL-18b as the next lossy candidate |
| BSL-19 | **done**, archive `HistoryTest/runs/2026-12-13_121307Z_basalt-wave0_20130a9` (`tests/bsl19_batch_identity.rs`, `scripts/research/bsl19_serve_identity.py`) | yes | n/a | n/a | SmolLM2-135M Q8, Qwen2.5-0.5B Q8 and Q4_K_M, Qwen2.5-Coder-1.5B Q8 + synthetic dense, MoE, Gemma 2, Qwen3-MoE: every logit row bit-identical alone, in order, reversed and in pairs, with the spin and the epoch pool. Served: 8/8 replies identical one at a time vs 8 at once (both orders), `NEXUS_BATCHING=1`, peak 8 running |
| BSL-OSUB | **done, default**, archive `HistoryTest/runs/2026-12-13_132703Z_runtime-pool-osub_ba50ab8` (coordinator finding 2026-12-13: a 100-question chat eval crawled for over an hour while the CPU was shared; `rayon` finished normally, run `2026-12-13_100600Z_runtime_83884e5`). The default spin pool's waits now spin 50 µs, then yield (`NEXUS_POOL_YIELD=all`, BSL-5's wait, ported to `spin_pool.rs`) | yes (scheduling only) | idle 29.3 vs 29.2 tok/s (no change) | n/a | Two runtimes on 4 vCPU: pure spin 19 tok/s total, rayon 27-32, yield 37, epoch 32. Beside 4 busy loops: pure spin 11-13, yield 7, rayon 5 (the busy programs get that CPU: a usage gain, a speed loss for NEXUS). `NEXUS_POOL_YIELD=0` keeps the old pure spin. PC check added to BSL-PC-1 |
| BSL-6 | **built, opt-in** (`NEXUS_POOL_AFFINITY=physical`, `pool_affinity.rs`, 2 unit tests; Windows part compile- and clippy-checked for `x86_64-pc-windows-gnu`). CPU-quota half needs no code: `std::thread::available_parallelism` (the default thread count) already honours cgroup v1/v2 quotas | yes (placement only) | cloud 27.6 / 27.6 vs 30.0 / 26.2 tok/s unpinned (noise; the cloud box has no SMT) | n/a | Workers verified pinned to CPUs 1, 2, 3. Gain expected only on SMT machines: BSL-PC-2 on the 5900X (`NEXUS_MATVEC_THREADS` 8 / 12 / `topology`, affinity on and off) |
| BSL-7 | archive `HistoryTest/runs/2026-12-13_141953Z_basalt-wave2_b1dc3c7`; **built, on inside the opt-in native K-quant path** (`NEXUS_KQUANT_NATIVE=1`; `NEXUS_KQUANT_MULTI=0` for A/B): AVX2 multi-input Q4_K and Q6_K row kernels in `nexus-ternary-kernels/src/kquant.rs` (`try_matvec_k_multi`), used by `matvec_tensor_batch`. Q8_0 and Q4_0 already had this (RTM-7, NRT-4). MXFP4/NVFP4/IQ/Q2 kernels need those formats in NEXUS first | yes: unit test bit-identical for 2..8 inputs; Qwen2.5-Coder-1.5B Q4_K_M served replies identical on/off; batch identity test on Q4_K_M | kernel (4864 x 1024, 1 thread): Q4_K 1.35x / 1.86x / 2.02x, Q6_K 1.54x / 1.86x / 2.19x for 2 / 4 / 8 inputs. Prompt of 914 tokens: 36.5 / 36.8 / 43.8 s vs 46.0 / 55.1 / 59.4 s (median 1.50x) | n/a | Decode with drafting: 62-68 s vs 67-81 s for 160 tokens (noise too high to call). The native K path itself is slower than the default Q8_0 transcode on 4 vCPU (prompt 26.5 s), so the gain matters where RAM is short (native Q4_K is about half the bytes). BSL-PC-2 on the PC |
| BSL-9 | archive `HistoryTest/runs/2026-12-13_145732Z_basalt-wave3_81a0c1a`; **built, opt-in** (`NEXUS_EXPERT_TIER=1`, [feature page](../features/expert-tier.md)): `expert_tier.rs` decaying per-layer tier (promote after N uses, counts halve every H routing steps, victim = fewest lookups then oldest, never busy), pages outside it handed back (file-backed only). NEXUS defaults promote 1 / half-life 32 (Basalt 12 / 128) from the replay | yes: 80 tokens identical with tier + profile + releases on (Granite 4 Tiny); 7 unit tests | trace replay (`examples/bsl9_tier_replay.rs`, 8 prompts): vs DRV-5 +30 to +36 points hit rate; vs LRU +1.3 to +2.7 on one 950-token answer, -1 to -4.5 over four short answers. Wall time in a 2,500 MB cgroup: on/off within noise (3.47-4.10 tok/s), major faults within 6 % | n/a | No cloud speed gain: on Linux `MADV_DONTNEED` only unmaps, the page cache keeps its own LRU. Kept as switch (owner rule); BSL-PC-3 on the PC (Windows `VirtualUnlock`, model larger than RAM) |
| BSL-10 | same run; **built, opt-in**: `NEXUS_EXPERT_TRACE` (routing trace) + `scripts/research/bsl10_profile.py` ([command page](../commands/bsl10-profile.md)) + `NEXUS_EXPERT_PROFILE` seeding the tier at load. Profile is a separate JSON file, not a new `.nxm` section (no format change) | yes (same check) | held-out profile: +0.0 to +0.3 points at NEXUS defaults, +5 to +8 at Basalt values | n/a | Warm start matters most when admission is slow; with promote 1 the tier fills on its own within a few tokens |
| BSL-12 | same run; **built as estimator**: `batch_width::moe_union_experts` and `moe_spilled_batch_cap` (pure, unit-tested). Not wired into the batching scheduler | n/a (no runtime change) | real unions 5-10 % below the formula (Granite, R = 8: 31.2 vs 34.9), so the formula is an upper bound. Cap at 3 % gain per row: Granite 26, DeepSeek (256 experts, top-8) 1 | n/a | Wiring needs a spilled MoE served with batching (PC, BSL-PC-3) |
| BSL-14 | archive `HistoryTest/runs/2026-12-13_155225Z_basalt-wave4_b00a920`; **built inside the existing NXDB-32 prefix disk store** (`prefix_disk.rs`, opt-in `NEXUS_PREFIX_DISK_DIR`; [feature page](../features/prefix-disk-cache.md)), which already gave restore-by-longest-prefix after a restart, SHA-256 checks and an LRU byte cap. Added: **14a** free-space floor `NEXUS_PREFIX_DISK_FLOOR_MIB` (default 4 GiB, as Basalt); **14b** chained files (`nxkv-prefix-v2-chain`): a later turn writes only its new rows, chain loads check every file, leaf-only eviction, cascade on reject (`NEXUS_PREFIX_DISK_CHAIN=0` for whole files). Not taken: per-block files, per-1 MiB hashing, parked SSM/live state | yes: same reply after a restart served from a chained 1,376-token prefix; 7 unit + 3 integration tests | 8-turn chat (Qwen2.5-0.5B Q8_0): bytes written 194.7 MB -> 33.9 MB (-83 %); restart first token median 1.43 s chained vs 1.26 s whole (3 restarts each, ranges overlap) | n/a | Usage win (drive writes, store capacity) at a small load-time cost. TTFT gate vs cold prefill is NXDB-32's; BSL-PC-4 on the PC |
| BSL-4 | archives `HistoryTest/runs/2026-12-13_162102Z_basalt-wave5_1ad973d` and `HistoryTest/runs/2026-12-13_180115Z_basalt-wave5_8996655`; [feature page](../features/mtp-drafter.md). **Step 1 built, on (exact):** batched Gated DeltaNet + Qwen3.5 gated attention on the batched pass. **Step 2a built, opt-in** (`NEXUS_SPEC_RECURRENT=1`): per-position recurrent snapshots let drafters run on Qwen3.5. **Step 2b built, opt-in** (`NEXUS_SPECULATIVE=mtp`): the GGUF `nextn` block kept as `mtp.*`, run as drafter with its own KV history; `NEXUS_MTP_VOCAB` draft vocabulary | yes: bit-identical logits (chain vs token path, 4 batch arrangements); LCB 8/8 identical (lookup, suffix); MTP same 400 ids for k 1/2/3 | prefill 709 tokens 30.7 -> 11.2 s (2.74x). Decode in the cloud: MTP 0.76-0.85x (k=1 accepts 91 %, k=2 80 %), lookup 0.69x, suffix + bucket 1.07x | n/a | Cloud box is kernel-bound: a 2-token verify costs 1.8-2.2x one token (also on Qwen2.5-0.5B), so no drafter can win there. Kept as switches (owner rule); BSL-PC-5. Follow-ups: batched MTP history, `qwen35moe` MTP block, chunked recurrence |
| BSL-16 | archive `HistoryTest/runs/2026-12-13_201735Z_basalt-wave5_5d59a55`; **built, opt-in, lossy** (`NEXUS_KV_DTYPE=k8v5`, [feature page](../features/kv-store.md)): Hadamard-rotated heads, keys Q8_0 and values Q5_1 with f16 scales (24 % of f32 KV), keys centred like int8c (Basalt rotates raw keys; on Qwen2.5 that was worse than int8c: KL 0.011 vs 0.003). Decode reads in the rotated space (query and output turned once per head) | no (lossy): LCB smoke 20 same pass@1 30 % on the same 6 problems, 17/20 completions identical | 0.97x of f32 (CI 0.92-1.02); first row-by-row build 0.75x | n/a | Fidelity vs f32 (1,024 + 128 tokens): Qwen2.5-0.5B KL 0.0015 (int8c 0.0031), Coder-1.5B 0.00039 (int8c 0.00013). Never default; long-context check BSL-PC-6 |
| BSL-13 | archive `HistoryTest/runs/2026-12-13_212103Z_basalt-wave5_410fced`; **built, opt-in, lossy** (`NEXUS_ROUTE_TAIL_SKIP=on|R`, `NEXUS_ROUTE_TAIL_RESIDENCY=os|tier|none`, `route_tail.rs`, [feature page](../features/route-tail-skip.md)): single-token decode steps only; residency by `mincore` (Unix) or BSL-9 tier (Windows) | no (lossy). Worst case (`none`), Granite 4.0 H Tiny k=6: LCB smoke 8 pass@1 62.5 -> 50.0 % (`on` and R=4); KL 0.016 (`on`), 0.049 (R=4), 0.130 (R=3) | memory cap 2.5 GB, `os`: `on` +5 % (3.2 % entries dropped), R=3 +9-10 % (9.4 %), single runs | n/a | Small experts on this model; the real target is 600B-class MoE from disk: PC check BSL-PC-7. Never default |
| BSL-15 | not built: parked K/V lives in the RAM prefix cache; locking it (`mlock` / `VirtualLock`) only matters under paging, which the cloud box cannot show (no swap). PC only (BSL-PC-4) | - | - | - | - |
| BSL-3 | archive `HistoryTest/runs/2026-12-13_233701Z_basalt-wave5_0f17d7e`; **built, opt-in** (`NEXUS_SPEC_POLICY=chance` with `NEXUS_SPECULATIVE=mtp`, `spec_chance.rs`, [feature page](../features/mtp-drafter.md)): each MTP guess states its chance (softmax of its pick); 9 decayed bins (Basalt's edges, decay, prior) learn the real acceptance; window = most E(t) per ms. NEXUS additions: the drafts' own time is part of a round's cost, guessing stops early, and a round decodes plainly when no window wins at the learned mean rate (Basalt's best-rate bound made the cloud pay for a dropped first guess almost every round) | yes: CLI 12/12 same 400 ids; LCB 8/8 identical (base, fixed k=3, chance) | CLI median 15.70 tok/s (ch3) vs 16.11 plain (0.97x) vs 12.55 fixed k=3 (0.78x); LCB 0.97x vs fixed 0.91x | n/a | On this box a 2-token verify costs 2.3x a plain step and a guess a third of one, so the policy learns to draft rarely (3-8 rounds per 400 tokens) and recovers most of fixed MTP's loss. The gain case (cheap verify) is BSL-PC-5 |
| BSL-17 | archive `HistoryTest/runs/2026-12-13_233709Z_basalt-wave5_0f17d7e`; **built, opt-in** (`NEXUS_PREFIX_MEDIA=1`, `prefix_media.rs`, [feature page](../features/prefix-media.md)): prompts with pictures go into the prefix cache under a key that hashes each picture's content (SHA-256 of embeddings, grid, DeepStack) per position; a reuse never ends inside a picture; media entries keep every row (copy-on-write pages) and never go to disk. The picture encoder's output was already reused (NNS-4) | yes: logits after prefill bit-identical on the synthetic model (4 cases); SmolVLM-256M 18/18 replies identical | SmolVLM-256M follow-up questions: first token median 267 -> 14.5 ms, whole request 1,950 -> 1,671 ms (24 tokens) | n/a | Late lookup / prefix flights / disk store still skip picture prompts (follow-ups). Bigger pictures and models gain more; no PC check needed beyond the general vision pass |

LCB pass@1 of the base run on these 8 problems: 25.0 % (Wilson 95 % 7.2-59.1). Every candidate gave byte-identical
completions, so its pass@1 is the same.

Per the owner's 2026-12-13 rule (speed, accuracy, usage), nothing here is dropped: BSL-1 and BSL-5 stay as switches
until the PC result is in. PC check BSL-PC-1 now covers: base, `prompt-lookup`, `suffix`, `suffix` + `bucket`, `epoch`
on the LCB standard set (100 problems), 3 reps, Qwen2.5-Coder-1.5B Q8_0 and one 7B, with `nexus_lcb.py speed` against
base.

PC results 2026-12-13 (relayed by the coordinator; archives on the PC pass side):

- **BSL-PC-1** (Qwen2.5-Coder-1.5B Q8_0, LCB 100 problems, 3 reps, fixed order, PC busy): 1,200/1,200 completions
  identical. Medians vs base: prompt lookup 1.116, suffix 1.068, suffix + bucket 1.223, epoch 1.081. Not proven: in
  rep 1 suffix + bucket was 0.948 and base drifted between 8.1 and 10.1 tok/s. Needs a quiet re-run with rotated order
  before any default changes. All stay switches.
- **BSL-PC-2, affinity half** (5900X, rotated order, steady within 1 %): 300/300 identical. Vs 8 unpinned threads: 8
  physical about 0.80, 12 unpinned about 0.905, 12 physical about 0.89, `topology` unpinned about 0.917, `topology`
  physical about 0.89. Prompt of 1,440 tokens: 14-16 s unpinned vs 20-22 s pinned. **`NEXUS_POOL_AFFINITY=physical`
  loses everywhere**, likely because 8 pins split across the two CCDs (6 + 2) and cross the L3 boundary. Kept as a
  switch (owner rule); follow-up idea BSL-6b: pin within one CCD / L3 domain first. K-quant half (BSL-7) still running.
- **BSL-PC-2, K-quant half** (7B Q4_K_M, 5900X, rotated order): multi-input kernels vs `NEXUS_KQUANT_MULTI=0` same
  tokens 20/20, ratio 1.42; prompts of about 740 tokens 77-87 s -> 44 s, about 1,440 tokens 155 s -> 89 s. The
  default Q8_0 transcode is still faster (30 s / 63 s); native K-quant matched it on 18/20 per rep (2 differing
  replies not investigated yet).
- **BSL-PC-5 interim** (Qwen3.5-0.8B, reps 1-2, 360/360 identical), vs base: MTP k1 0.97 (with
  `NEXUS_MTP_VOCAB=32768` 1.07), k2 0.976 (1.13), k3 0.96 (**1.16**), suffix + bucket + recurrent 1.06, chance d3
  0.98, chance d6 0.968. Verify cost: width 1 27.0 ms, 2 38.3 (1.42x), 3 46.4 (1.72x), 4 52.3 (1.94x). Batched
  prefill about 3.1x (735 tokens 14.2 -> 4.6 s). Reading: on the PC the full 248k-row LM head makes each MTP guess
  dear, so the draft vocabulary is the main lever; chance without it beats fixed k at the same vocabulary (0.98 vs
  0.96-0.976) but not the best fixed k with it. Chance + `NEXUS_MTP_VOCAB=32768` rows were added to the PC run.
