# Faster, more parallel runtimes with no hardware or model changes: measured brainstorm

Started 2026-12-05 at the owner's request ("brainstorm faster parallel runtime methods"). This page is the
**research and reasoning** behind the [runtime methods plan](../roadmap/RUNTIME-METHODS-PLAN.md) (`RTM-0`..`RTM-19`).
It does not repeat the earlier brainstorms; it builds on them and on what the NEXUS code does today:

| Earlier work this page builds on | Where |
|---|---|
| `computer-llm` brainstorm (one loaded model many streams, smaller footprints, the math menu, the "Auto" standard with three knobs) | `arena-nexus-engine/BioLLM-main.zip`, `docs/brainstorm/computer-llm/01..05` |
| `beyond-single-shot` (small models on big projects, fix-after-prompt) and `einsum-core` (attention stage by stage) | same archive, `docs/brainstorm/beyond-single-shot/`, `docs/brainstorm/einsum-core/` |
| 53 arena chapters: shared prefixes, cohort scheduling, checkpoints, honest Auto, quantum-inspired limits (chapter 45) | `arena-nexus-engine/nexus-engine/01..53` |
| Batching, prefix sharing, prompt-lookup speculation, supervisor | [serving runtime](../features/serving-runtime.md) |
| Slices, sessions, fork/checkpoint/rollback, early-exit speculation (measured slower on CPU) | [Rubik's Cube plan](../roadmap/RUBIKS-CUBE-RUNTIME-PLAN.md) |
| Gates, elastic precision, Q2A sidecars, reuse caches | [Neuro-Synaptic plan](../roadmap/NEURO-SYNAPTIC-PLAN.md) |
| Mid-prompt injection and context updates, after-answer queue | [MPI plan](../roadmap/MID-PROMPT-INJECTION-PLAN.md), [MPX plan](../roadmap/MID-PROMPT-EXTENSIONS-PLAN.md) |
| Sweep modes and retrieval | [sweep roadmap](../roadmap/SWEEP-MODES-ROADMAP.md) |
| Native K-quant kernels (`NFL-2`) | [native format loading plan](../roadmap/NATIVE-FORMAT-LOADING-PLAN.md) |
| Existing Auto: `HardwareProfile::auto_configure` (tier fractions) and `evaluate_device_tune` (analytic roofline with an assumed bandwidth) | `crates/nexus-runtime/src/hardware.rs` |

**Labels used below.** *Measured* = a run archived in `HistoryTest/` on this date. *Literature* = a published,
linked result on other hardware. *Theory* = arithmetic or a design with no run yet. Every idea carries a falsifier.

---

## 1. What we measured first (so the ideas aim at the real bottleneck)

Before brainstorming, this thread built two small opt-in tools and ran them on 9 real model files
(details in the [fit predictor page](../features/fit-predictor.md)):

* `nexus-fit` reads only a GGUF header and tensor table, runs a one-second memory-bandwidth probe, and computes
  for each model: resident bytes in NEXUS, weight bytes read per generated token, KV bytes per token, and the
  **bandwidth ceiling** `tok/s <= bandwidth / bytes_per_token`.
* `q8_kernel_lab` measures the engine's Q8_0 matrix-vector kernel in GB/s of weights against the same probe.

Runs: [`runtime-fit`](../../HistoryTest/runs/2026-12-05_142513Z_runtime-fit_66f341b/RUN.md) and
[`kernels-q8lab`](../../HistoryTest/runs/2026-12-05_143156Z_kernels-q8lab_66f341b/RUN.md) (4 vCPU cloud VM,
probe 35.7 to 39.0 GB/s).

| Finding (measured) | Number | What it means |
|---|---|---|
| NEXUS decode reaches only a fraction of the bandwidth ceiling | efficiency `eta` 0.12 to 0.26, median 0.21, over 8 Q8-kernel models | Decode on CPU is **kernel-bound**, not memory-bound. There is about 4x to 5x of headroom before the memory wall. |
| The Q8_0 kernel alone streams 8.9 to 9.1 GB/s against 36 to 39 GB/s | about 24 % | Same number as end-to-end `eta`: the kernel is the constraint. |
| Restructured kernels | 1.53 to 1.60x (exact, vector accumulation) and 1.81 to 1.83x (int8 dot, llama.cpp-style activation quantisation, error 0.8 % of RMS) | First concrete speedup, no model change. |
| F16 models | SmolLM2 F16 `eta` 0.065, 3.9x slower than the same model in Q8_0 although it reads only 2x the bytes | F16 zero-copy is a trap on CPU today. |
| K-quant GGUFs | Q4_K_M runs at Q8_0 size and speed (transcoded at load) | 1.9x more RAM and bytes per token than the file suggests (`NFL-2` fixes this). |
| KV cache | f32 (`KvLayerCache`), 24 KiB per token for Qwen2.5 0.5B, 256 KiB per token for Phi-4-mini | A 4,096-token Phi-4-mini session holds 1 GiB of KV; f16 halves it, Q8 quarters it. |
| Cost of a batched pass over B tokens versus one decode step (Qwen2.5 0.5B Q8_0) | B=2: 1.31x, B=4: 2.04x, B=8: 2.31x, B=16: 3.9x, B=64: 14.3x | "Parallel width" is not free on this CPU: drafts and parallel prompts must earn more than this. |
| Predicting one model's speed from another's measured `eta` | median error 16 to 18 % (calibrated on a 0.5 to 1.5B model), worst 2.1x | Good enough to **screen and rank**, not to promise a number. Hybrid Mamba and MoE models need their own terms. |

**The one-line conclusion.** Most "parallel" methods (speculation, parallel drafts, many prompts at once) are
ways of reading each weight once and using it many times. They pay only when reading is the bottleneck. On CPU
NEXUS is still compute-bound inside the kernel, so the **first** runtime method is a better kernel (`RTM-5`);
after it, every parallel method below gets cheaper. This is Goldratt's theory of constraints applied to a token:
improve the bottleneck station first.

---

## 2. The physics and math that govern a token

### 2.1 Two ceilings (roofline)

For one decode step of a dense model:

```
t_token >= max( B_tok / BW ,  F_tok / FLOPS )
B_tok = sum(active weight bytes) + KV_tok * c    (c = context length read by attention)
F_tok ~ 2 * active_params * (1 + width overhead)
```

A batched pass over `W` tokens (W parallel prompts, or W positions to verify) reads the weights **once**:

```
t_pass(W) >= max( (B_w + W * KV_tok * c) / BW ,  W * F_tok / FLOPS )
```

So width is "free" until the compute term catches the memory term: `W_free ~ (B_w / BW) / (F_tok / FLOPS)`.
On GPUs `W_free` is in the tens to hundreds, which is why lookahead decoding can afford 56x to 120x extra FLOPs per
step ([LMSYS lookahead decoding](https://www.lmsys.org/blog/2023-11-21-lookahead-decoding)). Our measured curve
says `W_free` is about 1 to 2 on this CPU (B=2 already costs 1.31x). Measuring `c(W)` per machine and model is
`RTM-6`; every parallel method below asks it before it turns on.

### 2.2 Thermodynamics: bytes moved are the energy bill

Landauer's limit (`kT ln 2`, about 3e-21 J per erased bit at room temperature) is about ten orders of magnitude
below what computers spend today, so it does not constrain inference. What does: moving a byte from DRAM costs
far more energy than an arithmetic operation on it (data movement dominates energy in modern chips; see the
energy sweet-spot and quantisation/batching studies [arXiv 2602.05695](https://arxiv.org/html/2602.05695v1) and
[arXiv 2601.22362](https://arxiv.org/html/2601.22362)). Consequences:

* `B_tok` (bytes per token) is both the speed metric and the energy metric. Every byte not moved is speed and
  power saved. Reuse (batching, shared prefixes, deltas, dedup) is the thermodynamic lever.
* Threads past the bandwidth knee add heat, not speed. The probe found the knee at 4 threads on this 4 vCPU
  machine; on the owner's PC it is likely well below the core count. `RTM-14` sets threads to the knee and adds an
  "Eco" mode that measures joules per token where the OS exposes energy counters (Linux powercap, read-only).

### 2.3 The assembly line (Ford, then Toyota, then computer science)

The moving assembly line (1913) is a pipeline: each station does one thing, the line moves at the pace of the
slowest station (takt), and throughput comes from keeping every station busy. Computer science inherited it as
instruction pipelining, Unix pipes, staged event-driven servers and pipeline parallelism; Toyota added
work-in-progress limits (kanban), which queueing theory states as **Little's law** `L = lambda * W` (items in the
system = arrival rate x time in the system).

What the line gives NEXUS, honestly:

* **Layer pipelining on one CPU adds nothing** (measured by `RCR-2`/`RCR-10`: the batched whole pass beats the
  sliced pipeline; gains only on NUMA, GPU or peers). Do not rebuild that.
* **Stations at the workflow level do pay**: a small model drafts or plans while a large model verifies the
  previous item; a test runner checks item `n` while the model writes item `n+1` (section 5). That is takt
  balancing across processes, not layers.
* **Little's law sizes everything that queues**: scheduler admission (`max_running`), gateway concurrency, cluster
  size in P2P-AI (see the P2P chapter in `arena-nexus-engine/P2P-AI/08-runtime-fit-routing-and-assembly-lines.md`).
* **Theory of constraints**: find the bottleneck (here the Q8 kernel), exploit it, subordinate everything else to
  it. The fit tool is the instrument that finds the station.

### 2.4 Quantum mimicry with low overhead: what survives

Arena chapter 45 already showed that simulating quantum algorithms classically costs exponential memory and gives
no speedup. Two quantum-flavoured ideas survive because they are really classical linearity tricks:

* **Superposition of drafts (Superposed Decoding).** Feed the model a probability-weighted sum of the embeddings
  of `k` drafts' last tokens, expand each draft with its top-k tokens, rank the `k^2` candidates with an n-gram
  model, keep `k`. Literature: `k` drafts for about the cost of one pass, 2.44x faster than nucleus sampling at
  `k>=3` on Llama-2-7B, no retraining, but needs n-gram tables (2.6 to 14 GB) and degrades after about 10 tokens
  ([arXiv 2405.18400](https://arxiv.org/html/2405.18400v2)). Fits "give me 3 alternatives" and autocomplete, not
  long answers. `RTM-13`, gated on `RTM-6`.
* **Lazy collapse.** A branch is computed only when observed: forks share KV pages copy-on-write until they
  diverge (already in `GenSession::fork`, `RCR-6`). This is the cheap part of "many worlds"; nothing to add except
  using it more (section 5).

Rejected: Grover-style search on classical hardware (it is rejection sampling with extra steps), tensor-network
weight compression at runtime (needs healing, i.e. training; a model change).

### 2.5 The owner's math menu, made concrete

| Math | Concrete job in NEXUS | Id |
|---|---|---|
| **Gaussian** | Each (machine, architecture, dtype) keeps a Normal posterior on `eta`: prior from the fleet, updated by every real run (Normal-Normal conjugate update, two numbers to store). A model is recommended only when P(speed >= floor) >= 0.9, i.e. `mu - 1.28 sigma` clears the floor. Uncertain predictions trigger a short confirm run instead of a guess. | `RTM-3` |
| **Pythagorean** | The user's three knobs (Quality, Speed, Memory; the arena "a, b, c" law) define a target point. Candidates live in normalised (log speed, log memory headroom, quality) space; Auto picks the feasible candidate at the smallest Euclidean distance from the target, and shows the distance per axis so the trade is visible. | `RTM-3` |
| **Fibonacci** | Fibonacci search is the optimal way to find the peak of a unimodal function over integers with the fewest evaluations. Thread count, speculation depth `k`, batch width and slice size are small integers with unimodal speed curves, so the online tuner uses Fibonacci search instead of a grid. | `RTM-6`, `RTM-14` |
| **Geometric series** | Expected accepted tokens with draft depth `k` and per-token acceptance `alpha`: `E[A] = (1 - alpha^(k+1)) / (1 - alpha)` (the standard speculative decoding result). Gain = `E[A] / c(k+1)` with our measured width cost `c`. | `RTM-6` |
| **Log-sum-exp algebra** | Attention over a shared prefix and a private suffix can be computed separately and merged exactly by rescaling with the two log-sum-exp values (Hydragen, [arXiv 2402.05099](https://arxiv.org/html/2402.05099v2)). This turns N sessions' prefix attention into one matrix-matrix product. | `RTM-10` |
| **Hashing** | SHA-256 per tensor finds byte-identical tensors across models (shared vision/audio towers, untouched embeddings) so one copy is mapped once. | `RTM-12` |
| **Sign bits** | A fine-tune minus its base, stored as one sign bit per weight plus one scale per matrix, keeps most of the fine-tune (BitDelta: over 10x smaller deltas, MT-Bench 6.47 vs 6.56 on Llama 2-7B Chat; needs a short scale distillation; [arXiv 2402.10193](https://arxiv.org/html/2402.10193v3)). | `RTM-11` |

---

## 3. Parallel prompting without loading a model twice

NEXUS already has the base: one engine, `forward_batch` (bit-identical batched pass), continuous batching
(`NEXUS_BATCHING=1`), copy-on-write prefix pages (`NEXUS_PREFIX_CACHE`), per-session LoRA adapters on every chat
route, fork/checkpoint/rollback, and `serve --max-sessions N`. Measured earlier: 8 concurrent chats 1.4x to 1.9x
aggregate. What is missing, in order of value:

1. **Faster kernel first (`RTM-5`).** Batching amortises weight reads; it cannot amortise a kernel that is busy
   converting int8 to float. The lab's variant A is exact and 1.5x; variant B is llama.cpp-equivalent and 1.8x.
   With AVX-512 VNNI (present on the cloud box, unused) and pre-decoded f32 scales the kernel should approach the
   memory wall. Falsifier: end-to-end decode must improve at least 1.3x on Qwen2.5 0.5B and Phi-4-mini with
   unchanged greedy output (variant A) or perplexity within 0.5 % (variant B).
2. **Shared-prefix attention (`RTM-10`).** With N parallel prompts on one long shared context, today each session
   reads the shared KV pages separately. Arithmetic for Qwen2.5 0.5B, 8 sessions, 4,096 shared tokens: weights
   501 MiB per step, KV 8 x 4,096 x 24 KiB = 768 MiB per step. Reading the prefix once cuts the step from about
   1.27 GiB to 0.6 GiB of traffic (about 2x) and the saving grows with context. Exact (log-sum-exp merge), so it
   can be on by default once tested.
3. **Width-aware scheduling (`RTM-6`).** Measure `c(W)` once per (machine, model) at load (seven short passes, under a
   second for small models), store it in the fit profile, and let the scheduler choose batch width and draft depth
   from it instead of fixed defaults.
4. **Parallel personas and judges from one base.** Per-session adapters already give "answer as A, B and C" in one
   batch; what is missing is a route that fans one prompt out to N adapters and returns N answers, plus 1-bit
   delta models (`RTM-11`) so whole fine-tunes (not just LoRAs) ride on one base.

## 4. Smaller in memory, so several models load at once

The fit tool turns "will these fit together" into arithmetic: a set `S` of models fits when
`sum(resident_i) + sum(KV per session) + headroom <= RAM_available * 0.85`. The levers, by size of effect:

| Lever | Effect (measured or computed) | Id |
|---|---|---|
| Native K-quant kernels | Q4_K_M models drop from Q8_0 size to file size: 1.9x less RAM and bytes per token | `NFL-2` (existing, now quantified) |
| KV cache in f16 or Q8_0 | 2x or 4x less KV; Phi-4-mini 4,096 tokens: 1 GiB to 512 or 272 MiB | `RTM-8` |
| F16 tensors transcoded to Q8_0 on CPU | 2x less RAM and 3.9x faster on SmolLM2 (opt-in, near-lossless; or fix the F16 kernel) | `RTM-7` |
| Tensor dedup across loaded models | Shared vision/audio encoders and untouched embeddings mapped once; size of the win is unknown until measured over the owner's catalog | `RTM-12` |
| 1-bit deltas over a shared base | N fine-tunes of a 7B: about 7.4 GB + N x 0.9 GB instead of N x 7.4 GB | `RTM-11` |
| Elastic precision and Q2A sidecars | Already built (`NNS-9`): cold experts at 2 to 4 bits under memory pressure | existing |
| Residency manager across models | One page budget for all loaded models; hot set (embeddings, norms, router, first and last layers) pinned, the rest mapped and evicted by the OS | `RTM-9` |

## 5. Mid-prompt injection as the engine of agentic and cogentic flows

`beyond-single-shot` already argued the thesis: work scales with process, not with window size, and small models
can staff the process. NEXUS now has the primitives that make it concrete: `nexus_inject` (`MPI`), context
updates and the after-answer queue (`MPX-1..4`), checkpoint, rollback and fork with copy-on-write KV (`RCR-6`),
undo, sweep modes over slices, and per-session adapters. Concrete flows, each a composition of existing calls:

1. **Rewind-and-inject repair (`RTM-17`).** Checkpoint before each code edit. When the answer ends, the
   after-answer hook runs the tests. On failure, roll back to the checkpoint and inject the failure as context, so
   the model rewrites from a clean state and never reads its own wrong attempt (avoids context poisoning). What
   is genuinely new versus an Ollama/llama.cpp loop: llama.cpp can reuse a common prefix too, but it cannot keep
   several branches of one prefix in memory at once; NEXUS forks can.
2. **Best-of-N repairs from one prefix.** Fork N branches at the checkpoint, each with a different hint or
   adapter, batch them, let the test runner pick the first branch that passes. Memory: the prefix once plus N
   suffixes. Cost: one batched pass per step, priced by `c(N)` from `RTM-6` (at N=4 on this VM, 2.04x one step
   for 4 attempts).
3. **Small model, big project.** The project lives outside the window (files, sweep slices, notes). A sweep in
   "till answered" mode feeds the smallest slice set that grounds the step; each finished step is committed and its
   KV dropped; the next step starts from a checkpointed system prefix (prefix cache makes that warm). Measured
   earlier: ranked "till answered" uses about one third of the tokens of a one-shot read (`SWP`, PC run).
4. **Live test feedback while writing.** The test runner injects a context update ("test 3 failed: expected 4, got
   5") while the model is still writing the next function; with `MPX-3` the partial answer is carried, so the
   model can fix as it goes. Small models obey such updates poorly (measured in `MPX`), so this flow should use the
   rewind form for models under about 1B.
5. **Escalation ladder inside one machine.** A small model answers; a verifier (tests, a grammar, or a second
   model) checks; on failure the same checkpoint is handed to a larger co-resident model (possible once `RTM-8`,
   `RTM-11` make two models fit). This is the P2P-AI tier ladder, run locally.

Falsifier for the whole section (`RTM-17`): on a fixed set of 20 small repository tasks with tests, a 1 to 4B model
with rewind-and-inject plus best-of-4 must pass more tasks per wall-clock hour than the same model with plain
re-prompting, on the same machine.

## 6. Built-in benchmarking, "Auto", and a universal fit format

What exists: `auto_configure` picks settings from four quality tiers with fixed fractions of RAM and cores;
`evaluate_device_tune` computes an analytic roofline with an **assumed** bandwidth per storage class; nothing
measures, and nothing recommends a model. [llmfit](https://docs.rs/crate/llmfit) (MIT) already recommends models
from hardware with a bandwidth model and optional `bench` runs for other runtimes; credit it as prior art. What
NEXUS adds is a closed loop on its own native runtime:

1. **Probe (`RTM-1`)**: bandwidth by thread count and the knee, once per machine (about one second).
2. **Model card (`RTM-2`)**: header-only facts per file, in the layout NEXUS will actually use.
3. **Predict, then confirm (`RTM-3`)**: shortlist by fit and predicted speed with the Gaussian `eta`; confirm the
   top three with a 30 to 60 second real run; keep the measured numbers; every later real run updates `eta`.
4. **One switch**: "Auto" in the desktop and `--auto` in the CLI set threads, batch width, draft depth, KV dtype and
   which model to load, from the three knobs; experts keep every flag.
5. **A shareable fit format (`RTM-4`)**: three small JSON documents, `machine` (probe), `model` (header facts,
   hash) and `measured` (machine hash + model hash + settings + tok/s + TTFT + RSS + `eta` + run link). Signed with
   the existing `.nxu` update key when shared to the swarm, so volunteers' measurements can seed everyone's
   priors. Model authors can ship a `model` card inside `.nxm` metadata; anyone can verify it from the header.

Honest limit (measured): one `eta` predicts within about 17 % median but up to 2x off across architectures, so
the format must carry per-architecture `eta`, and Auto must never present a prediction as a measurement.

## 7. What not to build (and why)

| Idea | Verdict |
|---|---|
| Layer pipelining on one CPU | Measured slower (`RCR-2`, `RCR-10`). Keep for NUMA, GPU and peers only. |
| Speculation with wide verify on CPU before `RTM-5` | Measured: early-exit speculation slower than plain (`RCR-8`); width 4 costs 2.04x a step. Re-test after the kernel. |
| Lookahead (Jacobi) decoding on CPU | Needs 56x to 120x extra FLOPs per step; only sensible on GPU with large `W_free`. |
| Fibonacci-spaced quantisation levels | Arena verdict: expected to lose to learned codebooks; cheap to test, low priority. |
| Grover or tensor-network "quantum" compression at runtime | No classical speedup, or needs training. |

## 8. Sources

* [Superposed Decoding, arXiv 2405.18400](https://arxiv.org/html/2405.18400v2)
* [BitDelta, arXiv 2402.10193](https://arxiv.org/html/2402.10193v3) and [code](https://github.com/FasterDecoding/BitDelta)
* [Hydragen, arXiv 2402.05099](https://arxiv.org/html/2402.05099v2)
* [Lookahead decoding, LMSYS](https://www.lmsys.org/blog/2023-11-21-lookahead-decoding)
* [llmfit (MIT)](https://docs.rs/crate/llmfit)
* [Energy sweet spots in LLM inference, arXiv 2602.05695](https://arxiv.org/html/2602.05695v1)
* [Quantization, batching and serving energy, arXiv 2601.22362](https://arxiv.org/html/2601.22362)
* Speculative decoding acceptance formula: Leviathan, Kalman, Matias, "Fast Inference from Transformers via
  Speculative Decoding" (ICML 2023).
* Little's law: J. D. C. Little, Operations Research 9(3), 1961.

## Measured 2026-12-07: 1-bit deltas (RTM-11)

`scripts/real/bitdelta_lab.py` on SmolLM2-135M base -> Instruct (512 tokens of prose and of Rust, calibration on a
third text): sign(delta) with per-row scales fitted by least squares on each layer's input Gram matrix gives KL 0.055
to 0.057 against the real fine-tune at 1.02 bits per delta weight; the BitDelta paper's initial scale (mean |delta|,
before its distillation step) gives 0.14 to 0.16, no better than serving the base alone (0.15). A rank-128 delta
(2026-12-06 lab) gives 0.046 to 0.050 at about 7 bits per weight. Evidence: `HistoryTest/runs/2026-12-07_225336Z_runtime-bitdelta_e30051a`.

