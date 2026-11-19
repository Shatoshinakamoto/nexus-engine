# NEXUS Engine → NEXUSEngineLLM: unified model conversion roadmap

This document is the single place where the ambition, the current reality and the
next engineering steps are written down together. It is deliberately blunt about
which parts are shipped, which are scaffolding, and which are research that no
one has finished yet.

---

## 1. The thesis

Four independent results make a "unified conversion engine" plausible:

| Result | What it proves | What it does **not** prove |
| --- | --- | --- |
| `llama.cpp` | Weights can run on CPU/GPU/RAM without PyTorch, with mmap'd files and per-device offload | That a dense model can be *changed* into a sparser one |
| BitNet b1.58 (Microsoft) | 1.58-bit `{-1,0,+1}` models trained (or QAT'd) at scale keep most quality | That you can cast *any* dense checkpoint to ternary and keep quality |
| MoE / sparse activation | Serving cost can track active parameters, not total parameters | That experts can be invented post-hoc without retraining |
| Mamba / SSM | Linear-time sequence models can replace attention at scale | That attention weights can be renamed into SSM weights |

So the honest framing of the end goal is:

> **One IR + one toolchain** that (a) ingests every common container, (b) applies
> the *cheapest applicable* transformation — quantise, distil, sparse-ify,
> offload — measured against a fidelity budget, and (c) serves the result through
> a single OpenAI-compatible endpoint, with the same middleware benefits
> available to models that are *never* converted.

Turning a 600B dense checkpoint into a ternary model by file rewriting alone is
not physics. What *is* achievable, and what this roadmap targets, is: a 600B MoE
model served with 4-bit/ternary experts, expert-parallel sharding and RAM
offload on a workstation — with per-stage quality deltas you can measure.

---

## 2. Layered architecture

```
┌── L5  Desktop shells ─────────────────────────────────────────────────────┐
│  desktop/electron (shipping) · desktop/rust (Tauri port)                  │
│  Overview · Models · Swarm graph · Chat · Settings                        │
├── L4  Serving ────────────────────────────────────────────────────────────┤
│  nexus-proxy: 9 HTTP routes, OpenAI + Ollama compatibility, SSE           │
│  middleware: tool routing, airlock, cache, verifier, workflows            │
├── L3  Runtime & kernels ──────────────────────────────────────────────────┤
│  nexus-ternary-kernels: 2-bit packed ternary, AVX2/NEON, wgpu             │
│  (planned) MoE expert dispatch, paged KV, speculative decoding            │
├── L2  Compiler / converter ───────────────────────────────────────────────┤
│  research/weight-compiler: SVD + Absmean ternary distillation             │
│  (planned) GGUF/Ollama dequant → ternary, fidelity reports                │
├── L1  IR & containers ────────────────────────────────────────────────────┤
│  nexus-ir: zero-copy GGUF/SafeTensors headers, topology, lookahead router  │
└───────────────────────────────────────────────────────────────────────────┘
```

Everything above L2 is either shipped or scaffolded today. **L2 is the frontier.**

---

## 3. Status board (what exists, today)

| Layer | Piece | State |
| --- | --- | --- |
| L1 | `nexus-ir` GGUF/SafeTensors header parser, topology, CPU lookahead router | ✅ implemented, unit-tested; no Rust toolchain in this build env |
| L1 | `nexus-store` SQLite state (FTS5 + float32 vectors) | ✅ implemented + tested |
| L2 | `research/weight-compiler` SVD + Absmean ternary distillation | ✅ Python pipeline, manifest with per-layer α/cosine/MSE |
| L2 | GGUF/Ollama dequant → ternary | 🟡 **prototype landed** — `research/converter/gguf_reader.py` reads F32/F16/BF16/Q8_0/Q4_0/Q4_K, Absmean-quantises, packs 2-bit trits and reports cosine/MSE; no `.nexus` writer yet |
| L2 | Dense → MoE / sparse conversion | ⛔ **not implemented** (research; needs training) |
| L2 | Dense → Mamba/SSM conversion | ⛔ **not implemented** (architectural change, not a file transform) |
| L3 | Ternary mat-vec kernels (scalar, SIMD, wgpu) | ✅ implemented; runtime perf unmeasured here |
| L3 | MoE dispatch, paged KV, speculative decoding | ⛔ not implemented |
| L4 | Proxy, airlock, packer, cache, verifier, workflows, 9 routes | ✅ implemented; E2E suite authored (234 tests) but **not executed** in this env |
| L5 | Electron Command Center + 68 tests | ✅ shipped in this branch |
| L5 | Tauri + React/TS shell | 🟡 scaffold, never compiled |
| L5 | Model catalog, pull plans, swarm graph editor | ✅ implemented + tested (M7) |
| L5 / benchmark | Adaptive hardware profiling, repeatable inference sweeps, target-rate configuration recommendations | ⏳ planned (N7 / M8); no device tuner or real inference benchmark loop yet |
| Research governance | Persistent, evidence-driven revisit of the large-model/low-resource north star | ⏳ planned (N8 / M9); no living feasibility notebook yet |
| — | Vision (image encoder path) | ⛔ not implemented |

---

## 4. The two paths a user will actually take

### Path A — middleware, no conversion (works today)

```
Ollama (Q4_K_M GGUF)  ←  nexus-proxy  ←  clients (Continue.dev, Open WebUI, curl)
```

The proxy already gives tool-schema compression (97.57% measured on 20 MCP
tools), airlock offload of big tool outputs (99.84%), read-only caching and
verification — for a model you never touch. This is the "same efficiency without
converting" story, and it is real today for *context* efficiency. It does **not**
make generation faster; that needs L2/L3.

### Path B — convert, then serve (partially today, fully later)

```
gguf/safetensors ─▶ nexus-ir inspect ─▶ weight-compiler (ternary) ─▶ .nexus
                                     └─▶ fidelity report (cosine/MSE)
.nexus ─▶ nexus-ternary matmul / runtime ─▶ nexus-proxy ─▶ clients
```

Today: SafeTensors/NumPy → ternary with a manifest, plus a first GGUF prototype:

```bash
python3 research/converter/convert.py --input ~/.ollama/models/blobs/sha256-XXXX

tiny.gguf  ·  llama  ·  GGUF v3
tensors: 291  ·  elements: 3,212,749,824  ·  types: {'Q4_K': 197, 'F32': 1}
tensor                 src     elems     alpha   zero%   packed     cos        mse
blk.0.attn_q.weight   Q4_K     2,097,152  0.0184   31.2%   1,048,576  0.9821   0.000412
```

What it does: bounds-checked GGUF parsing, dequantisation of F32 / F16 / BF16 /
Q8_0 / Q4_0 / **Q4_K** (the Ollama default), Absmean ternary quantisation, 2-bit
trit packing, and a per-tensor fidelity report (cosine, MSE, sparsity, packed
bytes, compression ratio). 12 offline unit tests build their own containers.

What is still missing for "convert my Ollama library" to be real:
1. a `.nexus` container **writer** (header, tensor table, packed trits, manifest),
2. Q5_K / Q6_K / IQ\* dequantisation,
3. a runtime path that serves the written container,
4. an end-to-end fidelity check against the *original* quantised model's output
   (perplexity + tokens/second), not just per-tensor cosine.

Q4_K note: super-blocks are 256 values in 144 bytes — one f16 `d`, one f16
`dmin`, 12 bytes of packed 6-bit scale/min pairs and 128 bytes of 4-bit quants.
Dequantising an already-quantised model and re-quantising to ternary stacks two
lossy steps, which is exactly why the fidelity column exists.

---

## 5. Ollama compression, precisely

An Ollama model directory contains a manifest plus content-addressed blobs. Model
blobs are usually **already-quantised GGUF** (`Q4_K_M`, `Q5_K_M`, `Q8_0`, …).
Consequences:

1. You cannot simply "read f32 weights" — you must dequantise the block formats
   first (`Q4_K`: 256-element superblocks, 6-bit scales + 4-bit quants).
2. Converting quantised → ternary means **dequant → Absmean → 2-bit pack**. Two
   lossy steps stack, so the fidelity report must compare against the *original
   Q4_K_M* output, not against a phantom FP16 model.
3. The middleware path avoids all of this: point `nexus-proxy` at `NEXUS_OLLAMA_URL`
   and keep the existing quants, gaining context efficiency only.

That is why the desktop app offers both "use as-is" and "convert", and shows the
pull → inspect → convert → register → serve plan before doing anything.

---

## 6. Phased plan

### N1 — Finish the measurement backbone (blocking everything else)

- Execute the 234-test E2E suite with real binaries (needs a Rust toolchain + Docker).
- Add a **fidelity report**: for a converted model, per-layer cosine, MSE, and an
  end-to-end perplexity delta plus tokens/second at fixed context.
- Publish those numbers in `docs/benchmarks/` and on the site. No claim without a
  reproducible artefact.
- **Exit gate:** one GGUF → ternary conversion with a committed report.

### N2 — GGUF/Ollama ingestion (the highest-value single feature)

- Implement dequant for `Q4_0/Q4_K/Q5_K/Q8_0/F16/BF16` inside the IR crate.
- Read the Ollama manifest + blob layout, resolve tags, map to a model record.
- "Convert this Ollama model" end-to-end in the desktop Models page.
- **Exit gate:** converting a stock `llama3.2:3b` Ollama blob produces a `.nexus`
  file that serves `/v1/chat/completions` with a measured quality delta.

### N3 — Runtime: real MoE and real speed

- Expert dispatch over packed tensors; top-k routing compatible with the graph
  editor's router node.
- Paged KV cache, continuous batching, speculative decoding.
- SIMD path measured against a llama.cpp baseline at identical quantisation.
- **Exit gate:** tokens/second within a stated factor of llama.cpp on CPU.

### N4 — Swarm / cluster execution

- Cluster node → tensor/pipeline/data partition planner with VRAM budget checks.
- Multi-node transport (loopback RPC first), health + shard registry.
- The graph editor's cluster/router nodes drive it directly.
- **Exit gate:** a 2-node pipeline split serves one model over the proxy.

### N5 — Learning-based structural changes (research)

- MoE conversion by expert clustering of dense FFN rows (distillation required).
- Mamba/SSM distillation from attention layers (training, not file rewriting).
- Explicitly gated behind fidelity budgets; nothing ships without a report.
- **Exit gate:** a published method + report, or an honest "does not meet budget".

### N6 — Product completeness

- Vision: image encoder ingest (SigLIP/CLIP), image tokens through the packer,
  vision-aware airlock; then a multimodal chat panel.
- Model registry with signing (SHA-256 + detached signature) for distributed `.nexus`.
- Installers, auto-update, crash reporting off by default.
- **Exit gate:** install → pick a model → chat with tools/images, offline.

### N7 / M8 — Adaptive benchmark & user-targeted configuration (planned)

**Product goal:** for any supported model size—from a 1B model to a claimed 600B
model—the user can state a desired generation rate (for example, 100 output
tokens/second), choose a quality tolerance and context length, and ask NEXUS to
measure the machine and determine the best *actually runnable* settings. This is
a measured optimizer and feasibility report, not a promise that arbitrary
hardware can hit an arbitrary rate. A dense 600B model's weights, active work,
memory bandwidth, architecture, quantization and available accelerators can make
100 tokens/second physically out of reach; a MoE model's active parameters and
expert placement change the estimate, but do not erase the underlying limits.

**Inputs and constraints**

- Opt-in local hardware profile: CPU model/cores and supported SIMD, RAM, GPU(s),
  VRAM/unified memory, backend capabilities, and measured memory bandwidth where
  practical. Label reported, detected and microbenchmarked values separately.
- Selected model identity/hash, architecture, total and (for MoE) active
  parameters, weight format/quantization, layer/KV topology, context target and
  available runtime backends. Unknown metadata stays unknown, never guessed.
- User objective: target output tokens/sec, acceptable quality delta, context
  length, maximum memory use, TTFT/latency preference, run-time/energy budget,
  and whether conversion or only runtime settings are allowed.

**Search strategy**

1. Run a low-cost resource preflight and analytic memory/roofline checks. Estimate
   weight residency, KV-cache growth at the requested context, host/device
   transfers and a clearly labelled optimistic throughput bound. Reject or mark
   impossible configurations before loading a model when they exceed hard limits.
2. Generate only backend-supported candidates: quantization/precision (where a
   compatible model exists), KV-cache format, context/batch size, CPU threads,
   GPU offload or layer split, MoE top-k/expert placement, and speculative
   decoding only when a compatible draft model exists. Preserve the original
   model; conversion candidates have an explicit quality budget and rollback.
3. Use a staged, adaptive sweep: short warm-up and smoke test; coarse trials over
   promising settings; repeat the finalists to estimate variance; then a longer
   quality/evaluation run for the best feasible candidates. Use fixed prompts,
   context, output length, seed where supported, runtime/model hashes, and
   temperature/power-aware notes so runs can be compared fairly.
4. Rank configurations on the user's actual objective—not raw peak speed alone:
   meet target throughput if possible, stay within measured quality degradation,
   memory and latency limits, then prefer stable results with headroom. Use
   repeated medians and spread (p50/p95 or equivalent), not a lucky single run.
5. If no candidate meets the request, report the best measured configuration,
   the limiting resource(s), confidence/variance and nearest feasible target.
   Offer explicit next options (smaller/quantized model, lower context, different
   backend, additional accelerator/cluster); never silently relax quality limits
   or label an estimate as a benchmark result.

**Desktop experience:** add a Model/Runtime “Tune for my device” workflow with a
user-entered target tokens/sec, context and quality budget; a preview of resource
costs and estimated feasibility; cancellable progress across benchmark rounds;
a results comparison table; and an explicit **Apply configuration** action.
Expose the chosen settings in the runtime graph and save a reproducible report
with model hash, hardware/software, all trial configs, warmups/repetitions,
quality results, memory/thermal observations, achieved tok/s and the user's goal.
Keep reports local by default; make benchmark generation resource-intensive only
after explicit consent and allow cancellation/idle scheduling.

**Delivery slices**

- First extend the existing baseline runner to capture trustworthy live
  generation metrics and versioned JSON reports (mock mode is not a performance
  benchmark). This depends on N1's real-binary validation and an inference path.
- Add host/model inventory and the estimator with unit-tested conservative
  bounds; clearly mark estimated vs. measured values.
- Add the bounded multi-round trial scheduler and safe stop conditions, then
  connect it to the desktop UI and runtime graph. Begin with ordinary dense and
  supported quantized models; add MoE placement/cluster tuning only when those
  execution paths are real.
- Validate on representative small, medium and large models and at least one
  resource-constrained device; include an oversized target case (such as 600B /
  100 tok/s) that correctly returns “not feasible on this profile” rather than
  a fabricated success. Publish anonymized hardware-independent methodology and
  reproducible reports, but never upload device details by default.

**Exit gate:** repeated end-to-end trials choose a configuration that meets an
explicit throughput target and quality/resource budgets on a supported test
machine, and a deliberately infeasible target is rejected with an evidence-based
explanation. No feature completion claim until real inference trials, quality
checks and reproducible reports run in CI or a documented hardware test lane.

### N8 / M9 — Persistent feasibility research loop (north-star goal)

The long-term ambition—making very large, high-quality models usable at
interactive rates on increasingly modest devices—must remain an active research
goal even when a particular model/hardware combination is currently infeasible.
Do not convert “not feasible on this profile with today's methods” into “never
possible,” and do not convert the aspiration into an unsupported product claim.
Revisit it as model architectures, algorithms, compilers, runtimes, and hardware
evolve.

Maintain a living feasibility notebook that records the question, model/task,
quality target, hardware assumptions, estimates, measured results, bottlenecks,
failed ideas, and what new evidence would change the conclusion. Revisit at each
major runtime/model-format milestone and at least once per release-planning cycle;
trigger an earlier review when a relevant model architecture, quantization or
distillation method, accelerator, memory technology, interconnect, compiler, or
published result materially changes an assumption. Each review should update
“what is feasible now,” “what remains a hard limit,” “what might change,” and a
small set of falsifiable experiments. Keep dated notes so old conclusions are
not mistaken for current ones.

Candidate avenues to keep testing—not claims that any one will meet a particular
rate or quality bar:

- **Reduce work per generated token:** learned MoE / conditional computation,
  token-adaptive depth, early exits, structured sparsity, recurrent or
  state-space/hybrid architectures, and distillation into smaller task-capable
  models. Structural changes require training or distillation; they are not
  generally recoverable by rewriting a dense checkpoint.
- **Avoid recomputing or rereading everything:** draft-model/speculative and
  multi-token decoding, prefix/KV reuse, adaptive context, retrieval or external
  memory where task quality allows, and batching when aggregate throughput—not
  single-user latency—is the objective.
- **Use the hardware hierarchy better:** low-bit and mixed-precision formats,
  cache-aware kernels, memory mapping and tiered RAM/VRAM/SSD placement,
  prefetching, GPU/NPU/FPGA/ASIC acceleration, and eventually pooled memory or
  expert-parallel/disaggregated serving over fast interconnects. Transfers,
  synchronization and power/thermal limits must be measured, not hidden.
- **Make the goal precise:** distinguish per-request decode speed from aggregate
  batch tokens/sec, and record TTFT, inter-token latency, quality, context,
  concurrency, power and cost. A claimed 100 tok/s is meaningful only with a
  declared workload and quality budget.

For each hypothesis, estimate the resource lower bound first, then design the
smallest experiment that could falsify or support it. Compare against a strong
baseline on the same model/task and report quality as well as speed. Preserve
negative results and uncertainty; a better algorithm or future hardware may
change the answer. The exit gate is not “solve the physics”: it is that every
release-planning cycle records a real review, refreshes the experiment backlog,
and updates the best-known evidence without erasing the north-star objective.

---

## 7. What the desktop app is for

`desktop/electron` is the control plane for all of the above:

- **Models** — see everything you already own, filter by convertibility, add it to
  a topology, or plan a pull from Ollama / Hugging Face / Mamba / ternary.
- **Swarm graph** — declare MoE routing, cluster shards, conversion stage, runtime
  backend and the OpenAI-compatible sink, then validate the graph before running.
- **Chat** — talk to the proxy; tools and airlock are one click away.
- **Overview / Settings** — supervisor state, logs, and preferences.
- **Planned “Tune for my device”** — declare a target output tok/s and quality/resource budgets, run safe local benchmark rounds, compare measured configs, then explicitly apply one. This depends on a real inference runtime and remains unimplemented (N7 / M8).

The Rust/Tauri shell exists so the same UI can ship ~10 MB instead of ~90 MB and
call `nexus-ir` in-process instead of shelling out.

---

## 8. Honesty rules for this repository

1. A feature is "done" only when its tests run in CI **and** the docs say what it
   does not do.
2. No performance or quality claim without a committed, reproducible artefact.
3. Scaffolding is labelled scaffolding — `desktop/rust`, MoE conversion, SSM
   conversion and the ternary registry are all labelled as such.
4. The coverage gate (`scripts/coverage-audit.py`) fails the build if a feature
   loses its documentation or its tests.
