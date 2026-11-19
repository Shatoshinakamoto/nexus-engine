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

---

## 7. What the desktop app is for

`desktop/electron` is the control plane for all of the above:

- **Models** — see everything you already own, filter by convertibility, add it to
  a topology, or plan a pull from Ollama / Hugging Face / Mamba / ternary.
- **Swarm graph** — declare MoE routing, cluster shards, conversion stage, runtime
  backend and the OpenAI-compatible sink, then validate the graph before running.
- **Chat** — talk to the proxy; tools and airlock are one click away.
- **Overview / Settings** — supervisor state, logs, and preferences.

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
