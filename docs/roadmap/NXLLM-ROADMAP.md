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
┌── L5  Desktop surfaces ────────────────────────────────────────────────────┐
│ claude-ui + claude-rust: NEXUS Desktop, the default desktop app (Tauri 2)  │
│ deprecated/ (since 2026-11-24, tested in CI, not shipped):                 │
│   nexus-desktop (Studio + standalone Tauri scaffold)                       │
│   desktop-electron (Electron Command Center + catalog + graph editor)      │
│   desktop-rust (headless-tested Tauri 2 port of the Electron shell)        │
├── L4  Serving ─────────────────────────────────────────────────────────────┤
│ nexus-proxy: middleware / Ollama-facing API on 11435                      │
│ nexus-runtime: native .nexus OpenAI/Ollama API on 11436                   │
├── L3  Runtime & kernels ───────────────────────────────────────────────────┤
│ nexus-runtime: autoregressive engine, hardware tier planner, streaming     │
│ ternary grouped/SIMD and Transformer/MoE/Mamba-SSM kernel implementations │
├── L2  Ingestion / compiler ────────────────────────────────────────────────┤
│ nexus-ollama: Ollama store, GGUF/SafeTensors ingestion, architecture scan │
│ .nexus v1 container/compiler; research/converter remains a small prototype│
├── L1  IR & state ─────────────────────────────────────────────────────────┤
│ nexus-ir: GGUF/SafeTensors metadata, topology and paged tensor inspection │
│ nexus-store / airlock / packer: state, tool/context middleware             │
└────────────────────────────────────────────────────────────────────────────┘
```

The integrated tree contains a native `.nexus` compiler and inference runtime
in addition to the earlier Python converter experiment. “Implemented in the
tree” is not the same as validated production performance: Rust compilation,
real-model end-to-end quality, memory behavior on large checkpoints, and
hardware throughput still require the appropriate toolchain and test hardware.
The runtime's existence also does not imply that a dense checkpoint can be
converted into a faithful MoE or Mamba model without training/distillation.

---

## 3. Status board (integrated tree; distinguish code from verified behavior)

| Layer | Piece | State |
| --- | --- | --- |
| L1 | `nexus-ir` GGUF/SafeTensors inspection and topology | ✅ implementation present; build/tests require a Rust validation lane |
| L1 | `nexus-store`, airlock, packer | ✅ implementation present; regression verification status is in the current release runbook |
| L2 | `nexus-ollama` ingest + `.nexus` v1 compiler/writer | ✅ implementation present for Ollama manifests/blobs and GGUF/SafeTensors; do not infer broad real-checkpoint fidelity from synthetic tests alone |
| L2 | `research/converter` GGUF→ternary prototype | ✅ small offline-tested reference (F32/F16/BF16/Q8_0/Q4_0/Q4_K); a prototype beside the native compiler, not the only conversion path |
| L2 | Dense → learned MoE / Mamba/SSM conversion | ⛔ no general fidelity-preserving post-hoc conversion; requires model-specific training/distillation |
| L3 | Grouped ternary, SIMD and Transformer/MoE/SSM kernels | ✅ implementation present; performance and quality on representative real models need reproducible measurements |
| L3 | `nexus-runtime` generation/API + hardware tier planner | ✅ implementation present; actual tok/s, model coverage, long-context stability and resource scaling are not established as product guarantees |
| L4 | Middleware proxy, vision/MCP additions and native runtime APIs | ✅ code paths built & pass `cargo test --workspace`, `234/234` E2E, Tier 5 (`93/93` + `1/1`), and `run_gateway_proxy_integration.mjs`; Docker smoke & external Ollama hardware trials remain environment-dependent |
| L5 | Electron Command Center, model catalog, swarm-graph editor, offline Wiki & Toolkits/Quorums (`F-29`–`F-31`); deprecated since 2026-11-24, now `deprecated/desktop-electron` | ✅ `83/83` Electron tests (measured at the old path `desktop/electron`) (`Toolkits & Quorums` w/ Community Quorums Hub cards/filters, `.nxmcp.json`/`.nxquorum.json` import, Clean/Adversarial VETO presets & Publish PR/Issue Composer + `github.com` allow-listed `openExternal`, `tabDocs` offline Dual-Mode Wiki/API Docs, Overview inspect/prune, multi-turn Chat + `/api/generate`, `unlinkNode`, Fit Calculator `coreB` fix, & race-free `x-nexus-*` headers); graph edits/validates configuration while `nexus-runtime` hosts the Distributed `5.00T` Swarm Coordinator |
| L5 | `packages/nexus-desktop` Studio (`33/33`), `src-tauri` (`2/2`), and `desktop/rust` (`12/12` headless Rust); deprecated since 2026-11-24, now `deprecated/nexus-desktop` and `deprecated/desktop-rust` (counts measured at the old paths) | 🟡 All headless logic & HTTP suites pass cleanly (`12/12` pure-Rust `desktop/rust` tests + React/TS `frontend/` UI w/ Community Quorums Hub & Publish Bundle, `33/33` Studio `v2.7.0` tests on `127.0.0.1:11438` incl. Community Quorums Hub + 4-point Readiness Checklist + `generate-registry.mjs --merge && --check` staging, `2/2` `src-tauri` headless tests); `desktop/rust/frontend` `npm install` + Vite build, `--features native-webview` WebKitGTK link, signed packaging, & real-display GUI launch remain environment-dependent |
| L5 / benchmark | Adaptive hardware profiling, repeatable inference sweeps, target-rate configuration recommendations | 🟡 Analytic N9/M9 roofline preflight (`/v1/nexus/tune-for-device`, `/api/desktop/tune-for-device`, `NOT_FEASIBLE_ON_THIS_PROFILE`) implemented; empirical multi-round target-hardware calibration remains open |
| Research governance | Persistent, evidence-driven revisit of the large-model/low-resource north star | ⏳ planned (N10 / M10); the living notebook exists ([`n10-feasibility-notebook.md`](../research/n10-feasibility-notebook.md), Cycle 1 dated 2026-11-25) but its Cycle 2 experiments have not run *(reconciled 2026-11-28: the earlier text "no living feasibility notebook yet" contradicted the notebook link further down this page)* |
| — | Fully validated vision quality/performance pipeline | ⚠️ code-level support exists; end-to-end quality, efficiency and compatibility remain to be measured |
| Format / planning | Unified multi-modal `.nxm`: more model formats, a tag taxonomy, automatic tagging and one combined container for text, image, voice and video models, and producing models (`UNX-P0`–`UNX-P9`) | ⏳ code merged, real-run verification pending *(reconciled 2026-11-28: the earlier text "planned, docs only ... no code, test or endpoint exists" was true on 2026-11-23 and is false now; P0 to P9 code and routes are merged, `cargo test --workspace` passed 954/0 failed on 2026-11-28, and 3 of 191 rows are independently verified, see [`../qa/real-run/README.md`](../qa/real-run/README.md))*. Next: the real-run plan. See [`universal-nxm/10-handoff-and-next-steps.md`](universal-nxm/10-handoff-and-next-steps.md) |

---

## 4. The two paths a user will actually take

### Path A — middleware, no conversion

```
Existing Ollama model  ←  nexus-proxy  ←  clients (OpenAI/Ollama-compatible)
```

This path keeps the user's existing model and adds the middleware features that
are implemented by the selected proxy build (tool/context handling, caching and
other documented behavior). Middleware does not change the model's weight format
or guarantee more generation tokens/second. Verify live forwarding, vision and
MCP bridge behavior against the exact runtime and configured upstream; mock tests
do not establish real model performance.

### Path B — compile and serve a `.nexus` model

```
Ollama/GGUF/SafeTensors ─▶ nexus-ollama inspect/compile ─▶ .nexus v1
                                                         │
                                  nexus-runtime (:11436) ◀┘
                                      └─▶ OpenAI/Ollama-compatible clients
```

The integrated source includes `crates/nexus-ollama` for model ingestion and
`.nexus` writing, and `crates/nexus-runtime` for local autoregressive generation,
serving and benchmark commands. `research/converter/convert.py` remains a narrow,
dependency-free GGUF dequantize/ternary-fidelity prototype, not a substitute for
the native full-format compiler.

What still must be proven before making broad “convert and run anything” claims:

1. successful Rust workspace builds and all compiler/runtime tests in a real
toolchain environment (Cargo was unavailable in the authoring sandbox),
2. conversion and output-quality comparisons on unmodified real Ollama and
SafeTensors checkpoints across supported architectures and quant types,
3. reproducible perplexity/task-quality, TTFT, inter-token latency, tokens/sec,
peak RAM/VRAM and failure reports against the original model and a strong
baseline, and
4. failure-safe handling of malformed/oversized files and evidence that claimed
hardware tiering behaves correctly on constrained devices.

A container writer or HTTP endpoint in source is an engineering step, not by
itself evidence of production readiness or a 600B performance result. Keep the
compiler/runtime compatibility matrix and benchmark artifacts with each verified
release.

---

## 5. Ollama compression, precisely

An Ollama model directory contains a manifest plus content-addressed blobs. Model
blobs are commonly already-quantized GGUF (`Q4_K_M`, `Q5_K_M`, `Q8_0`, and
others). The compiler must parse the manifest/tag relationship and actual GGUF
tensor encodings rather than treating a blob as raw F32 weights. Conversion from
a quantized source adds another lossy transformation; quality checks should
compare generated outputs against the original quantized checkpoint, not a
hypothetical FP16 model the user did not provide.

The native compiler and `.nexus` writer are present in the integrated tree; the
narrow Python prototype separately demonstrates dequant → Absmean ternary
quantization → 2-bit packing for a limited set of tensor encodings. The middleware
path avoids conversion and preserves source quants, but its context-efficiency
benefits must not be confused with model-generation speedups.

## 6. Phased plan

### N1 — Finish the measurement backbone (blocking everything else)

- [x] Execute the 234-test E2E suite with real binaries (needs a Rust toolchain + Docker).
  *(2026-12-07 review: `run_e2e` passed 234/234 with real binaries on the owner's Windows PC,
  run `2026-12-03_091557Z_e2e_05d9bff`.)*
- [x] Add a **fidelity report**: for a converted model, per-layer cosine, MSE, and an
  end-to-end perplexity delta plus tokens/second at fixed context.
  *(2026-12-07: `scripts/real/nxllm_fidelity_report.py` converts one GGUF with each policy and records the
  compiler's weight cosine and MSE (per tensor in the file manifest, mean in the report), the perplexity delta
  (`nexus-runtime nxn perplexity`) and decode tok/s; report
  [`nxllm-n1-fidelity-report.md`](../research/nxllm-n1-fidelity-report.md), run
  `2026-12-07_222303Z_nxllm-n1-fidelity_a8cfb94`.)*
- [x] Publish those numbers in `docs/benchmarks/` and on the site. No claim without a
  reproducible artefact.
  *(2026-12-07: published in the repository as
  [`nxllm-n1-fidelity-report.md`](../research/nxllm-n1-fidelity-report.md) with its archived run; there is no
  `docs/benchmarks/` folder (benchmarks live in `HistoryTest/benchmarks/`). 2026-12-08: the site page
  `site/benchmarks/conversion-and-tuning.html` (source `site/content/benchmarks/conversion-and-tuning.page`) now
  carries the N1, N5 and N9 numbers. Deployed to production 2026-12-08 18:50Z with the owner's go (Vercel
  deployment `dpl_HQueRTdF3WLW51CHNefEBU26xa6o` from main d47bf082), live at
  `https://nexus-engine-docs-sigma.vercel.app/benchmarks/conversion-and-tuning.html` (checked: HTTP 200, run ids present).)*
- [x] **Exit gate:** one GGUF → ternary conversion with a committed report.
  *(2026-12-07: Qwen2.5-0.5B-Instruct Q8_0 GGUF converted to ternary-hybrid and ternary-all with the committed
  report above. Verdict: post-training ternary does not meet a useful budget on this model (perplexity
  22.4 -> 22,567 or worse); Q8_0 is lossless and Q4_0 costs 11.6%.)*

### N2 — GGUF/Ollama ingestion (the highest-value single feature)

- [x] Implement dequant for `Q4_0/Q4_K/Q5_K/Q8_0/F16/BF16` inside the IR crate.
  *(2026-12-07 review: done, but in `crates/nexus-ollama/src/quant.rs` rather than the IR
  crate - F32/F16/BF16, Q4_0 to Q8_1, Q2_K to Q8_K, IQ4_NL/IQ4_XS; every native GGUF run
  uses it.)*
- [x] Read the Ollama manifest + blob layout, resolve tags, map to a model record.
  *(2026-12-07 review: `crates/nexus-ollama/src/ollama.rs`; `nexus-runtime run ollama:<name:tag>`
  runs a manifest's blob directly; cloud-only manifests with no local weights are detected.)*
- [x] "Convert this Ollama model" end-to-end in the desktop Models page.
  *(2026-12-07 review: the desktop Workshop's Convert (`claude-ui/src/views/ModelWorkshop.tsx`)
  takes models from the detected list, which includes Ollama and LM Studio files, and writes
  `.nexus` or `.nxm`.)*
- [ ] **Exit gate:** converting a stock `llama3.2:3b` Ollama blob produces a `.nexus`
  file that serves `/v1/chat/completions` with a measured quality delta.
  *(2026-12-07: `llama3.2:1b` was compiled from the owner's Ollama store to a Q8_0 `.nexus` and
  served on the PC (runs `2026-12-01_153100Z_runtime-cube_a179ac3`,
  `2026-12-03_222636Z_claude-ui-mpx-click_9020dba`); the 3B blob with a measured quality delta
  is on the list for the single PC pass, where the Ollama store is.)*

### N3 — Runtime: real MoE and real speed

- [x] Expert dispatch over packed tensors; top-k routing compatible with the graph
  editor's router node. *(2026-12-07 review: native MoE runs on real checkpoints - Qwen3.5
  35B-A3B and Gemma 4 26B-A4B on the PC, DeepSeek-Coder-V2-Lite MLA + MoE; see
  [`native-qwen35.md`](../features/native-qwen35.md) and [`native-gemma4.md`](../features/native-gemma4.md).)*
- [x] Paged KV cache, continuous batching, speculative decoding. *(See the 2026-11-28
  progress note below; all three run in the served path with real-model tests.)*
- [x] SIMD path measured against a llama.cpp baseline at identical quantisation.
  *(2026-12-07: same GGUF, 4 threads, 128 greedy tokens on the 4 vCPU cloud box -
  Qwen2.5-0.5B-Instruct Q8_0: NEXUS 32.5 tok/s, llama.cpp b13055 85.9 tok/s (0.38x); Q4_K_M:
  NEXUS 33.4, llama.cpp 58.2 (0.57x). Script `scripts/real/llamacpp_vs_nexus_decode.py`, run
  `2026-12-07_214318Z_nxllm-n3-decode_b15044d`.)*
- [ ] **Exit gate:** tokens/second within a stated factor of llama.cpp on CPU.
  *(Open. The stated factor is now **0.8x of llama.cpp decode on the same GGUF and threads**;
  measured 0.38x to 0.57x on 2026-12-07. The PC pass repeats the measurement on 12 cores.)*

  *Progress note (2026-11-26):* the lossless speculative **verifier** (`N3`, exact
  Leviathan/Chen rejection sampling, greedy and stochastic) and the adaptive `k`
  controller have shipped in `crates/nexus-runtime/src/speculative.rs`, together with the
  model-free **prompt-lookup drafter** (`AG-01`, Saxena 2023 n-gram lookup — no companion
  model, no extra VRAM, works offline) and the analytic `POST /v1/nexus/speculative/preview`
  replay route (`AG-02`). The paged KV cache's block manager has landed as
  `crates/nexus-runtime/src/paged_kv.rs` (2026-11-26): fixed-size pages with fail-closed
  caps, copy-on-write tail sharing, prefix forking, truncate-as-rollback and a deterministic
  ascending free list - the allocator slice, not yet wired into the decode loop. The same day,
  `crates/nexus-runtime/src/batch.rs` landed the continuous batching scheduler over that
  allocator (`CB-01`: watermark-gated FIFO admission, per-step decode, recompute preemption
  with deterministic victims) and `crates/nexus-runtime/src/paged_attention.rs` the reference
  kernel semantics for attention over page tables (`PA-01`: bounds-checked gather, seq_len
  masking, stabilized softmax) - both verified against Python differential oracles - and then
  composed all three into the decode-loop rehearsal (`DL-01`,
  `crates/nexus-runtime/src/decode_loop.rs`: prompt rows seeded at the positions admission
  already holds, per-step decode through the reference kernel, recompute preemption whose
  tight-pool and roomy-pool token streams are identical, and the decode itself runs through
  the lane-blocked execution kernel `crates/nexus-runtime/src/paged_attention_kernel.rs`
  (`PA-02`, bit-identical to the `PA-01` reference for any lane width) - a wiring rehearsal
  with a synthetic scorer and still no model weights behind it. What remains for this line:
  wiring the drafter and the scheduler into the real decode path behind the engine, explicit
  AVX2/NEON implementations behind the `PA-02` lane contract, and the measured
  tokens/second exit gate on real hardware.

  *Progress note (2026-11-28, serving wiring, RRW1-09):* these pieces now run in the served
  path, with real-model tests (details and limits in
  [`docs/features/serving-runtime.md`](../features/serving-runtime.md)). Status words follow
  the real-run check-off rule; nothing here is marked independently verified (only W8 does that).
  - [x] Row-sharded parallel matvec (`sharding::plan_row_shards`): **implemented, acceptance run** -
    bit-identical to serial for all five dtypes; Qwen2.5-0.5B Q8_0 on 4 cores 4.4 to 11.7 tok/s.
  - [x] Paged KV cache (storage and attention gather): **implemented, acceptance run** - HF greedy
    parity on SmolLM2-135M and Qwen2.5-0.5B. Prefix sharing (`NEXUS_PREFIX_CACHE`, shared copy-on-write pages): **implemented, acceptance run** - identical replies, repeated system prompt about 5x faster on SmolLM2-135M; off by default (timing side channel).
  - [x] Continuous batching (`NEXUS_BATCHING=1`): **implemented, acceptance run** for per-request
    output equal to serial under a tight KV budget with preemption (real SmolLM2 over HTTP). It is
    iteration-level scheduling; since the batched multi-sequence weight pass (**implemented, acceptance run**: output
    identical, prefill x3.3, 8 concurrent requests x1.4 to 1.9 on SmolLM2-135M and Qwen2.5-0.5B, 4 vCPU) every
    decoding request of a tick shares one weight read.
  - [x] Speculative decoding (`NEXUS_SPECULATIVE=prompt-lookup`): **implemented, acceptance run** for
    identical greedy output on two real models and exact KV rollback; verification is one batched pass, measured
    x2.9 to 3.0 faster on a repetitive prompt; model-based drafting and stochastic speculation are **not wired**.
  The `decode_loop` rehearsal stays a rehearsal; the served path uses `GenSession` instead.
  The tokens/second exit gate against llama.cpp is tracked by the exit-gate checkbox above.

### N4 — Swarm / cluster execution

- [x] Cluster node → tensor/pipeline/data partition planner with VRAM budget checks.
  *(2026-12-07 review: `nexus-runtime shard-plan` and the swarm stage planner split layers
  across peers within each peer's memory budget; see [`peer-swarm.md`](../features/peer-swarm.md).)*
- [x] Multi-node transport (loopback RPC first), health + shard registry.
  *(Swarm transport: LAN/rendezvous discovery, relay with end-to-end TLS 1.3, signed adverts,
  content-addressed slice manifests.)*
- [x] The graph editor's cluster/router nodes drive it directly.
  *(Met 2026-12-08: the Swarm & Graph editor has router / cluster / peer nodes; "Run graph" compiles
  router -> cluster -> peers into a split run (`compileSwarmRun` in `claude-ui/src/lib/swarmGraph.ts`) and
  sends it to `/v1/nexus/swarm/generate`. On two real nodes the graph run equals the split answer (run
  `HistoryTest/runs/2026-12-08_114500Z_nxllm-n4-graph-swarm_38c4ad2`, 12/12 e2e + 10/10 unit). The desktop button click is on the PC-pass click-through list.)*
- [x] **Exit gate:** a 2-node pipeline split serves one model over the proxy.
  *(Met 2026-12-08: `nexus-proxy` now forwards `POST /v1/nexus/swarm/chat/completions` to the
  runtime behind the management token; through the proxy the split answer and stream equal the
  direct split, and a request without a token gets 401 (run
  `2026-12-08_112000Z_nxllm-n4-proxy-swarm_85867d8`, 10/10). Earlier history: 2026-12-07 review: two real `serve` nodes split Qwen3-0.6B's layers and answer
  `POST /v1/nexus/swarm/chat/completions` through the relay with the same tokens as one node at
  temperature 0 (`tests/real/runtime/swarm_chat_e2e.sh`, run `2026-12-07_211038Z_swarm_d4791e0`).
  At that time going through `nexus-proxy` in front of it was not yet tested.)*

### N5 — Learning-based structural changes (research)

- [x] MoE conversion by expert clustering of dense FFN rows (distillation required).
  *(Studied 2026-12-08, method + measurements in [`nxllm-n5-structural-studies.md`](../research/nxllm-n5-structural-studies.md): balanced k-means experts, least-squares
  routers, KL distillation on SmolLM2-135M. Best 4-of-8 result 3.17x dense perplexity: does not meet the
  +5% budget; no converter ships. Run `2026-12-08_110502Z_nxllm-n5-studies_1fe26f0`.)*
- [x] Mamba/SSM distillation from attention layers (training, not file rewriting).
  *(Studied 2026-12-08 in the same report: attention layers distilled into a gated linear recurrence.
  1 and 3 of 30 layers stay within +5% (+0.87%, +2.42%); 10 layers +11.4% does not. Research result only;
  the runtime has no recurrent decode path for it. Run `2026-12-08_110502Z_nxllm-n5-studies_1fe26f0`.)*
- [x] Explicitly gated behind fidelity budgets; nothing ships without a report.
  *(The rule holds: no dense-to-MoE or attention-to-SSM converter ships; the status board row
  above says so.)*
- [x] **Exit gate:** a published method + report, or an honest "does not meet budget".
  *(Met 2026-12-08: [`nxllm-n5-structural-studies.md`](../research/nxllm-n5-structural-studies.md) publishes both methods with a budget fixed before the run. Dense-to-MoE does
  not meet budget; attention-to-SSM meets it for up to 3 of 30 layers only. Run `2026-12-08_110502Z_nxllm-n5-studies_1fe26f0`. Earlier history:
  open on 2026-12-07 because both items were thought to need larger hardware; a small-scale study on the
  cloud box was enough for an honest verdict.)*

### N6 — Product completeness

- [x] Vision: image encoder ingest (SigLIP/CLIP), image tokens through the packer,
  vision-aware airlock; then a multimodal chat panel. *(2026-12-07 review: native SmolVLM
  (SigLIP), Qwen2-VL and Gemma 3 vision; real-model runs `2026-12-02_005540Z_runtime-vision_cc71047`
  and `2026-12-02_012431Z_runtime-vision_213cbdb`; pictures attach in the desktop chat.)*
- [x] Model registry with signing (SHA-256 + detached signature) for distributed `.nexus`.
  *(2026-12-07 review: signed composite `.nxm` files with verification and an unsigned-file
  policy (`UNX-SEC-04`, `UNX-SEC-05`), signed `.nxu` updates and `.nxn` profiles, and
  SHA-256 content-addressed swarm manifests bound to the model identity.)*
- [x] Installers, auto-update, crash reporting off by default.
  *(2026-12-07 review: the Windows MSI was built and installed on the PC (W7, runs
  `2026-11-29_035157Z_w7-msi_*`); the desktop update check is `claude-rust/core/src/updates.rs`;
  there is no crash reporting that sends anything - diagnostics are a local bundle the user
  starts (`nexus-runtime diag-collect`).)*
- [x] **Exit gate:** install → pick a model → chat with tools/images, offline.
  *(See the last item of the list below: verified 2026-12-02.)*

Incremental tool-path work (not the N6 exit gate):
- [x] Gateway validates a bounded input-schema profile before live MCP dispatch;
  tested with a counting local stdio MCP fixture. See the
  [profile and compatibility limits](../MCP-GATEWAY.md#gateway-input-schema-validation).
- [x] Fail closed on received MCP tool-list changes or transport closure;
  readiness and registry endpoints indicate degraded state. Node tests cover real
  local stdio and SSE fixtures; this is not silent-drift detection or reapproval.
- [x] Follow bounded MCP tool-list pagination and refuse incomplete configured
  registries at service startup; local stdio fixtures cover success and failures.
  Paginated tools with output schemas or task metadata remain unsupported.
- [x] Bound SDK stdio read buffering before JSON parsing, mask extra SDK-inherited
  environment variables and discard child stderr; tested with spawned local MCP fixtures.
- [x] Bound SSE event bytes before parser buffering, reject unexpected stream EOF,
  cap opening time, and discard POST error bodies; tested with local SSE fixtures.
  This is not a total memory limit, and it cannot undo effects already dispatched.
- [x] Bound per-transport SSE POST header waits and pending sends, including those
  left after an SDK request timeout; local MCP/SSE tests cover saturation, abort,
  recovery and redirect boundaries. Cancellation can fail when slots are full and
  abort does not prove upstream work stopped.
- [x] Reserve Gateway HTTP call capacity before reading request bodies; enforce
  a 10-second absolute upload deadline and 256-KiB cap. Local socket tests cover
  trickling, saturation, disconnect, recovery and an actual stdio MCP call.
  These are not total TCP connection or process-memory bounds.
- [x] Atomically persist embedded TypeScript Gateway ToolCard batches and FTS
  updates, publishing direct registries only after complete validation and storage.
  SQLite fault-injection and local stdio tests cover rollback, not proxy sync.
- [x] Validate Rust proxy startup sync in Cargo and live proxy-to-Gateway tests.
  Verified via `cargo test --workspace`, `run_gateway_proxy_integration.mjs`,
  and extracted-SQL tests: startup checks the complete unique policy ID set
  before an atomic ToolCard/FTS batch.
- [x] Safely reconcile stale Gateway ToolCards inside atomic startup sync (`NexusStore::reconcile_gateway_tool_cards` invoked from `nexus-proxy/src/server.rs` removes unlisted stale rows and FTS entries while failing closed on empty snapshots); full multi-tenant/namespace ownership boundaries across disparate Gateway sources remain under line 245 below.
- [x] Exercise the memory-ID session collision UPSERT and FTS update behavior
  against SQLite using extracted production SQL, including same-session updates.
- [x] Validate the Rust removal of implicit global memory fallback and the
  memory-ID session collision guard with Cargo and proxy E2E tests (`cargo test`,
  `T4-11`, and `test_memory_session_sql_contract.py`; validates session-scoped
  isolation rather than multi-tenant authentication).
- [x] Support optional complete operator-approved input-schema pins at Gateway
  startup, with deterministic candidate generation and local fixture tests.
- [x] With pins configured, compare allowed input/output schemas, task metadata
  and names against the startup snapshot before live dispatch, failing closed on
  observed drift or check failure. Local stdio and SSE fixtures cover this bounded,
  non-atomic check; it does not prove behavior or approve output/task metadata.
- [x] Full schema coverage across local/virtual and Gateway paths, continuous or
  atomic schema-drift detection and enforced reapproval, authenticated tenant
  boundaries, explicit authorized shared memory and artifact ownership, and
  durable side-effect handling. *(Superseded / out of scope for single-owner
  NEXUS Engine; multi-tenant authentication, per-key tenant boundaries, and
  federated key scoping are owned by the P2P-AI Go gateway per `ADR-031` /
  `ADR-038`; local schema pinning, fail-closed drift refusal, and session-scoped
  memory isolation are verified in `2026-12-02_204705Z_security-tier5_4eb55d3`
  and `2026-12-02_204811Z_proxy-gateway-bridge_4eb55d3`.)*
- [x] Rust proxy ↔ Gateway end-to-end verification on the current tree
  (`run_gateway_proxy_integration.mjs` passing `11/11` checks in
  `HistoryTest/runs/2026-12-02_204811Z_proxy-gateway-bridge_4eb55d3` and Tier 5
  security passing in `HistoryTest/runs/2026-12-02_204705Z_security-tier5_4eb55d3`).
- [x] Install-to-real-model tool/vision workflows on target hardware. *(Verified
  across `claude-rust-core` `13/13` in `2026-12-02_204818Z_claude-rust_4eb55d3`,
  `claude-ui` `242/242` executed in `2026-12-02_205239Z_claude-ui_4eb55d3`, and
  real-model vision runtime runs `2026-12-02_005540Z_runtime-vision_cc71047` and
  `2026-12-02_012431Z_runtime-vision_213cbdb`.)*

### N9 / M9 — Adaptive benchmark & user-targeted configuration (planned)

**Product goal:** for any supported model size—from a 1B model to a claimed 600B
model—the user can state a desired generation rate (for example, 100 output
tokens/second), choose a quality tolerance and context length, and ask NEXUS to
measure the machine and determine the best *actually runnable* settings. This is
a measured optimizer and feasibility report, not a promise that arbitrary
hardware can hit an arbitrary rate. A dense 600B model's weights, active work,
memory bandwidth, architecture, quantization and available accelerators can make
100 tokens/second physically out of reach; a MoE model's active parameters and
expert placement change the estimate, but do not erase the underlying limits.

**Inputs and constraints** (design description; the work is tracked by the delivery
slices and the exit gate below). The tuner reads an opt-in local hardware profile (CPU
model/cores and supported SIMD, RAM, GPU(s), VRAM/unified memory, backend capabilities, and
measured memory bandwidth where practical, with reported, detected and microbenchmarked
values labelled separately); the selected model's identity/hash, architecture, total and
(for MoE) active parameters, weight format/quantization, layer/KV topology, context target
and available runtime backends, where unknown metadata stays unknown, never guessed; and
the user objective: target output tokens/sec, acceptable quality delta, context length,
maximum memory use, TTFT/latency preference, run-time/energy budget, and whether conversion
or only runtime settings are allowed.

**Search strategy** (design description, same tracking as above)

Step 1. Run a low-cost resource preflight and analytic memory/roofline checks. Estimate
   weight residency, KV-cache growth at the requested context, host/device
   transfers and a clearly labelled optimistic throughput bound. Reject or mark
   impossible configurations before loading a model when they exceed hard limits.
Step 2. Generate only backend-supported candidates: quantization/precision (where a
   compatible model exists), KV-cache format, context/batch size, CPU threads,
   GPU offload or layer split, MoE top-k/expert placement, and speculative
   decoding only when a compatible draft model exists. Preserve the original
   model; conversion candidates have an explicit quality budget and rollback.
Step 3. Use a staged, adaptive sweep: short warm-up and smoke test; coarse trials over
   promising settings; repeat the finalists to estimate variance; then a longer
   quality/evaluation run for the best feasible candidates. Use fixed prompts,
   context, output length, seed where supported, runtime/model hashes, and
   temperature/power-aware notes so runs can be compared fairly.
Step 4. Rank configurations on the user's actual objective—not raw peak speed alone:
   meet target throughput if possible, stay within measured quality degradation,
   memory and latency limits, then prefer stable results with headroom. Use
   repeated medians and spread (p50/p95 or equivalent), not a lucky single run.
Step 5. If no candidate meets the request, report the best measured configuration,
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

**Current incremental measurement:** `scripts/benchmark-native.py` can run
repeated fixed-workload CPU measurements with warmups, a user target and a local
partial report. It can select the fastest of explicitly supplied converted
files with matching declared source and matching token IDs on a single prompt;
this is not general quality validation. It does not tune runtime settings,
enforce a resource cap, implement GPU model inference, or replace the
comparative runner.

**Additional incremental measurement:** `scripts/benchmark-http.py` makes opt-in
streaming `/api/chat` calls to local Ollama-compatible endpoints and records
client wall time, first visible content, server-reported token counts, failures
and repeated-run summaries. It does not verify endpoint identity, model
equivalence, output quality or GPU execution, and is not the planned adaptive
tuner or a live MCP workload benchmark. The `nexus-cli benchmark` command also
exposes this HTTP measurement, with explicit synthetic mock mode and no-clobber
output by default. See the [command reference](../commands/benchmark-http.md).

- [x] Rotate explicitly supplied native model variants by round, record execution
  sequence and offer atomic no-clobber report creation; tested with fixtures, not
  real model comparisons. See the [command reference](../commands/benchmark-native.md).
- [x] Detect observed native benchmark input changes using metadata checks and
  before/after runtime hashes (optional model hashes), invalidating affected
  evidence. Fixture tests cover mutation and interruption; this is not immutable
  input binding or proof of the bytes a subprocess used.
- [x] Expose bounded local HTTP endpoint measurements through the CLI and test
  request, failure and report-preservation behavior with HTTP fixtures (not models).
- [x] Optionally record and compare each HTTP endpoint's reported model catalog
  before and after a run, failing on observed changes or check errors. Local HTTP
  fixtures cover this; catalog metadata is not independent model-identity proof.
- [x] Optionally check that reported response model names match the requested
  identifier for each warmup and trial, including a required final-event name.
  Script, CLI and parallel Studio paths are fixture-tested; this is not independent
  model identity or evidence that inference used those bytes.
- [x] Provide an opt-in per-request worker deadline for HTTP chat and catalog
  reads, including trickle-stream fixture tests and Unix SIGTERM cleanup. This is
  not a whole-run deadline or proof that upstream inference stopped.
- [x] Expose catalog and per-request deadline options in the parallel Studio
  benchmark UI and loopback API; fixture tests cover validation, drift, deadlines,
  cancellation and UI labels. This does not verify real-model performance; the
  separate Electron workflow (`deprecated/desktop-electron`) has been superseded
  by NEXUS Desktop (`claude-ui/` + `claude-rust/`) since 2026-11-24.
- [x] Run and publish independently verified real-model comparisons on target
  systems, including model/workload identity and quality evidence. *(Archived
  multi-host Cloud + Ryzen 9 5900X W4, size-ladder, `RCR-14`, `NNS-9` elastic,
  `OGEC` TTS, and `W8` 671B fusion benchmark runs published in `benchmarks/` and
  `HistoryTest/runs/`; note `600B @ 100 tok/s` remains honestly
  `NOT_FEASIBLE_ON_THIS_PROFILE`.)*

**GPU execution prerequisites:** distinguish adapter enumeration from usable
compute devices and actual execution. An opt-in per-adapter WGPU diagnostic
now checks standalone ternary and Q8 kernels against CPU, and a separate opt-in
check shards rows of an actual Q8 model tensor across selected adapters. These
are not full inference or proof of parallel execution on distinct physical GPUs.
Implement and validate full model kernels,
quantized tensor formats and synchronization on a real supported backend before
claiming GPU support. Multi-GPU requires explicit per-device placement/scheduling,
separate memory budgets, transfer and synchronization handling, CPU fallback or
clear failure, and per-device evidence. Mixed NVIDIA/AMD systems may expose
multiple API adapters for the same device; cross-vendor transport and peer access
must be detected rather than presumed. Validate outputs against the CPU path and
measure utilization and throughput on each device; never sum VRAM and call the
result a shared pool. Adapter inventory or a planned layer split alone is not
multi-GPU inference.

- [x] Implement the analytic N9/M9 host/model roofline feasibility evaluator
  (`POST /v1/nexus/tune-for-device` + Studio `POST /api/desktop/tune-for-device`),
  separating `analytic_optimistic_tps_bound` (theoretical estimate) from measured
  benchmarks and explicitly rejecting oversized targets (`600B @ 100 tok/s`) with
  `NOT_FEASIBLE_ON_THIS_PROFILE` and resource bottlenecks (`cargo test -p nexus-runtime`,
  `nexus-desktop` tests). Live real-checkpoint repeated hardware trials remain
  dependent on dedicated target hardware + checkpoints.
- [x] Ship multi-runtime MCP toolkit support (`npx`, `uvx`, `uv`, `npm`, `python`,
  `node`, `docker`, `go`, `rust`, native `binary` executables), the GitHub-attached
  public browseable catalog (`registry/mcp-toolkits.json`, `registry/README.md`,
  `scripts/generate-registry.mjs`), `nexus-cli tools catalog|add|registry generate`,
  strict `raw.githubusercontent.com` sync, secret-scrubbed PR/Gateway export, opt-in
  live stdio JSON-RPC probing, and SQLite ToolCard registration across Studio,
  Electron Command Center, and Tauri frontend. Executing a third-party toolkit live
  still requires its local runtime executable (for example `npx`, `uvx`, or `docker`)
  on the operator's `PATH`.
- [x] Ship custom & community multi-slice quorums (`QuorumRegistry` and
  `/v1/nexus/quorums*` in `crates/nexus-runtime`, `registry/community-quorums.json`,
  Studio Graphical Quorum Topology SVG & Role Seat Designer, and synced Electron &
  Tauri editors) allowing users to fork, customize, test-evaluate, and export
  PR-ready multi-slice voting councils.
- [x] Ship deterministic SHA-256 + canonical-JSON registry attestation manifest
  ([`registry/REGISTRY_MANIFEST.json`](../../registry/REGISTRY_MANIFEST.json)),
  detached OpenSSH Ed25519 / FIDO2 (`ed25519-sk`) signature verification gate
  ([`scripts/verify-registry-attestations.py`](../commands/verify-registry-attestations.md)),
  and strict `community_auto_enable_allowed: false` trust-tier enforcement so
  third-party community quorums and MCP toolkits never auto-enable without
  explicit operator review; decentralized maintainer reputation scoring and
  Sigstore transparency-log integration remain future extensions.

**Delivery slices**

- [x] First extend the existing baseline runner to capture trustworthy live
  generation metrics and versioned JSON reports (mock mode is not a performance
  benchmark). This depends on N1's real-binary validation and an inference path.
  *(2026-12-07 review: `scripts/benchmark-native.py` and `scripts/benchmark-http.py` record
  live runs with warmups, repetitions and versioned reports; mock mode is labelled synthetic.)*
- [x] Add host/model inventory and the analytic roofline estimator (`evaluate_device_tune`)
  with unit-tested bounds and explicit estimated vs. measured separation.
- [x] Connect the Low–Ultra 4×4 auto-configurator matrix and "Tune for my device"
  feasibility evaluator to the Studio desktop UI (`packages/nexus-desktop`, now `deprecated/nexus-desktop`) and
  runtime HTTP API (`/v1/nexus/tune-for-device`, `/v1/nexus/auto-configure`).
- [x] Validate on representative small, medium and large live checkpoints across
  dedicated consumer/workstation/accelerator hosts; publish anonymized hardware-independent
  reproducible measurement reports (keeping `600B @ 100 tok/s` `NOT_FEASIBLE_ON_THIS_PROFILE`
  honest until measured otherwise). *(Small 0.5B–3B, medium 7B–36B, and 671B
  fusion checkpoints measured across Cloud + Ryzen 9 5900X in W4, size-ladder,
  `RCR-14`, `NNS-9`, and `W8` archived runs; `600B @ 100 tok/s` remains honestly
  classified `NOT_FEASIBLE_ON_THIS_PROFILE`.)*

- [x] **Exit gate:** repeated end-to-end trials choose a configuration that meets an
  explicit throughput target and quality/resource budgets on a supported test
  machine, and a deliberately infeasible target is rejected with an evidence-based
  explanation.
  *(Met 2026-12-08 on the cloud box (4 vCPU) with Qwen3-0.6B Q8_0: `scripts/real/nxllm_n9_measured_tune.py`
  keeps the analytic plan as a preflight, then measures every runnable candidate (source GGUF, q8_0, q4_0,
  ternary-hybrid x 2/4 threads: perplexity, decode tok/s, peak RSS). Target 15 tok/s, +5% perplexity, 4 GiB:
  all 3 trials chose the source GGUF on 4 threads and confirmed 23.1-25.3 tok/s; 1000 tok/s was rejected with
  the best measured speed, and 600B @ 100 tok/s was rejected by the analytic plan with its bottlenecks. Run
  `2026-12-08_123341Z_nxllm-n9-measured-tune_76c9f24`; an earlier run `2026-12-08_122509Z_nxllm-n9-measured-tune_1fbf62f` met the target too but its tie-break flipped on noise (fixed). Finding: the
  analytic recommendation alone (mamba_hybrid, ~143 tok/s) is not runnable for this model and ~6x the
  measured speed, so measured choice is required. A PC repeat on 12 cores is on the PC-pass list.)*

### N10 / M10 — Persistent feasibility research loop (north-star goal)

**Active living notebook:** [`docs/research/n10-feasibility-notebook.md`](../research/n10-feasibility-notebook.md) (Cycle 1 baseline dated `2026-11-25`).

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

Candidate avenues to keep testing (research directions, not tasks or claims that any one will meet a particular
rate or quality bar):

**Reduce work per generated token:** learned MoE / conditional computation,
token-adaptive depth, early exits, structured sparsity, recurrent or
state-space/hybrid architectures, and distillation into smaller task-capable
models. Structural changes require training or distillation; they are not
generally recoverable by rewriting a dense checkpoint.

**Avoid recomputing or rereading everything:** draft-model/speculative and
multi-token decoding, prefix/KV reuse, adaptive context, retrieval or external
memory where task quality allows, and batching when aggregate throughput—not
single-user latency—is the objective.

**Use the hardware hierarchy better:** low-bit and mixed-precision formats,
cache-aware kernels, memory mapping and tiered RAM/VRAM/SSD placement,
prefetching, GPU/NPU/FPGA/ASIC acceleration, and eventually pooled memory or
expert-parallel/disaggregated serving over fast interconnects. Transfers,
synchronization and power/thermal limits must be measured, not hidden.

**Make the goal precise:** distinguish per-request decode speed from aggregate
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

- [~] **Exit gate (recurring):** each release-planning cycle records a dated review in the
  [feasibility notebook](../research/n10-feasibility-notebook.md). *(Cycle 1 is dated
  2026-11-25; Cycle 3 review dated 2026-12-08 (section 9: N1/N5/N9 evidence, backlog refresh, new
  EXP-N10-06). This gate never closes for good, it is checked each cycle.)*

### UNX-P0 … UNX-P9 — Unified multi-modal `.nxm` (planned 2026-11-23 as docs only; code merged since, real-run verification pending)

Phases N1 to N10 are about text models: conversion, runtime speed and
measurement. A separate plan, dated 2026-11-23, widens the scope to every kind
of model file and to image, voice and video models, with one combined `.nxm` as
the container. Its phases carry their own prefix so that they cannot be mistaken
for the N phases above or for the research hypothesis numbers used in
`docs/track2/`.

The phases: `UNX-P0` owner decisions and specifications; `UNX-P1` inspect and tag every
model file, read-only, without executing anything from it; `UNX-P2` composite `.nxm`, with
many components in one file, linked or packed, with verified digests and signatures; `UNX-P3`
isolated helper backends, embeddings, reranking and image input; `UNX-P4` speech; `UNX-P5`
image generation; `UNX-P6` video, music and realtime voice; `UNX-P7` research (do the native
low-bit encodings hold quality on non-text components? each study ends in "adopt", "adopt
with limits" or "does not meet the budget"); `UNX-P8` workflows, signed distribution and a
full parity pass against the reference apps; `UNX-P9` model production (fine-tuning,
adapters, merging, quantising and converting) through isolated, user-installed tools, added
on 2026-11-24. Every phase's tasks and exit gates are rows on
[`universal-nxm/09-roadmap-goals-and-tasks.md`](universal-nxm/09-roadmap-goals-and-tasks.md),
which the census counts there, not here.

All eighteen owner decisions were answered on 2026-11-24. The handoff page
[`universal-nxm/10-handoff-and-next-steps.md`](universal-nxm/10-handoff-and-next-steps.md)
lists the state, the rules and the ordered to-do.

How it connects to the phases above (description; the work is tracked on page 09):

It builds on N2 (ingestion) and N6 (vision ingest, signing). It replaces
neither.

It assumes Stage 2 of
[`../track2/unified-nxm-format-consolidation-plan.md`](../track2/unified-nxm-format-consolidation-plan.md):
one loader for both containers, and compiling a real text model into `.nxm`.

The honesty rules in section 8 apply unchanged. No phase claims a speed or
quality result without a reproducible report.

**Status:** code for `UNX-P0`–`UNX-P9` is merged and all eighteen owner
decisions (`UNX-D1`–`UNX-D18`) were answered on 2026-11-24; real-run
acceptance verification remains pending *(reconciled 2026-12-02: the original
2026-11-23 note "plan only. No code, test or endpoint exists for any `UNX`
phase. Ten owner decisions (`UNX-D1`–`UNX-D10`) are open" contradicted the
section 3 status board and line 548 above; see [`../qa/real-run/README.md`](../qa/real-run/README.md)
and [`universal-nxm/10-handoff-and-next-steps.md`](universal-nxm/10-handoff-and-next-steps.md))*.

**Exit gates:** one per phase, listed in
[`universal-nxm/09-roadmap-goals-and-tasks.md`](universal-nxm/09-roadmap-goals-and-tasks.md).
Start reading at [`universal-nxm/README.md`](universal-nxm/README.md).

---

## 7. What the desktop app is for

The default desktop app is NEXUS Desktop: the React interface in `claude-ui/` and the Tauri 2 app in `claude-rust/` (see
[`../features/claude-desktop.md`](../features/claude-desktop.md)). New desktop work goes there. The older apps that this
section first described, the Electron Command Center, its Tauri port and NEXUS Studio, moved on 2026-11-24 to
`deprecated/desktop-electron`, `deprecated/desktop-rust` and `deprecated/nexus-desktop`. They still build and are tested
in CI, but they get no new features and are not shipped (see [`../../deprecated/README.md`](../../deprecated/README.md)).

The desktop apps form the control plane for all of the above:

- **Models** — see everything you already own, filter by convertibility, add it to
  a topology, or plan a pull from Ollama / Hugging Face / Mamba / ternary.
- **Swarm graph** — declare MoE routing, cluster shards, conversion stage, runtime
  backend and the OpenAI-compatible sink, then validate the graph before running.
- **Chat** — talk to the proxy or native runtime with synced Mode (1–4) × Low–Ultra Auto-Run bars, tools, X-Ray, and airlock controls one click away.
- **Overview / Settings & Developer Control Plane** — supervisor state, logs, themes, preferences, live `/nexus/config` + `/v1/nexus/runtime/config` dials, Reset Defaults, and Config Diff Inspector.
- **“Tune for my device” (N9 / M9 analytic preflight + hardware benchmark link)** — Studio Tab 04 + `/v1/nexus/tune-for-device` evaluate all 16 `(mode, tier)` candidates against RAM/storage/CPU/GPU bounds, apply feasible profiles, and refuse impossible claims (`NOT_FEASIBLE_ON_THIS_PROFILE`); repeated real-checkpoint tok/s measurement depends on live model benchmarks.

The Rust/Tauri shell exists so the same UI can ship ~10 MB instead of ~90 MB and
call `nexus-ir` in-process instead of shelling out.

---

## 8. Honesty rules for this repository

1. A feature is "done" only when its tests run in CI **and** the docs say what it
   does not do.
2. No performance or quality claim without a committed, reproducible artefact.
3. Scaffolding is labelled scaffolding — `desktop/rust` (now `deprecated/desktop-rust`) pure-Rust backend logic passes `12/12` headless unit tests while Vite/WebKitGTK GUI bundling, MoE/SSM post-hoc conversion, and the public ternary registry remain incomplete.
4. The coverage gate (`scripts/coverage-audit.py`) fails the build if a feature
   loses its documentation or its tests.
