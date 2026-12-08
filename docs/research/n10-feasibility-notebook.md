# N10 / M10 Living Feasibility Notebook: Large-Model Interactive Inference on Modest Hardware

- **Milestone / Roadmap IDs**: `N10` / `M10` ([`NXLLM-ROADMAP.md`](../roadmap/NXLLM-ROADMAP.md) §6, [`PROJECT.md`](../../PROJECT.md) `M10`, [`ROADMAP_STATUS.md`](../ROADMAP_STATUS.md) §Next Priorities #4)
- **Current Cycle Date**: `2026-11-25` (Baseline Cycle 1)
- **Next Scheduled Review**: Next major runtime / `.nxm` v2.1 milestone or earlier upon any trigger listed in §7

---

## 1. Purpose & Epistemic Rules

This living notebook operationalizes the **N10 / M10 north-star research loop**: revisiting how high-quality, large-parameter models can approach interactive usability on consumer and workstation hardware without ever conflating theoretical roofline bounds with measured product benchmarks, and without mistaking *"not feasible on this profile with today's methods"* for *"never possible."*

Every entry in this notebook obeys four rules:
1. **Separate analytic bounds from measured runs**: Analytic numbers from `evaluate_device_tune` (`analytic_optimistic_tps_bound`) are labeled **Analytic Bound**, never **Measured Throughput**.
2. **State exact metric definitions**: Never cite `"tok/s"` without specifying single-stream decode vs. batched aggregate throughput, context length, active parameter count, quantization format, and quality delta budget.
3. **Preserve negative results**: Failed shortcuts and disproved hypotheses stay dated in §6 so future cycles do not re-spend engineering effort on already-falsified ideas.
4. **Attach falsification criteria**: Every candidate research avenue in §7 specifies an explicit pass/fail measurement gate.

---

## 2. Precision Taxonomy: What "Usable Interactive Inference" Means

| Dimension | Metric | Why Ambiguity Misleads |
|---|---|---|
| **Single-User Decode Speed** | Output `tok/s` at `batch = 1` after prefill | Aggregate `batch = 64` throughput cannot make a single interactive coding/chat stream faster. |
| **Time to First Token (`TTFT`)** | Milliseconds from request receipt to first token at stated prompt length (`4K`, `32K`, `128K`) | Prefix reuse (`ContextPacker` `prefix_hash`) and Airlock (`> 85%` tool dump reduction) cut `TTFT` dramatically without changing raw per-token weight bandwidth. |
| **Total vs. Active Parameters** | $P_{\text{total}}$ vs. $P_{\text{active}}$ per token (for example `30B-A3B` or `600B-A37B`) | Single-token memory-bandwidth demand scales with **bytes read per token** ($\approx P_{\text{active}} \cdot b_{\text{eff}} / 8$ when non-active experts are not touched), whereas total residency scales with $P_{\text{total}}$ unless cold experts stream from fast storage. |
| **Quality Preservation Budget** | Perplexity delta ($\Delta \text{PPL}$), layer cosine similarity, and task pass-rate delta vs. source checkpoint | Compressing a checkpoint to 1.58-bit or pruning layers without measuring quality against the actual source checkpoint hides silent capability collapse. |

---

## 3. Dated Roofline Baseline (`2026-11-25`)

For `batch = 1` autoregressive decoding where every active weight byte is read once per generated token and cache reuse across consecutive tokens is negligible, the optimistic memory-bandwidth roofline bound is:

$$\text{TPS}_{\text{roofline}} \le \frac{B_{\text{mem}}}{W_{\text{active\_bytes}} + \text{KV}_{\text{bytes\_per\_step}}}$$

### 3.1 Representative Hardware Bandwidth Profiles

| Profile Tier | Representative Memory / Storage Hierarchy | Effective Sequential Read Bandwidth ($B_{\text{mem}}$) | Hard Residency Ceiling |
|---|---|---|---|
| **Modest Consumer Laptop (DDR4/DDR5 CPU)** | `16–32 GB` dual-channel DDR4/DDR5 + PCIe Gen4 NVMe | `35–75 GB/s` RAM · `3.5–6.5 GB/s` NVMe | `~12–24 GB` usable RAM |
| **Prosumer Desktop + Single 24 GB GPU** | `64 GB` DDR5 (`~80 GB/s`) + PCIe 4.0 x16 (`~24 GB/s` sustained) + `24 GB` GDDR6X (`~936 GB/s`) | `~936 GB/s` in-VRAM · `~24 GB/s` PCIe spill · `~80 GB/s` host CPU | `~20–22 GB` usable VRAM |
| **High-Bandwidth Unified Memory Workstation** | `128–192 GB` unified LPDDR5X / M-series Ultra | `400–800 GB/s` unified memory | `~96–160 GB` usable unified RAM |
| **Multi-Node LAN / Thunderbolt P2P Swarm** | $N$ consumer nodes (`1–10 GbE` LAN `0.11–1.1 GB/s`, or TB4/USB4 `~2.5–3.5 GB/s`) | Local VRAM/RAM per shard, bounded by per-layer activation RTT (`0.2–2 ms`/hop) | Sum of per-node disjoint shard budgets |

### 3.2 Analytic Upper Bounds vs. `100 tok/s` Target (`batch = 1`, `4K` context)

| Model Class | Active Weight Bytes / Token | Consumer DDR5 (`75 GB/s`) Analytic Bound | Single `24 GB` GPU (`936 GB/s`) Analytic Bound | Unified `192 GB` (`800 GB/s`) Analytic Bound | `2026-11-25` Feasibility Verdict (`100 tok/s` target) |
|---|---|---|---|---|---|
| **Dense `3B` (`Q4_0` / `1.58-bit`)** | `~1.7 GB` (`Q4_0`) · `~0.65 GB` (`1.58-bit`) | `44–115 tok/s` | `> 400 tok/s` (fits VRAM) | `> 400 tok/s` | **Feasible now** on GPU/Unified; achievable on fast CPU only with SIMD/speculative decoding and low-bit weights. |
| **Dense `8B` (`Q4_0` / `1.58-bit`)** | `~4.5 GB` (`Q4_0`) · `~1.7 GB` (`1.58-bit`) | `16–44 tok/s` | `~200 tok/s` (fits `24 GB` VRAM) | `~175–450 tok/s` | **Feasible now** on `24 GB` GPU or high-BW unified memory; **bandwidth-limited (`< 50 tok/s`)** on dual-channel DDR5 CPU alone without multi-token speculation. |
| **Sparse MoE `30B-A3B` (`Q4_0`)** | `~17 GB` total · `~1.8 GB` active/step | `~41 tok/s` (fits `32 GB` RAM) | Fits `24 GB` VRAM tightly (`~350+ tok/s` if all experts resident) | `> 350 tok/s` | **Feasible now** on `24 GB` VRAM / Unified; `30–50 tok/s` CPU ceiling unless paired with `2–3x` speculative acceptance. |
| **Sparse MoE `600B-A37B` (`Q4_0` / `1.58-bit`)** | `~330 GB` (`Q4_0`) / `~125 GB` (`1.58-bit`) total · `~21 GB` (`Q4_0`) / `~8 GB` (`1.58-bit`) active/step | **Does not fit RAM**; NVMe spill (`6 GB/s`) caps at **`0.3–0.75 tok/s`** | **Does not fit `24 GB` VRAM** | `1.58-bit` fits `192 GB` unified (`~80–95 tok/s` analytic ceiling before kernel overhead) | **Not feasible on modest single consumer RAM/GPU (`NOT_FEASIBLE_ON_THIS_PROFILE`)**. Requires either ultra-high-BW `>= 192 GB` unified memory + distilled `1.58-bit` weights + speculative decoding, or multi-node high-VRAM pipeline/expert parallelism. |
| **Dense `600B` (`Q4_0` / `1.58-bit`)** | `~330 GB` (`Q4_0`) · `~119 GB` (`1.58-bit`) active **every** step | `< 0.05 tok/s` (NVMe-bound) | Impossible on single `24 GB` GPU (`11.9 TB/s` needed at `1.58-bit` for `100 tok/s`) | `~6.7 tok/s` even at `800 GB/s` `1.58-bit` | **Hard physical bandwidth wall on single workstation**: `100 tok/s` dense `600B` demands `>= 12 TB/s` aggregate HBM/VRAM bandwidth (multi-accelerator server cluster). |

---

## 4. What Is Feasible and Verified in `nexus-engine` Today (`2026-11-25`)

1. **Middleware Prompt & Context Compression (`Track 1`, Shipped & Verified)**:
   - `nexus-store` Hybrid Tool Router (`>= 90%` schema reduction), `nexus-airlock` (`> 85%` raw tool payload reduction + `NX-P5` verbatim compiler/test diagnostic extraction), `nexus-packer` (`prefix_hash` KV-cache prefix stabilization + `NX-P4` stage-filtered P2P-AI ToolCards `<= 1.2x` single-copy budget).
   - **Impact on perceived speed**: Reduces prefill token count by `5x–20x` on tool-heavy agentic turns without altering model weights.
2. **Zero-Copy `.nexus` v1 & Streaming `.nxm` v2 Container Loading (`Track 2`, Fixture-Verified)**:
   - `UniversalContainer::open` (`UNX-FMT-02` / `UNX-CON-13`) memory-maps `.nexus` v1 and `.nxm` v2 files with a `16 MiB` metadata ceiling (`UNX-GAP-04`) and `256 KiB` constant streaming compilation memory.
   - Genuine forward-pass execution verified on synthetic fixtures across all four architectures: Dense GQA+RoPE+SwiGLU, Sparse Top-$k$ MoE (skipping inactive experts), Mamba/SSM ($O(1)$ recurrent state across sequence lengths), and Hybrid Attention+SSM.
3. **Honest Analytic Device Preflight (`evaluate_device_tune`, Shipped)**:
   - `/v1/nexus/tune-for-device` computes `analytic_optimistic_tps_bound`, separates theoretical bounds from measured runs, and returns `NOT_FEASIBLE_ON_THIS_PROFILE` with explicit RAM/VRAM/storage bottleneck explanations for impossible targets such as `600B @ 100 tok/s` on consumer hosts.

---

## 5. What Remains a Hard Limit Today (`2026-11-25`)

1. **Memory-Bandwidth Lower Bound on Active Weights**: No runtime schedule, mmap trick, or container layout can read `8–330 GB` of unique active parameters per token across a `6 GB/s` NVMe drive or `75 GB/s` DDR5 bus at `100 tok/s`. Either **bytes read per output token** must drop (via true conditional sparsity $P_{\text{active}} \ll P_{\text{total}}$, ultra-low-bit quantization, or multi-token speculative acceptance $\alpha > 1$) or **aggregate memory bandwidth** must scale across multiple high-bandwidth devices.
2. **Structural Sparsity & SSM Conversion Require Distillation/Training**: Rewriting a dense Transformer checkpoint into an MoE or Mamba/SSM file without distillation destroys model quality (`NXLLM-ROADMAP.md` §6 `N5`).
3. **PCIe / Network Interconnect Latency**: Summing VRAM across mixed consumer GPUs over PCIe or across `1 GbE` LAN peers does not create unified HBM; per-layer synchronization latency (`0.2–2 ms` on LAN) caps pipeline-parallel single-stream `tok/s` unless activation transfers are amortized across speculative draft trees or coarse layer blocks.

---

## 6. Dated Log of Negative Results & Rejected Shortcuts

| Date | Hypothesis / Shortcut Tested | Outcome & Why It Failed | Retained Lesson |
|---|---|---|---|
| `2026-11-20` | **Host-to-GPU per-call WGPU buffer allocation for Q8/ternary matvec** | **Falsified / Bottlenecked**: Allocating and copying weight staging buffers per matvec made single-tensor GPU dispatch slower than AVX2 CPU SIMD and hit `maxStorageBufferBindingSize` on large tensors (`20261120-gpu-timing-source-addendum.md`). | GPU execution requires persistent pre-uploaded device buffers (`PreparedGpuQ8`), fused dequant-matvec kernels, and full-layer residency rather than isolated host-roundtrip matvecs. |
| `2026-11-20` | **Post-training Absmean `1.58-bit` ternary quantization applied blindly to already-`Q4_K_M` GGUF weights without calibration** | **Degraded quality on small checkpoints**: Compounding `Q4_K` quantization noise with uncalibrated ternary rounding degraded coherence on sensitive projections (`embed_tokens`, `lm_head`, norms). | Keep embeddings/norms/head in `F16`/`Q8_0` (`HybridTiered`) and require quantization-aware training (QAT) or activation-calibrated distillation before claiming ternary parity on real checkpoints. |
| `2026-11-24` | **Treating `GpuCompute` tier-plan labels as proof of GPU forward execution** | **Rejected as misleading**: Planning assignments without end-to-end device kernels overstated readiness (`nexus-runtime.md` §1). | Runtime responses and benchmarks must report the **actual** executed backend (`cpu_simd` vs. `hybrid_q8_gpu` matvec counts), never planned tier labels. |
| `2026-11-25` | **Trusting model prose `"All tests passed"` claims in multi-OS P2P-AI flows** | **Rejected (`CWE-345`)**: Models frequently summarize intent as outcome when one OS copy (`windows`) was skipped or failed. | Enforced `evaluate_task_contract` (`NX-P7`): any `"done"` claim without latest SHA-256 gateway receipts for every `targets.required` copy is reported `"unproven"`. |

---

## 7. Falsifiable Experiments & Review Triggers for Cycle 2

### 7.1 Concrete Falsifiable Experiments

| ID | Experiment | Hypothesis | Falsification / Pass Gate |
|---|---|---|---|
| `EXP-N10-01` | **Self-Speculative / Draft-Model Tree Verification on Sparse MoE (`30B-A3B`)** | Verifying $K = 5$ draft tokens in one batched MoE target pass amortizes active expert weight reads by `2.2x–3.0x` on DDR5 CPU / `24 GB` GPU at temperature `0`. | **Pass**: Exact greedy token parity (`0` token divergence) against non-speculative decoding AND measured median `tok/s` speedup `>= 1.8x` across 50 prompts (`p50`/`p95` recorded via `benchmark-native.py`). **Falsified** if acceptance rate `< 0.45` or verification memory bandwidth negates wall-clock gain. |
| `EXP-N10-02` | **Hot-Expert RAM Pinning + Cold-Expert NVMe Prefetch on MoE Checkpoints** | Power-law expert activation skew allows pinning the top `25–35%` most-visited experts in RAM/VRAM while prefetching lookahead-routed experts (`nexus-ir` Lookahead Router) asynchronously. | **Pass**: `>= 80%` cache hit rate on real coding prompts with `< 15%` p95 token-latency tail vs. full-RAM residency. **Falsified** if expert routing entropy causes frequent synchronous NVMe stalls (`p95` token latency `> 3x` `p50`). |
| `EXP-N10-03` | **Calibrated Mixed-Precision `.nxm` v2 (`Q8_0` Attention/Head + `Q4_0`/Ternary FFN) Fidelity Gate** | Preserving `Q8_0`/`F16` on `attn_qkv`, `attn_out`, norms, and `lm_head` while compressing FFN `gate/up/down` bounds perplexity delta on a real `3B–8B` checkpoint. | **Pass**: $\Delta \text{PPL} \le +0.35$ vs. source GGUF on held-out WikiText/code corpus with committed `HistoryTest/` bundle. **Falsified** if $\Delta \text{PPL} > +0.35$ without QAT/distillation. |
| `EXP-N10-04` | **Full-Layer Resident WGPU `Q4_0` / `Q8_0` Decode Pipeline vs. CPU AVX2** | Eliminating per-op host readbacks by keeping hidden-state activations on GPU across all transformer layers beats AVX2 CPU decode by `>= 3x` on a real discrete GPU. | **Pass**: Max logit absolute error `< 1e-2` vs. CPU reference AND `>= 3.0x` median decode `tok/s` on hardware. **Falsified** if shader dispatch/synchronization overhead keeps speedup `< 1.2x`. |
| `EXP-N10-05` | **Coarse Stage-Sharded LAN Pipeline with Speculative Multi-Token Amortization (`P2PG` / Swarm)** | Sending $K$-token speculative draft batches across 2–4 LAN nodes once per contiguous layer block (`[0..L/2)`, `[L/2..L)`) hides `0.5 ms` LAN RTT. | **Pass**: `2`-node LAN split runs a model exceeding single-node VRAM at `>= 60%` of ideal per-device bandwidth limit. **Falsified** if per-step network RTT dominates (`< 20%` of per-device roofline). |

### 7.2 Mandatory Early-Review Triggers

Re-open and update this notebook ahead of schedule whenever any of the following occurs:
1. A real-checkpoint native GPU forward pass lands in `crates/nexus-runtime` (`N3` / `N9`).
2. A new native `1.58-bit` / `2-bit` pretrained open-weight model family (`>= 7B` or MoE) releases public weights where ternary is native rather than post-training quantized.
3. Consumer CXL / LPDDR6 / CAMM2 / next-gen unified-memory workstations cross `>= 250 GB/s` mainstream desktop RAM bandwidth or `>= 64 GB` consumer discrete GPU VRAM.
4. `HistoryTest/` records the first multi-round `benchmark-native.py` / `benchmark-http.py` hardware comparison bundle on the project owner's workstation.

---

## 8. Cycle 2 Implementation Progress (`2026-11-26`)

1. **`EXP-N10-01` Speculative Draft-Verify Token Verifier (`crates/nexus-runtime/src/speculative.rs`)**:
   - Implemented exact greedy (`temperature == 0.0` argmax token parity) and stochastic rejection sampling (`min(1, p_target(t) / p_draft(t))` with normalized residual recovery `(p_target - p_draft)_+`, Leviathan et al. 2023 / Chen et al. 2023) plus `estimate_speculative_speedup(draft_k, mean_acceptance_rate, draft_to_target_cost_ratio)`.
   - **Honest verification boundary**: Mathematical distribution soundness, zero greedy token divergence, and NaN/Inf fail-closed checks are implemented in source (`speculative.rs`), while wall-clock `tok/s` speedup on real `30B-A3B` MoE checkpoints remains pending multi-round hardware runs via `scripts/benchmark-native.py`.
2. **`EXP-N10-03` Native Dual-Payload `.nxm` v2 Fidelity Reports (`crates/nexus-ollama/src/compile_nxm_v2.rs`, `UNX-CON-13`)**:
   - Compiled `.nxm` v2 containers now record per-tensor cosine similarity and MSE in `SEG 0` (`nxm_compile_fidelity`) alongside packed `U8` native quantized slots (`Ternary2Bit`, `Q8_0`, `Q4_0`) and F16 companions, enabling reproducible fidelity comparison before and after calibration on real checkpoints.

---

## 9. Cycle 3 Review (`2026-12-08`)

New measured evidence since Cycle 2, with what it changes. Every row names its archived run.

| Evidence | Result | What it changes |
|---|---|---|
| N1 fidelity, Qwen2.5-0.5B (`2026-12-07_222303Z_nxllm-n1-fidelity_a8cfb94`) | Q8_0 lossless, Q4_0 +11.6% perplexity, post-training ternary unusable (perplexity 22,567 to 1,085,088) | Hard limit 5 stands: ternary needs models trained for it. `EXP-N10-03` should test FFN-only Q4_0 next, not ternary. |
| N5 studies, SmolLM2-135M (`2026-12-08_110502Z_nxllm-n5-studies_1fe26f0`) | Dense-to-MoE by clustering: 3.17x perplexity at 50% FFN (fails +5%). Attention-to-recurrence: +0.87% (1 layer), +2.42% (3 layers), +11.4% (10 layers) | Post-hoc MoE is not a path to fewer active bytes for SwiGLU models. Partial attention-to-recurrence is a candidate for long-context memory, pending a long-context recall test and a recurrent decode path. |
| N9 measured tune, Qwen3-0.6B (`2026-12-08_123341Z_nxllm-n9-measured-tune_76c9f24`) | Measured 23-25 tok/s vs analytic recommendation ~143 tok/s (mamba_hybrid, not runnable for the model) | Analytic bounds are for rejecting impossible targets only. Every recommendation must be measured before it is shown as a choice. |
| `.nxm` v2.1 reader fix (`2026-12-08_110000Z_nxm-v21-reader_fa2ceb9`) | The 671B linked composite opens again | Out-of-core 671B experiments (`EXP-N10-02`) are unblocked on the owner's PC. |

Backlog refresh: `EXP-N10-02` and the N3 decode comparison run on the owner's PC (single PC pass). A new
experiment, `EXP-N10-06`, asks whether attention-to-recurrence on 3 of 30 layers keeps long-context recall (pass:
needle-in-a-haystack at 4K within 2 points of dense). The north-star goal is unchanged: `600B @ 100 tok/s` stays
`NOT_FEASIBLE_ON_THIS_PROFILE` on every single host measured so far.
