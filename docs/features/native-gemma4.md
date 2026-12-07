# Native Gemma 4 E2B/E4B and 26B-A4B (NRT-3)

*Added 2026-12-06 (thread "Build full native NEXUS runtime").*

Code:

- `crates/nexus-runtime/src/engine.rs`: per-layer embeddings (`prepare_ple`, `apply_ple`), KV-shared layers
  (`attn_prepare`, `attn_attend`), the 26B-A4B feed-forward (`run_gemma4_moe_ffn`) and the load-time checks.
- `crates/nexus-ollama/src/arch.rs`: `ArchVariant::ple_dim`, `kv_shared_from`, `kv_source_layer`, the tensor-name
  mappings and the fused `ffn_gate_up_exps` slab (`PackedExperts::gate_up`).
- `crates/nexus-ollama/src/compiler.rs`: splits each expert of a fused slab into `gate_proj` and `up_proj`.
- `crates/nexus-ollama/src/synth.rs`: `build_synthetic_gemma4_moe_gguf`, a tiny model with the 26B-A4B layout.

## 1. Overview

The dense Gemma 4 models (12B, 31B) already ran natively. The other Gemma 4 releases were refused by name:

- **E2B / E4B** add *per-layer embeddings* (PLE) and *KV-shared layers*.
- **26B-A4B** adds a routed expert block (128 experts, 8 used per token) beside the dense MLP of every layer.

All three now load from a GGUF directly (or a compiled `.nexus`) and run in the native engine.

## 2. How it works

### Per-layer embeddings (E2B / E4B)

For token `t` at layer `l` (width `P` = 256, `L` layers, hidden `H`):

```
ple_l = ( RMSNorm(W_model_proj . (emb_t * sqrt(H)) / sqrt(H))_l * w_proj_norm  +  E_ple[t]_l * sqrt(P) ) / sqrt(2)
```

After each layer's FFN residual: `x += RMSNorm_post(W_proj (gelu_tanh(W_gate x) * ple_l))`, then the layer output
scale. The per-layer inputs are built once per token (`prepare_ple`) and kept with the token's position in the state;
`apply_ple` refuses a stored position that does not match (fail closed).

### KV-shared layers (E2B / E4B)

With `attention.shared_kv_layers = S`, the last `S` layers have no K/V projections. A shared sliding layer reads the
cache of the last sliding layer with its own K/V; a shared global layer reads the last global one
(`ArchVariant::kv_source_layer`). Shared layers keep no cache of their own, so the KV memory of E2B drops from 35
layers to 15.

### 26B-A4B feed-forward

```mermaid
flowchart LR
  X[x after attention] --> N1[ffn_norm] --> D[dense GeGLU MLP] --> P1[post_ffn_norm_1] --> S((+))
  X --> R[RMS without weight * router_scale / sqrt H] --> RT[router: softmax, top 8, renormalise]
  X --> N2[pre_ffn_norm_2] --> E[8 experts: GeGLU, times weight and expert_scale] --> P2[post_ffn_norm_2] --> S
  RT --> E
  S --> PF[post_ffn_norm] --> A[x + ...]
```

This matches llama.cpp `llm_build_gemma4` and Hugging Face `Gemma4TextDecoderLayer`. The GGUF stores each layer's
experts as one fused slab `ffn_gate_up_exps` `[experts, 2 x 704, 2816]`, gate rows first; the converter borrows each
expert's two halves in place as separate `gate_proj` / `up_proj` tensors (they fall on quantisation-block boundaries,
which is checked). The router scale, per-expert output scale and the three extra norms map to the roles `router_scale`,
`expert_scale`, `post_ffn_norm_1`, `pre_ffn_norm_2` and `post_ffn_norm_2`.

## 3. How it is secure

| Threat | Control | Reference |
|---|---|---|
| Malformed PLE geometry sizing allocations or indexing | PLE width bounded to 4096 and checked against the three model-level tensors at conversion; every PLE tensor shape checked at load before any token runs | CWE-20, CWE-125, CWE-190 |
| A shared layer reading the wrong or a missing cache | at load, a shared layer must have no K projection and its source must be an earlier layer of the same kind with its own K/V; at run time the source must not be after the current layer | CWE-125, CWE-664 |
| Half-converted or malicious MoE files | every MoE vector checked against the hidden size or the router's expert count, and every expert's three projections required, at load; router choices checked again before indexing | CWE-125, CWE-129, CWE-754, NIST SI-10 |
| A fused slab that does not split cleanly | odd row counts refused; the two halves must tile each expert exactly on block boundaries; duplicate roles refused | CWE-20, CWE-190, CWE-694 |
| Paths not built for these models | sliced (cube) passes are off for PLE models (cube refuses them with a clear error); a compressed KV store keeps E2B / E4B on the token path; the batched pass checks every per-item vector length and the router's choices before indexing | CWE-754, CWE-125, CWE-129 |
| Supply chain | test models pinned by Hub revision and SHA-256 in `scripts/real/models.lock.json`; the 26B is `large` (fetched only with `--allow-large`) | CWE-494, NIST SI-7 |

## 4. How to use it

```
python3 -I scripts/real/fetch_models.py fetch gemma-4-e2b-it-gguf
nexus-runtime run "$NEXUS_REAL_MODELS/gemma-4-e2b-it-gguf/gemma-4-E2B-it-Q4_0.gguf" --chat --prompt "What is the capital of France?" --temp 0

# 26B-A4B (15.8 GiB download):
python3 -I scripts/real/fetch_models.py fetch --allow-large gemma-4-26b-a4b-it-gguf
```

Tests: `crates/nexus-runtime/tests/gemma4_e2b_native.rs` (`NEXUS_REAL_GEMMA4_GGUF`, optional `NEXUS_GEMMA4_REF`,
`NEXUS_GEMMA4_TRANSCODE=f16`, `NEXUS_GEMMA4_MAX_REL`) and `gemma4_moe_synthetic.rs` (always runs; optional
`NEXUS_GEMMA4_MOE_OUT`, `NEXUS_GEMMA4_MOE_REF`). The float64 reference is `artifacts/gemma4_ref.py` in the runs below:
`python3 -I gemma4_ref.py MODEL.gguf "1,5,17" out.json` (F32, F16, BF16, Q8_0, Q4_0 tensors).

## 5. Dependencies

No new dependency. Test models: `ggml-org/gemma-4-E2B-it-GGUF` Q4_0 at revision `2a8538c2` (2.65 GiB) and
`unsloth/gemma-4-26B-A4B-it-GGUF` UD-Q4_K_M at revision `c099eb48` (15.8 GiB), both Apache-2.0.

## 6. Limitations and known risks

- **Default transcoding rounds the E2B PLE projection.** The BF16 `per_layer_model_proj` is transcoded to Q8_0 by
  default, which moves the logits by about 1.8e-3 of their range (same argmax everywhere); `QuantPolicy::F16` keeps it
  at F16 (6.5e-7).
- **Batched prefill for E2B / E4B since 2026-12-07; no cube passes.** The prompt runs through the batched pass: the
  per-layer inputs are built for the whole batch, and KV-shared layers attend with the cache length each token saw in
  its source layer, so no token sees a later one. Logits are bit-identical to the token path at every position
  ([`2026-12-07_080505Z_runtime-gemma4-batched_4a76a44`](../../HistoryTest/runs/2026-12-07_080505Z_runtime-gemma4-batched_4a76a44/RUN.md)). With the `Q4_0` multi-input kernel, a 146-token prompt runs in
  10.3 s instead of 19.3 s, and a 1,999-token sweep cycle in 144 s instead of 361 s ([`2026-12-07_085654Z_runtime-gemma4-batched_cfd17d0`](../../HistoryTest/runs/2026-12-07_085654Z_runtime-gemma4-batched_cfd17d0/RUN.md)) ([`2026-12-07_083516Z_runtime-q4-multi_1e5f2d5`](../../HistoryTest/runs/2026-12-07_083516Z_runtime-q4-multi_1e5f2d5/RUN.md)). A compressed KV store (`NEXUS_KV_STORE`
  other than f32) keeps these models on the token path. Since the same day the 26B-A4B layer (dense + experts) batches
  too: the dense branch and router read their weights once for the whole prompt, and each chosen expert once for all
  tokens routed to it; logits are bit-identical on the synthetic 26B layout
  ([`2026-12-07_205929Z_runtime-gemma4-batched_d763703`](../../HistoryTest/runs/2026-12-07_205929Z_runtime-gemma4-batched_d763703/RUN.md)). Its real-model speed is still to be measured on the PC. Cube
  refuses PLE models.
- **The real 26B-A4B has run on CPU only so far** (owner's PC, 2026-12-06): about 2 s per token after a 3-minute load,
  36 GiB peak working set (K-quant tensors are widened to Q8_0 in RAM). There is no float64 reference for it, because
  the reference does not read K-quants. It is compared with llama.cpp on the same file instead, and the tokens matched.
- **Vision and audio towers are not used.** Text only.
- **Chat prompt follows the file's template (2026-12-07).** The reply opens right after `<|turn>model\n`, as the
  canonical Gemma 4 template (2026-07-09) writes it; an empty thought channel (`<|channel>thought\n<channel|>`) is added
  only when the file's template writes that literal. Before this, the runtime always added it, and E2B then wrote its
  reasoning as plain text and used up the reply budget before answering (sweep runs
  [`2026-12-07_055305Z_runtime-sweep-http_80f9480`](../../HistoryTest/runs/2026-12-07_055305Z_runtime-sweep-http_80f9480/RUN.md)). After: E2B answers "Paris" directly
  ([`2026-12-07_070150Z_runtime-gemma4-template_e158430`](../../HistoryTest/runs/2026-12-07_070150Z_runtime-gemma4-template_e158430/RUN.md)). The 26B's own template is still to be checked on the PC.

## 7. Troubleshooting

| Symptom | Fix |
|---|---|
| `Gemma 4 per-layer embeddings without '...'` | The file lacks a PLE tensor; re-convert with a current llama.cpp. |
| `shared_kv_layers leaves fewer than two layers with their own K/V` | The metadata is damaged. |
| `Gemma 4 MoE layer N: ...` | A MoE tensor is missing or the wrong size; the file is damaged or from an unknown converter. |
| `fused expert slab ... does not split on block boundaries` | The expert width is not a multiple of the quantisation block; not a llama.cpp layout. |
| `sliced passes do not support per-layer-embedding models` | Use the normal (unsliced) run for E2B / E4B. |
| Replies start with reasoning in plain text and `<channel|>` | The prompt opened an empty thought channel the template does not have; update to e158430 or later. |

## 8. Test evidence

- **Real E2B, float64 reference, F16 transcode:**
  [`2026-12-06_104651Z_runtime-gemma4-e2b_3d6de58`](../../HistoryTest/runs/2026-12-06_104651Z_runtime-gemma4-e2b_3d6de58/RUN.md)
  (6 positions, worst 6.48e-7 of the logit range, same argmax, "Paris" completion and chat answer, repeatable);
  chat prompt [`2026-12-06_104958Z_runtime-gemma4-e2b_3d6de58`](../../HistoryTest/runs/2026-12-06_104958Z_runtime-gemma4-e2b_3d6de58/RUN.md)
  (25 positions, 2.38e-6).
- **Real E2B, default Q8_0 transcode:**
  [`2026-12-06_105016Z_runtime-gemma4-e2b_3d6de58`](../../HistoryTest/runs/2026-12-06_105016Z_runtime-gemma4-e2b_3d6de58/RUN.md)
  (1.78e-3, bound 5e-3 stated before the run).
- **Synthetic 26B-A4B layout vs float64 reference:**
  [`2026-12-06_110649Z_runtime-gemma4-moe_533da8d`](../../HistoryTest/runs/2026-12-06_110649Z_runtime-gemma4-moe_533da8d/RUN.md)
  (10 positions across the sliding window, worst 3.49e-6, same argmax).
- **Real 26B-A4B on the owner's PC (CPU, UD-Q4_K_M, SHA-256 checked before and after):**
  [`2026-12-06_203606Z_runtime-gemma4-26b-pc_3146d2b`](../../HistoryTest/runs/2026-12-06_203606Z_runtime-gemma4-26b-pc_3146d2b/RUN.md). "Paris", "42" and "Jupiter" answered on three chat prompts, with top-token
  margins of 14.5 to 19.7 logits. llama.cpp on the same file chose identical token ids every time.
- **After merging the grouped q/k/v latency change:** real E2B again 6.48e-7,
  [`2026-12-06_111942Z_runtime-gemma4-e2b_555e0bb`](../../HistoryTest/runs/2026-12-06_111942Z_runtime-gemma4-e2b_555e0bb/RUN.md).
- **Regression** (`nexus-runtime` + `nexus-ollama`, `--no-fail-fast`):
  [`2026-12-06_111727Z_runtime_555e0bb`](../../HistoryTest/runs/2026-12-06_111727Z_runtime_555e0bb/RUN.md), 1425 passed,
  14 failed: 12 are training / convert jobs refused by the free-space checks on the cloud box (3 GiB free under a
  16 GiB write floor), 2 are the known hard-link and symlink-as-root tests; none touch Gemma 4 (see the run's note).
