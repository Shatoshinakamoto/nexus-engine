# Native Qwen3.5 / Qwen3.6: Gated DeltaNet (NRT-3)

*Added 2026-12-01 (thread "Build full native NEXUS runtime").*

Code:

- `crates/nexus-runtime/src/gated_delta.rs`: the token step.
- `engine.rs`: the layer, gated attention and the shared-expert gate.
- `tokenizer.rs`: the `qwen35` pre-tokenizer.
- `crates/nexus-ollama/src/arch.rs` and `compiler.rs`: conversion.

## 1. Overview

Qwen3.5 and Qwen3.6 (GGUF architectures `qwen35` and `qwen35moe`) mix two kinds of layers:

- **Gated DeltaNet linear-attention layers:** three of every four.
- **Gated full-attention layers:** every fourth.

Until now the converter refused these files, so the model could only run through Ollama or llama.cpp. They now load and run in the native engine, from a GGUF directly or from a compiled `.nexus`.

## 2. How it works

```mermaid
flowchart LR
  X[hidden] --> N1[attn_norm]
  N1 -->|3 of 4 layers| G[Gated DeltaNet]
  N1 -->|every 4th| A[gated attention]
  G --> R1[+ residual]
  A --> R1
  R1 --> N2[post_attention_norm] --> F[SwiGLU or MoE + gated shared expert] --> R2[+ residual]
```

### Gated DeltaNet layer (`gdn_step`)

Each sequence keeps two small states per layer:

- a convolution history of `K-1` inputs;
- one `head_k_dim x head_v_dim` matrix `S` per value head.

For each token:

1. `q|k|v` goes through a causal depthwise convolution and SiLU.
2. `q` and `k` are L2-normalised, and `q` is scaled by `1/sqrt(dk)`.
3. `beta = sigmoid(b)` and `g = A * softplus(a + dt_bias)`.
4. The delta rule updates the state: `S = exp(g) S`, then `S += k (beta (v - S^T k))^T`.
5. The output is `o = S^T q`.
6. Finally, `o` passes an RMS norm gated by `SiLU(z)`.

The state does not grow with the context. For Qwen3.5-0.8B it is about 20 MB per sequence.

### Gated attention

- `q_proj` yields `[q | gate]` per head.
- Q and K are normalised, and NeoX RoPE is applied to the first `rope.dimension_count` dims. That is 64 of 256 for the 0.8B. llama.cpp's IMROPE equals this for text.
- The attention output is multiplied by `sigmoid(gate)`.

### Conversion

The converter splits the fused llama.cpp tensors along the rows where they were concatenated:

- `attn_qkv_gate` = `[qkv | z]`;
- `ssm_beta_alpha` = `[beta | alpha]`.

The separate-tensor layout (`attn_qkv`, `attn_gate`, `ssm_beta`, `ssm_alpha`) is read as well. Other details:

- `post_attention_norm` is the pre-FFN norm.
- The multi-token-prediction block (`nextn_predict_layers`) is left out of the forward graph.
- Value heads use llama.cpp's tiled order: value head `j` uses key head `j % k_heads`.

### MoE (`qwen35moe`)

Routing is softmax top-k with renormalisation. The shared expert is scaled by `sigmoid(w . x)` from `ffn_gate_inp_shexp`.

### Other pieces

- **Pre-tokenizer:** the `qwen35` pre-tokenizer keeps combining marks inside words.
- **Prefix cache:** it is off for these models, as for every model with recurrent state.
- **Batched prefill (BSL-4, 2026-12-13):** prompts take the shared-weight batched pass; the recurrence runs per token
  in order, so results are bit-identical. Drafting (opt-in) and the MTP block: [MTP drafter](mtp-drafter.md).

## 3. How it is secure

| Threat | Control | Reference |
|---|---|---|
| Malformed geometry sizing allocations | `GatedDeltaSpec::is_valid` bounds heads (k <= 256, v <= 512, v a multiple of k), head sizes (<= 1024), and the conv kernel (2..=16), at conversion, at load and in every step | CWE-190, CWE-400 |
| Wrong-sized tensors | fused splits must add up exactly to the source rows; at load, every DeltaNet tensor length and projection row count is checked; each step checks every buffer length before indexing and writes nothing on error | CWE-20, CWE-125, CWE-787 |
| Unstable decay | `A` must be finite and not positive, so `exp(A softplus(.))` stays in `(0, 1]`; softplus has no overflow | CWE-754 |
| Silent model change | unknown tensors are still refused; Qwen3-Next (`qwen3next`, grouped `ssm_ba`) stays refused with a clear reason instead of being guessed | CWE-754, NIST SI-10 |
| Supply chain | the test model is pinned by Hub revision and SHA-256 in `scripts/real/models.lock.json` | CWE-494, NIST SI-7 |

## 4. How to use it

```
python3 -I scripts/real/fetch_models.py fetch qwen35-0.8b-gguf
nexus-runtime run "$NEXUS_REAL_MODELS/qwen35-0.8b-gguf/Qwen3.5-0.8B-Q8_0.gguf" --chat --prompt "What is 17 + 25?" --temp 0
# or ollama:<qwen3.5 tag> / lmstudio:<path> / a compiled .nexus
```

## 5. Dependencies

No new dependency. The test model is `ggml-org/Qwen3.5-0.8B-GGUF` at revision `1c0b5292`: Apache-2.0, 834 MB, Q8_0.

## 6. Limitations and known risks

- **Qwen3-Next (`qwen3next`) is still refused.** Its `ssm_ba` tensor is in the per-key-head grouped order, which the converter does not split yet.
- **Grouped value-head order is not detected.** A `qwen35*` file written by a converter that keeps the grouped order is read as tiled. Every llama.cpp conversion uses tiled, and for models with as many value heads as key heads (0.8B) the two orders are the same.
- **Batched prefill since 2026-12-13 (BSL-4).** A 709-token prompt on the 0.8B went from 30.7 s to 11.2 s on the cloud
  test box; the DeltaNet recurrence itself still runs one token at a time inside the batch.
- **Vision input is not used.** The `mmproj` vision tower of Qwen3.5 is not used; text only.
- **The MoE path (`qwen35moe`) is tested on synthetic files in the cloud and on the real Qwen3.5-35B-A3B Q4_K_M on the
  owner's PC (CPU, 2026-12-02):** about 1 s per token, peak working set 52 GB (K-quant tensors are widened in RAM). No
  float64 reference comparison exists for the 35B yet. Its thinking text often ends with a stray `.cw`
  before `</think>` ("42.cw", "Berlin.cw"). This comes from the model file, not from NEXUS: llama.cpp writes the same
  `.cw` from the same Q4_K_M file, and `.c` wins by a clear margin (3.07 logits), so it is not a rounding tie. The
  answer after `</think>` is clean. Run [`2026-12-06_044324Z`](../../HistoryTest/runs/2026-12-06_044324Z_runtime-qwen35-35b-trace_3ec160b/RUN.md).
- The 35B opens chat replies with a `<think>` block by default, so a short `max_tokens` can end inside the thinking.

## 7. Troubleshooting

| Symptom | Fix |
|---|---|
| `missing or out-of-range Gated DeltaNet (ssm.*) metadata` | The file lacks `ssm.group_count`, `ssm.time_step_rank`, `ssm.state_size`, `ssm.inner_size` or `ssm.conv_kernel`; re-convert with a current llama.cpp. |
| `fused DeltaNet input ... has shape` | The file's rows do not match its declared heads; the file is damaged or from an unknown converter. |
| `architecture 'qwen3next' ...` | Qwen3-Next is not supported yet; use a Qwen3.5 / Qwen3.6 file. |

## 8. Test evidence

- Owner's PC, real Qwen3.5-35B-A3B (Q4_K_M, SHA-256 checked): [`2026-12-02_024142Z_runtime-qwen35-35b_7d98355`](../../HistoryTest/runs/2026-12-02_024142Z_runtime-qwen35-35b_7d98355/RUN.md)
  (fail: the chat check's 24-token budget ended inside the thinking block; "Paris" completion and state reset passed),
  then [`2026-12-02_030144Z_runtime-qwen35-35b_6aac4f2`](../../HistoryTest/runs/2026-12-02_030144Z_runtime-qwen35-35b_6aac4f2/RUN.md)
  (pass, 3 of 3: thinks through 17 + 25 and answers "42", 183 tokens in 183 s). 0.8B with the new check:
  [`2026-12-02_025644Z_runtime-qwen35_7d98355`](../../HistoryTest/runs/2026-12-02_025644Z_runtime-qwen35_7d98355/RUN.md).

[`HistoryTest/runs/2026-12-01_112113Z_runtime-qwen35_632b2e8`](../../HistoryTest/runs/2026-12-01_112113Z_runtime-qwen35_632b2e8/RUN.md): 7 of 7.

Regression of the converter and runtime with the real-model test included: [`2026-12-01_145006Z_runtime_632b2e8`](../../HistoryTest/runs/2026-12-01_145006Z_runtime_632b2e8/RUN.md), 931 passed, 0 failed.

- **Real Qwen3.5-0.8B:**
  - "The capital of France is" gives " Paris.";
  - chat "17 + 25" gives "42";
  - reset and fresh states are identical;
  - the last-token logits match an independent float64 NumPy implementation of the Hugging Face formulas to 1e-5 (largest logit 14.85; `artifacts/qwen35_ref.py`).
- **Synthetic `qwen35` / `qwen35moe`:**
  - layer kinds are right and the nextn block is left out;
  - the fused and separate layouts give identical logits;
  - compiled and direct loads agree;
  - the state carries context.
