# Native LFM2: gated short convolutions (NRT-3)

*Added 2026-12-05 (thread "Build full native NEXUS runtime").*

Code:

- `crates/nexus-runtime/src/engine.rs`: `run_shortconv_block`, `load_shortconv_layer_weights`, the per-sequence conv
  window in `new_state`.
- `crates/nexus-ollama/src/arch.rs`: `LayerKind::ShortConv`, the `shortconv.*` tensor names, NeoX RoPE for `lfm2`.
- `crates/nexus-ollama/src/compiler.rs`: the final norm (`token_embd_norm`) becomes `output_norm`.
- `crates/nexus-runtime/src/tokenizer.rs`: the `lfm2` pre-tokenizer and the BOS that LFM2's chat template writes.

## 1. Overview

LFM2 (Liquid AI; GGUF architecture `lfm2`) is a hybrid text model. Most layers are **gated short convolutions**
(a 3-token causal depthwise convolution, gated before and after); the rest are ordinary grouped-query attention
layers. LFM2-350M has 16 layers: 10 short-conv and 6 attention (layers 2, 5, 8, 10, 12, 14). The converter used to
lack this layer, so LFM2 ran only through Ollama or llama.cpp. It now loads directly from a GGUF (or compiles to
`.nexus`) and runs in the native engine.

## 2. How it works

```mermaid
flowchart LR
  X[hidden] --> N1[attn_norm RMSNorm]
  N1 -->|short-conv layers| S["in_proj -> B, C, x<br/>C * conv3(B * x)<br/>out_proj"]
  N1 -->|attention layers| A["GQA, per-head Q/K RMSNorm,<br/>NeoX RoPE"]
  S --> R1[+ residual]
  A --> R1
  R1 --> N2[ffn_norm] --> F[SwiGLU] --> R2[+ residual]
  R2 -->|after the last layer| O["final RMSNorm<br/>(GGUF token_embd_norm)"] --> H[tied output head]
```

**Short-conv layer** (Hugging Face `Lfm2ShortConv`, llama.cpp `build_shortconv_block`), for each token:

1. `in_proj` (`[3h, h]`) gives three vectors: `B`, `C` and `x`.
2. The gated input is `B * x`, element by element.
3. Each channel convolves its last `L` gated inputs with its own `L`-tap kernel (`shortconv.conv.weight`, `[h, L]`,
   `L = 3`, no bias). Each sequence keeps the previous `L - 1` gated inputs. The window is zero before the first
   token.
4. `C * conv` goes through `out_proj` (`[h, h]`) and is added to the residual stream.

**Other details:**

- The attention layers use the existing grouped-query path with Q/K norms (`attn_q_norm`, `attn_k_norm`). The per-layer
  `attention.head_count_kv` list (0 for conv layers) is read as one KV-head count.
- llama.cpp stores the model's final norm (Hugging Face `embedding_norm`, applied after the last layer) as
  `token_embd_norm`. The converter maps it to `output_norm` and refuses an LFM2 file without it.
- The tokenizer is GPT-2 byte-level BPE. Its split regex is the Llama 3 one, character for character, so the `lfm2`
  pre-type uses that split.
- The ChatML template opens with `{{bos_token}}`. Chat prompts for ChatML templates that start this way now begin
  with BOS; Qwen templates do not start this way and are unchanged.

## 3. How it is secure

| Threat | Control | Reference |
|---|---|---|
| Malformed model file | `in_proj` must be `[3h, h]`, `out_proj` `[h, h]`, the kernel `[h, L]` with `2 <= L <= 16` and finite values; checked at load before any state is sized from them; unknown layer tensors still refused by the converter | CWE-20, CWE-400, CWE-754, NIST SI-10 |
| Out-of-bounds state access | the conv window is sized `(L - 1) * h` from the checked kernel; every step re-checks state and kernel lengths before indexing | CWE-125, CWE-787 |
| Missing final norm | an LFM2 file without `token_embd_norm` is refused instead of run without its last norm | CWE-754 |
| Forged turn markers | chat control tokens (BOS, `<\|im_start\|>`, `<\|im_end\|>`) are inserted by code; message text is encoded as text | CWE-74, OWASP LLM01 |
| Licence | the test weights (LFM Open License v1.0) are fetched only with `--accept-licence lfm2-350m-gguf`, decided by the owner on 2026-12-05 for testing; never bundled | NIST SA-4, project licence gate |

No `unsafe`, no new crates.

## 4. How to use it

```bash
# 1. Fetch the pinned test model (LFM Open License v1.0, about 0.4 GB; testing only).
python3 -I scripts/real/fetch_models.py fetch lfm2-350m-gguf --accept-licence lfm2-350m-gguf

# 2. Ask it directly (GGUF loads without conversion).
nexus-runtime run ~/.cache/nexus-real-models/lfm2-350m-gguf/LFM2-350M-Q8_0.gguf \
  --prompt "What is the capital of France? Answer with one word." --temperature 0

# 3. Or serve it: put the GGUF in the models folder and use /v1/chat/completions as for any chat model.
```

## 5. Dependencies

No new crates. The test compares token ids against the already-pinned `tokenizers` 0.23.2 reading the model's own
`tokenizer.json`. The float64 reference (`lfm2_ref.py`, archived with the run) needs only NumPy.

## 6. Limitations and known risks

- **Token by token:** LFM2 runs one token at a time, as the other recurrent families do. Batched prefill covers
  attention-only models.
- **Tested size:** only LFM2-350M was run. LFM2-700M and 1.2B use the same layers. The LFM2-VL (vision) and LFM2 MoE
  variants are not supported yet.
- **Arithmetic:** the 350M model answers "17 + 25" with "28" in the float64 reference too. That is the model, not the
  runtime.
- **Licence:** LFM Open License v1.0 allows commercial use only below 10 million USD annual revenue. Check it before
  using LFM2 outside testing.

## 7. Troubleshooting

| Message | Cause and fix |
|---|---|
| `LFM2 file has no final norm ('token_embd_norm.weight')` | The file is damaged or from another converter; re-download it. |
| `short-conv layer N: ...` | A short-conv tensor has the wrong shape or bad values; re-download the model. |
| `SKIP lfm2-350m-gguf: licence 'lfm1.0' is not in the allowed list` | Pass `--accept-licence lfm2-350m-gguf` if you accept the licence for your use. |

## 8. Test evidence

- [`2026-12-05_232729Z_runtime-lfm2_abbba27`](../../HistoryTest/runs/2026-12-05_232729Z_runtime-lfm2_abbba27/RUN.md):
  `crates/nexus-runtime/tests/lfm2_native.rs` on LFM2-350M Q8_0 passed. Results:
  - token ids equal Hugging Face `tokenizers` on 4 texts;
  - the logits of "The capital of France is" (6 positions) are within 2.1e-6 of the logit range of the float64
    reference;
  - the completion and the chat answer both say Paris.
- [`2026-12-05_232734Z_runtime-lfm2_abbba27`](../../HistoryTest/runs/2026-12-05_232734Z_runtime-lfm2_abbba27/RUN.md):
  the same checks with the 23-token chat prompt as the reference. Every position matches with the same argmax, worst
  2.1e-6 of the range.
