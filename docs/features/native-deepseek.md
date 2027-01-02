# Native DeepSeek: multi-head latent attention and DeepSeek MoE inside NEXUS (NRT-3)

## 1. Overview

NEXUS now runs **DeepSeek-V2 family models natively**: DeepSeek-Coder-V2-Lite and DeepSeek-V2-Lite (16B, 2.4B
active), and the same code path covers the full DeepSeek-V2 (236B) and the DeepSeek-V3 / R1 671B layout. Before this,
the converter mapped no DeepSeek attention tensor and the engine had no multi-head latent attention (MLA), so DeepSeek
`.nxm` files could be built and fused but never generate text inside NEXUS. Running them in llama.cpp or Ollama does
not count (owner rule, 2026-11-30).

This is the DeepSeek part of stage `NRT-3` of [the native runtime plan](../roadmap/NATIVE-RUNTIME-PLAN.md). The
other `NRT-3` families (Gemma 4 E-series and MoE; LFM2 and Qwen3.5 are done) and LoRA training of DeepSeek models are next.

## 2. How it works

```mermaid
flowchart LR
  x[hidden] --> n[RMSNorm]
  n --> q["q_proj, or q_a_proj, q_a_norm, q_b_proj"]
  n --> kva[kv_a_proj_with_mqa]
  kva --> c["c_kv (512) -> kv_a_norm"]
  kva --> kpe["k_pe (64), RoPE"]
  q --> qn["q_nope (128 per head)"]
  q --> qpe["q_pe (64 per head), RoPE"]
  c --> cache[("cache: c_kv + k_pe, 576 values per token")]
  kpe --> cache
  qn --> abs["q_abs = W_UK^T q_nope (512)"]
  abs --> s["score = scale (q_abs . c_t + q_pe . k_pe_t)"]
  qpe --> s
  cache --> s
  s --> o["o_c = sum softmax(score) c_t"]
  o --> v["W_UV o_c (128 per head)"]
  v --> op[o_proj]
```

- **Converter** (`crates/nexus-ollama/src/arch.rs`): maps the llama.cpp `deepseek2` tensors to Hugging Face names
  (`attn.q_a_proj`, `attn.q_a_norm`, `attn.q_b_proj`, `attn.kv_a_proj_with_mqa`, `attn.kv_a_norm`, `attn.kv_b_proj`,
  and `moe.router.select_bias` for the DeepSeek-V3 `exp_probs_b`), so LoRA targets match the `.nxu` allow-list. It
  records two new manifest blocks in the architecture variant:
  - `mla`: `q_lora_rank` (absent for the Lite models), `kv_lora_rank`, `qk_nope_dim`, `qk_rope_dim`, `v_head_dim`.
  - `moe_routing`: `gating` (`softmax` for V2, `sigmoid` for V3), `norm_topk`, `scale`, and `groups` (V3: 8 groups,
    best 4).
  YaRN RoPE settings go in the existing fields; the attention scale is `mscale^2 / sqrt(192)` with
  `mscale = 1 + yarn_log_multiplier * ln(factor)`, and the rotary magnitude is kept at 1, as llama.cpp does.
- **Engine** (`crates/nexus-runtime/src/engine.rs`, `run_mla_attention_block`, `mla_attend_head`): computes MLA in
  the absorbed form. The KV cache keeps only the normalised latent `c_kv` and the rotated shared key `k_pe` per token
  (576 values for every released DeepSeek, instead of 16 heads x 320 for the Lite model or 128 heads x 320 for the
  671B). Each head's query is mapped into latent space through its key half of `kv_b_proj`, the weighted latent is
  mapped out through its value half. Heads are split over threads when the work is large.
- **`kv_b_proj` cache**: the dequantised matrices are kept in memory while they fit in 1 GiB (the Lite model needs
  216 MiB for all 27 layers); larger models read each layer's matrix when a token reaches it. An installed LoRA
  adapter's correction on `kv_b_proj` is merged into the cached matrix, and the cache is cleared when the adapter
  changes.
- **Routing** (`route_experts_with`): softmax or sigmoid scores; the selection-only bias; group-limited choice (a
  group scores the maximum of its experts under softmax, the sum of its best two under sigmoid); top-k; optional
  renormalisation; scale. Shared experts and the leading dense layers already ran natively.
- **Tokenizer** (`deepseek_llm_pretokenize` in `tokenizer.rs`): the `deepseek-llm` pre-tokenizer copied from the
  model's own `tokenizer.json`: five isolated regex splits, then single digits.

## 3. How it is secure

| Threat | Control | Reference |
|---|---|---|
| Crafted manifest asks for huge or impossible MLA geometry | `MlaSpec::validate` bounds every size and requires `qk_nope + qk_rope = head_dim`; the engine re-checks at load | CWE-400, CWE-754 |
| Missing MLA tensor makes the engine compute something else | every attention layer must carry all MLA roles, checked before the first token; the converter refuses the split `attn_k_b` / `attn_v_b` layout by name | CWE-754, NIST SI-10 |
| Out-of-bounds read of `kv_b_proj` rows or cache pages | `kv_b_proj` size checked against `heads x (nope + v) x rank`; `mla_attend_head` checks every slice length and page count | CWE-125 |
| NaN or overflow spreading through attention | max-subtracted softmax; a non-finite score fails the request | CWE-754 |
| Bad routing settings or bias | gating allow-list, finite positive scale, groups must divide the experts, bias length checked | CWE-20 |
| Memory exhaustion from the dequantised `kv_b_proj` cache | bounded at 1 GiB; larger models re-read per token | CWE-400 |
| ReDoS in the new pre-tokenizer | Rust `regex` (linear time, no backtracking) | CWE-1333 |

The model file's payload digest is verified before first use, as for every `.nexus` (CWE-345). No new dependency.

## 4. How to use it

```bash
# 1. Convert (Ollama tag or GGUF). q4_0 keeps a q4_0 source's weights exactly.
nexus-ollama compile deepseek-coder-v2:16b --policy q4_0 -o dsc-v2-lite.nexus

# 2. Run natively.
nexus-runtime run dsc-v2-lite.nexus --chat --prompt "Write a Python function that squares a number." --max-tokens 60

# 3. Or serve it (OpenAI and Ollama shapes), as for any other .nexus.
nexus-runtime serve dsc-v2-lite.nexus
```

## 5. Dependencies

None added. The exactness test uses `candle-transformers` 0.11.1 (already in the workspace) as an independent
reference implementation of the Hugging Face DeepSeek-V2 model; the tokenizer fixture was made once with Hugging Face
`tokenizers` 0.21.1 outside the repository (not a dependency).

## 6. Limitations and known risks

- **Speed** (16B Lite, Q4_K_M, 4 cloud vCPUs, 2026-12-26): a prompt of 949 tokens takes 72 s, then 4.9 tokens/s; with
  `NEXUS_CPU_KERNELS=int16` 35 s and 7.1 tokens/s. The attention step works on many tokens and heads at once since
  `BML-14` ([latency fast paths](latency-fast-paths.md)), with the same results; `NEXUS_MLA_BLOCK=0` is the way back.
- **Models larger than half the RAM** read their prompts one token at a time until 2026-12-26, because of one measurement:
  18 prompt tokens of the 671B took 260 s and 346 s in a block and 176 to 197 s one at a time. That prompt was short, and
  blocks ran their experts on one core (a fault, fixed). Now the length decides: the 671B reads prompts from 52 tokens on
  in passes of up to 512, the Lite model from 18 tokens on ([how prompts are read](prompt-blocks.md)). Not measured on the
  671B yet. `NEXUS_BATCHED_FORWARD=1` uses passes for every prompt, `=0` for none.
- **Weight prefetch is opt-in** (`NEXUS_EXPERT_PREFETCH=1`). It paged weights in from 32 threads ahead of use; on the
  owner's PC it made the 671B slower (472 s against 346 s batched; token by token gave no token in 25 minutes), so it is
  off by default ([`2026-12-01_144858Z_runtime-deepseek-671b_169dfa6`](../../HistoryTest/runs/2026-12-01_144858Z_runtime-deepseek-671b_169dfa6/RUN.md)).
- **Ordered reader (DRV-6)**: ONE background reader brings the next layer and the chosen experts into memory in file
  order, so it does not compete with the demand faults. On Linux it starts by itself for a model larger than half the RAM
  since 2026-12-26 (the Lite model with 6 GB of memory writes 1.39 to 1.55 instead of 1.23 to 1.29 tokens/s); on Windows
  `NEXUS_ORDERED_READER=1` turns it on. It replaces the prefetch above when both are switched on. See
  [how prompts are read](prompt-blocks.md) and [drive safeguards](drive-safeguards.md).
- **Guessing the next experts (SWP-W5, opt-in)**: `NEXUS_EXPERT_GUESS=1` together with the ordered reader. Before a
  layer's attention runs, its router is asked which experts it would pick for the state so far, and the reader starts on
  those. The real choice comes after attention as always, so the output cannot change. On Granite 3.1 1B-A400M the guess
  holds 92.2% of the experts that are then used ([run](../../HistoryTest/runs/2026-12-26_175528Z_runtime_920c0dd/RUN.md)). It is no gain on a fast drive: Granite in
  Q8_0 (1.42 GB) with 800 MB of memory took 113 to 120 ms per token, against 96 to 101 ms with the ordered reader alone
  and 108 to 110 ms with neither. Try it only on a slow drive.
- **Hot expert copies (DRV-5, opt-in)**: `NEXUS_HOT_EXPERT_CACHE=<GiB>` keeps RAM copies of experts read at least
  3 times, so a model larger than RAM stops re-reading its hot experts from the drive. Not with elastic precision.
- **Profiling**: `NEXUS_LAYER_PROFILE=1` prints the time spent in attention, MoE blocks, routed experts and dense FFNs.
- **The 671B** runs natively on the owner's PC (Ryzen 9 5900X, 96 GB RAM) from the fused Q4_0 split GGUF (9 shards,
  377.8 GB), loaded directly with every tensor used in place (no RAM transcoding, 2 GB private memory). It takes about
  11 s per prompt token of prefill and 9 to 12 s per generated token, reading the memory-mapped shards from disk. A
  Q4_K_M source would have to be transcoded into RAM (about 380 GB), which does not fit; use a Q4_0 or Q8_0 set.
- **Cache size**: since BML-6 (2026-12-22) the 576 values per token and layer are stored once (they used to be kept
  twice). `NEXUS_KV_DTYPE=f16` or `int8c` shrinks them further, with a small accuracy cost
  ([compressed KV pages](kv-store.md#mla-measurements-bml-6-cloud-4-vcpu-2026-12-22)).
- **Training**: `train-lora` trains DeepSeek models since `NRT-3b` ([native training](native-training.md#22-deepseek-multi-head-latent-attention-and-deepseek-moe-nrt-3b)); routed experts are not adapted.
- **Converter layouts**: GGUFs from newer llama.cpp converters that split `attn_kv_b` into `attn_k_b` / `attn_v_b`
  are refused by name; files with `attn_kv_b` (Ollama's) convert.

## 7. Troubleshooting

| Message | Cause and fix |
|---|---|
| `the split MLA layout (attn_k_b/attn_v_b ...) is not read yet` | The GGUF came from a newer llama.cpp converter. Use the Ollama file or one with `attn_kv_b`. |
| `MLA layer N is missing its '...' tensor` | The `.nexus` was converted by an older NEXUS. Convert it again. |
| `unsupported MoE routing settings in the model manifest` | The manifest was edited or is damaged. Convert again. |
| `DeepSeek RoPE scaling '...' is not supported (yarn is)` | Only YaRN (all released DeepSeek-V2/V3) or no scaling are implemented. |

## 8. Test evidence

- Exactness and routing: `crates/nexus-runtime/tests/mla_native.rs`. Absorbed MLA equals expanded attention; the
  DeepSeek-V2 and V3 routing rules; on the first two blocks of DeepSeek-Coder-V2-Lite (one dense, one MoE) the native
  engine's logits equal the candle-transformers DeepSeek-V2 reference within 1e-6 of the logit range at 20 of 20
  positions; the tokenizer matches the Hugging Face ids on 15 texts.
- Real run [`2026-11-30_111150Z_runtime-deepseek_50a3439`](../../HistoryTest/runs/2026-11-30_111150Z_runtime-deepseek_50a3439/RUN.md): the full DeepSeek-Coder-V2-Lite (q4_0, 9.4 GB `.nexus`) answers
  "The capital of France is Paris.", works out 12 x 12 = 144, writes `def square(number): return number ** 2`, gives
  `[3, 2, 1]` for `print([1, 2, 3][::-1])`, uses about 22 % of its parameters per token, and keeps 576 values per token
  per layer in its cache; all four exactness tests pass (5 + 4 passed).
- Earlier runs kept with notes: [`2026-11-30_110040Z_runtime-deepseek_a615fe6`](../../HistoryTest/runs/2026-11-30_110040Z_runtime-deepseek_a615fe6/RUN.md)
  (3/5: two answers cut off by a 40-token limit, GPT-2 pre-tokenizer) and
  [`2026-11-30_110728Z_runtime-deepseek_b37ed22`](../../HistoryTest/runs/2026-11-30_110728Z_runtime-deepseek_b37ed22/RUN.md)
  (4/5: the code-reading answer was still explaining at 160 tokens; the question now asks for the output only).
- The 671B (DeepSeek-V3-0324, fused Q4_0, 9 shards) on the owner's PC: [`2026-12-01_001000Z_runtime-deepseek-671b_d7a2639`](../../HistoryTest/runs/2026-12-01_001000Z_runtime-deepseek-671b_d7a2639/RUN.md).
  Asked "What is the capital of France?" it answered " The capital of France is Paris. It" (8-token limit). Asked
  "What is 12 times 12?" it answered " 12 times 12 is 144.". 45,395 of 45,395 tensors used in place, 5.7 % of parameters
  active per token, time to first token 141 s and 172 s, 2 passed.
