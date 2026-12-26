# Native training: LoRA adapters trained inside NEXUS (NRT-9, NRT-10, NRT-3b)

## 1. Overview

NEXUS can now **train** a language model, not only run it. `nexus-runtime train-lora` trains a low-rank adapter
(LoRA) on a frozen `.nexus` base model in-process (Rust, CPU, candle autodiff), signs it as a `.nxu` update, and
`nexus-runtime run --adapter` applies it in the native inference engine. No Python, PyTorch, Ollama or llama.cpp is
involved at any point. The base file is never modified; removing the adapter restores the base exactly.

The older `train_native.rs` backend ([native production backends](native-production-backends.md)) trains small MLP
classifiers and their LoRA adapters only; this page is the LLM trainer.

This is stage `NRT-9` of [the native runtime plan](../roadmap/NATIVE-RUNTIME-PLAN.md) and the kernel that the network
training plan's `NT-07` builds on ([network training roadmap](../roadmap/NETWORK-TRAINING-ROADMAP.md)). Models larger
than RAM train with **slice-swept training** (`NRT-10`, section 2.1). Sending updates over the peer network is the
network plan's part.

## 2. How it works

```mermaid
flowchart LR
  A[JSONL prompt/answer rows] --> B[chat template<br/>prompt + answer + end token]
  B --> C[trainer forward<br/>frozen base + LoRA A,B]
  C --> D[cross-entropy on answer tokens]
  D --> E[autodiff: gradients of A,B only]
  E --> F[AdamW step]
  F --> C
  F --> G[build_update: signed .nxu]
  G --> H[verifier: signature, base digest,<br/>targets, shapes, norm cap]
  H --> I["engine overlay:<br/>y = Wx + alpha/r * B(Ax)"]
```

- **Trainer** (`crates/nexus-runtime/src/lora_train.rs`): reads the base weights from the verified `.nexus` file
  and computes the same model the engine runs (RMSNorm, Q/K/V with optional biases and per-head norms, RoPE in the
  NeoX or interleaved layout with Llama 3 frequency divisors, causal GQA attention, SwiGLU or GeGLU, tied or separate
  LM head). Frozen projections are a custom op (`FrozenLinear`) whose backward pass returns only the input gradient,
  so no gradient the size of the model is ever allocated. Each targeted projection gets `A` `[r, in]` (seeded
  uniform init) and `B` `[out, r]` (zeros, so training starts from the exact base). The loss is the mean next-token
  cross-entropy over answer tokens only.
- **Exactness:** `tests/lora_native.rs` checks the trainer's logits against `NexusEngine::forward_token` at every
  position: on real Qwen 2.5 0.5B the largest difference is about 0.0001 on a logit range of 23, with the same
  argmax at every position. Gradients are checked against central finite differences in f64.
- **Export:** `adapter_tensors()` gives `<layer tensor>.lora_A.weight` / `.lora_B.weight` in F32;
  `nxu::build_update` signs them with the node's Ed25519 key; the command then runs this node's own verifier on the
  result before writing it.
- **Inference** (`crates/nexus-runtime/src/lora_overlay.rs`, `engine.rs`): `LoraOverlay::from_nxu` runs the full
  `.nxu` verifier against the exact base file (SHA-256) and builds per-projection corrections;
  `NexusEngine::set_adapter` installs them and `linear` / `linear_batch` add `alpha/r * B (A x)` after each base
  matvec. Installing or removing an adapter clears the prompt prefix cache.

### 2.1 Slice-swept training (NRT-10)

Resident training dequantises the whole base to f32 once (about 4 bytes per parameter). Slice-swept training
(`--sweep`, or automatically when `--max-resident-mb` is below the resident estimate) never holds more than one layer:

```mermaid
sequenceDiagram
  participant F as .nexus file (mmap)
  participant T as trainer
  loop forward sweep, layer 0..L-1
    F->>T: load + dequantise layer i
    T->>T: run layer i on every example's checkpoint i, keep output as checkpoint i+1 (detached)
    T->>T: drop layer i
  end
  F->>T: load LM head, loss and gradient at the top, per example, drop head
  loop backward sweep, layer L-1..0
    F->>T: load layer i again
    T->>T: recompute layer i from checkpoint i (a fresh leaf), back-propagate sum(out * grad_out)
    T->>T: add layer i's adapter gradients, gradient for layer i-1, drop layer i and checkpoint i+1
  end
  T->>T: one AdamW step on the summed gradients
```

The losses, gradients and adapters are the same as resident training (`swept_training_equals_resident_training`
checks equality in f64 over four optimiser steps). Base memory is one layer plus the LM head; activations are one
`[T, hidden]` checkpoint per layer per example. The price is speed: every step reads each layer twice. The same
layer-at-a-time interface (forward from a checkpoint, backward from an incoming gradient) is what a pipeline of peers
needs, each peer holding a range of layers; wiring it over the network is the network plan's `NT-08` and later.

Supported bases: dense Llama, Mistral, Qwen 2 / 2.5, Qwen 3 and Granite layers, DeepSeek-V2 / V3 (section 2.2), and
since PRC-22 the attention + MoE families Qwen2-MoE, Qwen3-MoE, Mixtral and Granite-MoE plus Gemma / Gemma 2 / Gemma 3
layers (section 2.3). Mamba-2, Gated DeltaNet and short-conv layers, Gemma 4 per-layer head geometry, partial or YaRN RoPE outside
DeepSeek and any unknown layer tensor are refused by name.

### 2.3 Other MoE families and Gemma layers (PRC-22, 2026-12-12)

Each feature is computed exactly as the engine computes it (the test compares logits with `forward_token`):

- **MoE routing**: the manifest's routing rule, or the engine default (softmax, top-k, renormalise) for Qwen3-MoE,
  Mixtral and Granite-MoE. Qwen2-MoE does **not** renormalise the chosen weights (llama.cpp `build_qwen2moe`, Hugging
  Face `norm_topk_prob = false`) and multiplies its shared expert by `sigmoid(x . shared.gate_inp)`. Routed experts
  stay frozen; the shared expert's projections can be adapted.
- **Sliding windows** (Gemma 2 / 3): on a windowed layer, query `i` sees keys `j` with `i - j < window`; layers follow
  the same rule as the engine (`sliding_window_pattern`). Gemma 3 windowed layers use the local RoPE base and no
  linear scaling; global layers use the global base times `rope_freq_scale`.
- **Soft-caps** (Gemma 2): attention scores `c * tanh(s / c)` after the score scale, final logits likewise.
- **Sandwich norms**: `post_attn_norm` and `post_ffn_norm` RMSNorms on each branch output before the residual add.
- **Granite scales**: residual branches times `residual_scale`, logits divided by `logit_scale`; embedding scales
  come from the engine's own `token_embedding`.

Fix found on the way: before PRC-22 the **inference engine** also renormalised Qwen2-MoE expert weights, so it
computed a slightly different model than llama.cpp and Hugging Face. Qwen2-MoE GGUFs now record `norm_topk = false`.

### 2.2 DeepSeek: multi-head latent attention and DeepSeek MoE (NRT-3b)

DeepSeek-V2 / V3 models ([native DeepSeek](native-deepseek.md)) train with the same command, resident or swept.

- **Attention** is computed in the expanded Hugging Face form: the query (plain `q_proj`, or `q_a_proj`, its norm and
  `q_b_proj`), the latent from `kv_a_proj_with_mqa` normed and expanded by `kv_b_proj` into per-head keys and values,
  the shared rotary key (YaRN, as the engine computes it) added to every head. The engine caches only the latent and
  absorbs `kv_b_proj` into the query; both forms give the same numbers, and a trained `kv_b_proj` adapter is merged
  into the engine's absorbed matrix when it is installed.
- **MoE**: the router is frozen. Each token's experts are chosen exactly as the engine chooses them (softmax or
  sigmoid scores, selection-only bias, expert groups) on the detached scores; the chosen experts' weights stay in the
  graph (optionally renormalised, then scaled), so the gradient reaches the router's input as in the Hugging Face
  model. Each chosen expert runs once on the tokens that chose it; the shared experts run on every token.
- **What is adapted**: every attention projection the layer has (`q_proj` or `q_a_proj` / `q_b_proj`,
  `kv_a_proj_with_mqa`, `kv_b_proj`, `o_proj`), the dense MLP of the leading layers, and the shared experts
  (`shared.gate_proj`, `shared.up_proj`, `shared.down_proj`). Routed experts are not adapted: they are read from the
  file only when a token chooses them, and at most 1 GiB of them is kept between uses (`EXPERT_CACHE_BYTES`).
- **Size**: rank 8 on DeepSeek-Coder-V2-Lite is 6.9 M parameters on 189 tensors, a 13.8 MB BF16 `.nxu`.


## 3. How it is secure

| Threat | Control | Reference |
|---|---|---|
| Huge or hostile training data | file capped at 16 MiB, symlinks refused, at most 10,000 rows, exact `{prompt, answer}` fields, 8 KiB per field, 1,024 tokens per example; errors give only the line number | CWE-400, CWE-59, CWE-20, CWE-209 |
| Runaway settings | rank 1..64, alpha (0, 1024], learning rate (0, 1], steps 1..100,000, batch 1..64, lifetime 1..720 h | CWE-20, CWE-400 |
| Poisoned or diverged adapter | a non-finite loss stops training before the optimiser step; the finished update must pass the verifier (finite, bounded values, relative norm at most 5 % of each base weight) before it is written | CWE-754, CWE-20 |
| Computing a different model than inference | unknown layer roles or architecture features are refused by name; exactness against the engine is tested on a real model | CWE-754 |
| Memory exhaustion from MoE experts (DeepSeek) | routed experts are read only when chosen and at most 1 GiB is cached; the swept estimate counts at most that per layer | CWE-400 |
| Malformed DeepSeek layout | MLA geometry re-validated, routing allow-listed, every expert index `0..experts` must carry all three projections and nothing beyond the router's count, bias length checked, expert indices bounds-checked before use | CWE-20, CWE-754, CWE-125 |
| Forged or foreign adapters | `run --adapter` accepts only `.nxu` files that pass signature, validity window, body hash, base SHA-256, allow-listed targets and shape checks | CWE-345, CWE-347, NIST SI-7 |
| Overwriting files | the output must not exist; it is written through `create_new` + hard link | CWE-59, CWE-367 |
| Executable model content | adapters are safetensors data; nothing is deserialised as code | CWE-502 |

The signing key is the per-user update key (or `--key`), created owner-only; it is never printed.

## 4. How to use it

```bash
# 1. A base model (any supported .nexus), e.g. from Ollama:
nexus-ollama compile qwen2.5:0.5b --policy q8_0 -o ~/models/qwen2.5-0.5b.nexus

# 2. Training data: one JSON object per line.
cat > facts.jsonl <<'J'
{"prompt": "What is the NEXUS mascot?", "answer": "The NEXUS mascot is a blue otter named Pebble."}
{"prompt": "What is the capital of Germany?", "answer": "The capital of Germany is Berlin."}
J

# 3. Train (writes a signed .nxu; prints a JSON report).
nexus-runtime train-lora ~/models/qwen2.5-0.5b.nexus --data facts.jsonl --out mascot.nxu --steps 16 --lr 5e-4

# 4. Use it.
nexus-runtime run ~/models/qwen2.5-0.5b.nexus --chat --prompt "Name the mascot of NEXUS." --adapter mascot.nxu
```

**Automatic settings:** `--lr auto` lets the per-model tuner choose the learning rate, rank and alpha. The profile is
kept per base file (`<config>/nexus/lora-tune/<base sha256>.json`); each run records its held-out loss before and
after and the largest relative weight change, and a run refused by the 5 % norm cap is recorded too, which lowers the
ceiling for the next run. See [auto-tuning](auto-tuning.md).

Mix **replay rows** into the data: unrelated questions with the base model's own answers. Without them a few steps on
one new fact overwrote unrelated knowledge in the archived run (France became "a blue otter"); with 8 replay rows the
model learned the fact and kept the rest. All flags: [`commands/train-lora.md`](../commands/train-lora.md).

## 5. Dependencies

| Name | Version | Purpose | CVE check |
|---|---|---|---|
| candle-core, candle-nn | 0.11.1 (already pinned in the workspace) | tensors, reverse-mode autodiff, AdamW, cross-entropy | no new crate; OSV query for 0.11.1 on 2026-11-30 found no advisories (security log) |

No new crates.

## 6. Limitations and known risks

- Resident mode holds the whole base as f32 (about 4 bytes per parameter: 2 GB for 0.5B, 29 GB for 7B); use
  `--sweep` or `--max-resident-mb` for bigger models. Swept mode is about twice as slow per step.
- CPU speed on 4 vCPU: about 6.5 s per step of 4 short examples for Qwen 2.5 0.5B resident; about 85 s per step of 2
  examples for Qwen 2.5 7B swept.
- DeepSeek (MLA + MoE) trains since `NRT-3b`, but slowly on CPU: about 2.5 minutes per swept step of 4 short
  examples for the 16B Lite on 4 vCPUs, most of it reading the chosen experts. The 671B needs the owner's PC and the
  sliced loader; routed experts are never adapted.
- `serve` applies a model's enabled adapter generation every time it loads the model
  ([adapter-generations.md](adapter-generations.md), `NT-05`); `run` uses `--adapter`.
- Mamba-1 layers train since 2026-12-26 (alone or mixed with attention layers), checked on synthetic models only. With the
  whole base in memory, Mamba layers times tokens must stay at or below 2,048; the slice-swept mode has no such limit.
- No Mamba-2 / Gated DeltaNet (Granite 4 hybrid, Qwen3.5), Gemma 4 or Phi layers yet. Qwen2-MoE, Qwen3-MoE, Mixtral and
  Granite-MoE are proven on synthetic files only (real ones are 14 GB or more); Gemma 3 is proven on the real 270M.
- `train-lora` has no differential privacy yet; passive native training does (`NT-06`, [differential-privacy.md](differential-privacy.md)). Do not share LLM adapters trained on personal data.
- Small datasets overfit fast: watch the held-out loss (`--eval`) and use replay rows.

## 7. Troubleshooting

| Message | Cause and fix |
|---|---|
| `native LoRA training does not support ... yet` | The model's architecture is outside the supported set; see section 2. |
| `no layer has any of the requested LoRA roles` | The `--role` values name projections the model does not have (DeepSeek has no `k_proj` / `v_proj`); see section 2.2. |
| `training loss is not finite; step refused` | The learning rate is too high; lower `--lr` (5e-4 worked for Qwen 2.5 0.5B). |
| `trained update refused by the verifier: norm_too_large` | The adapter changes a weight by more than 5 %; lower `--lr`, `--steps` or `--alpha`. |
| `adapter update refused: wrong_base` | The `.nxu` was trained on another model file; adapters only apply to the exact base they were trained on. |
| `one layer plus the LM head needs about N MiB, above --max-resident-mb` | Even swept training does not fit the budget; raise it or use a smaller model. |
| `the tuning profile ...` (with `--lr auto`) | The profile is a symlink, a folder, over 256 KiB or damaged: delete it (the next run probes again) or pass `--tune-profile`. |
| `the output file already exists` | Choose a new `--out`; updates are never overwritten. |

## 8. Test evidence

- `--lr auto` real run [`2026-12-01_003752Z_runtime-training_9248539`](../../HistoryTest/runs/2026-12-01_003752Z_runtime-training_9248539/RUN.md): three runs on Qwen 2.5 0.5B q8_0 sharing one profile; the probe raised the rate 4e-5 -> 1.06e-4 -> 2.83e-4, held-out loss 2.62 -> 1.44 / 0.56 / 0.050, largest weight change 0.2 % / 0.45 % / 1.05 %.
- Real run [`2026-11-30_090328Z_runtime-training_b9bae9a`](../../HistoryTest/runs/2026-11-30_090328Z_runtime-training_b9bae9a/RUN.md):
  `tests/real/runtime/test_lora_real.py` (5 passed) and `tests/lora_native.rs` (5 passed, real-model exactness
  included). Qwen 2.5 0.5B q8_0, 16 steps, 110 s: held-out loss 2.70 -> 0.15; all four held-out questions answered
  "The NEXUS mascot is a blue otter named Pebble." (the base model says it has no information); France still answered
  Paris; largest relative weight change 2.5 %; tampered and wrong-base updates refused.
- Slice-swept real run (NRT-10) [`2026-11-30_094931Z_runtime-training_1860ed7`](../../HistoryTest/runs/2026-11-30_094931Z_runtime-training_1860ed7/RUN.md): Qwen 2.5 7B q8_0 on a 15 GB, 4 vCPU
  machine. The resident base would need 29 GB; with `--max-resident-mb 6000` the trainer swept and peaked at 2.8 GB of
  heap (the 8 GB model file is memory-mapped). 10 steps of 4 examples in 21 minutes: held-out loss 4.03 -> 0.012; all
  four held-out questions answered with the new fact, France still Paris, largest relative weight change 1.3 %;
  tampered and wrong-base updates refused (6 passed).
- BF16 export (default) real run [`2026-11-30_104030Z_runtime-training_3b8c70b`](../../HistoryTest/runs/2026-11-30_104030Z_runtime-training_3b8c70b/RUN.md):
  Qwen 2.5 0.5B, 16 steps; the signed BF16 `.nxu` is 8.8 MB (half the F32 size), verified and loaded by `run --adapter`;
  held-out loss 2.70 -> 0.15, all four held-out answers correct, France still Paris (5 passed, budget test skipped).
- DeepSeek (NRT-3b) exactness [`2026-11-30_210731Z_runtime-deepseek-train_dac2058`](../../HistoryTest/runs/2026-11-30_210731Z_runtime-deepseek-train_dac2058/RUN.md): `tests/lora_deepseek.rs` 6 passed (with the real cut), `lora_native.rs` and
  `mla_native.rs` passed too, 16 in all. Synthetic V2 and V3 logits equal the engine's within 3.4e-6, the real
  DeepSeek-Coder-V2-Lite cut within 4.6e-5 of a 39.5 logit range, in resident and swept mode.
- DeepSeek real training: [`2026-11-30_211823Z_runtime-deepseek-train_dac2058`](../../HistoryTest/runs/2026-11-30_211823Z_runtime-deepseek-train_dac2058/RUN.md) (lr 1e-3, 16 steps: loss 2.62 -> 0.0008, but the update moved a weight by more than
  the 5 % cap and was refused, so nothing was written), then [`2026-11-30_220730Z_runtime-deepseek-train_dac2058`](../../HistoryTest/runs/2026-11-30_220730Z_runtime-deepseek-train_dac2058/RUN.md) (lr 5e-4, 10 steps) and [`2026-11-30_224241Z_runtime-deepseek-train_dac2058`](../../HistoryTest/runs/2026-11-30_224241Z_runtime-deepseek-train_dac2058/RUN.md) (13 steps), both 5 of 6
  checks and recorded as fail. In [`2026-11-30_224241Z_runtime-deepseek-train_dac2058`](../../HistoryTest/runs/2026-11-30_224241Z_runtime-deepseek-train_dac2058/RUN.md), 13 swept steps took 38 minutes, with peak heap 3.1 GB under the 4000 MiB budget.
  Held-out loss went 2.79 -> 0.079 and the largest weight change was 2.8 %. Three held-out questions were answered
  "The NEXUS mascot is a blue otter named Pebble.". The fourth, "What creature represents NEXUS?", got "The blue otter
  represents NEXUS.", the right creature without the name. The base model does not know the fact, France is still
  Paris and the tampered update is refused.
- Full suite after NRT-10 and BF16 export [`2026-11-30_102622Z_runtime-training_aadf915`](../../HistoryTest/runs/2026-11-30_102622Z_runtime-training_aadf915/RUN.md):
  960 passed, 0 failed, 6 skipped (run on the working tree that became commit 3b8c70b).
- Earlier runs kept as evidence of what failed: [`2026-11-30_085821Z_runtime-training_b6618ce`](../../HistoryTest/runs/2026-11-30_085821Z_runtime-training_b6618ce/RUN.md)
  (no replay rows: the fact was learned but France was forgotten) and
  [`2026-11-30_090036Z_runtime-training_dc7b708`](../../HistoryTest/runs/2026-11-30_090036Z_runtime-training_dc7b708/RUN.md)
  (a test-harness mistake in the wrong-base check).
- PRC-22 (other MoE families, Gemma layers): [`2026-12-12_140950Z_runtime-lora_522b63f`](../../HistoryTest/runs/2026-12-12_140950Z_runtime-lora_522b63f/RUN.md)
  (7 synthetic layouts: trainer = engine within 2e-6, 32-56 gradient entries each equal f64 finite differences, loss
  falls, engine with the adapter = trainer; lora_native and lora_deepseek still pass) and
  [`2026-12-12_141018Z_runtime-lora_522b63f`](../../HistoryTest/runs/2026-12-12_141018Z_runtime-lora_522b63f/RUN.md)
  (real Gemma 3 270M Q8_0: 576-token prompt past the 512 window max |diff| 2.8e-3 of range 60, argmax 576/576; short
  prompt 2.4e-4, 20/20; 8 swept steps lower the loss).
- NXDB-48 self-train round, end to end with an NXDB store (`tests/nxdb48_selftrain_round_real.rs`, Qwen2.5 0.5B
  Instruct + Qwen3Guard-Gen 0.6B for the guard scores, cloud CPU). Eight invented facts are taught to a store; the
  locked child-safety and the weapons guards keep 8/8 and the provenance check drops 1 untaught text. One LoRA round
  (rank 8, lr 3e-4, 40 steps of 4 rows, 8 replay rows) takes 321 s and brings the loss from 1.353 to 0.003. Facts go
  from 0/8 to 8/8, paraphrased questions from 0/8 to 6/8, and the model still gives the same answers on 8/8 unrelated
  questions. The adapter passes the runtime's `.nxu` norm cap and is stored as a signed generation. A parameter cap
  and a storage cap each refuse the next generation and write nothing. Rolling back to no adapter gives the score
  before training exactly, and the adapter read back from the store gives 8/8 again. Pass run:
  [`2026-12-20_214611Z_nxdb48-selftrain-round_a9da6c2`](../../HistoryTest/runs/2026-12-20_214611Z_nxdb48-selftrain-round_a9da6c2/RUN.md).
  The earlier runs are kept as failures, with the reason noted in each: 211900Z (the test hashed a model folder),
  212825Z (lr 1e-3 x 60 steps overfit, loss 0.001, and the norm cap refused the adapter as designed) and 213830Z (the
  test set its cap above base + one adapter, which a new generation is allowed to use).
