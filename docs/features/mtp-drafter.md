# Qwen3.5 batched prefill, recurrent rollback and MTP self-drafter (`BSL-4`)

Wave 5 of the [Basalt optimizations plan](../roadmap/BASALT-OPTIMIZATIONS-PLAN.md). The designs follow Basalt (MIT,
Jesús Gulfo, commit `2b9ba7f`: `src/models/qwen35/loaded.cpp`, `src/dense/forward_chunk.cpp`,
`src/spec/controller.cpp`). Basalt is C++/CUDA; NEXUS runs on the CPU in Rust. No code was copied.

## 1. Overview

Qwen3.5 mixes Gated DeltaNet (recurrent) layers with gated full-attention layers and ships one extra
multi-token-prediction (MTP, `nextn`) block that guesses the token after next. Before this work NEXUS ran Qwen3.5 one
token at a time, refused every drafter for it (a recurrent state cannot be cut back after a rejected draft), and
dropped the MTP block at load. Three parts change that:

| Part | Switch | Default | What it gives |
|---|---|---|---|
| Step 1: batched forward for Gated DeltaNet and the Qwen3.5 output gate | none (exact) | **on** | Prompts run through the shared-weight batched pass. 709-token prompt: 30.7 s -> 11.2 s (2.74x), same bits |
| Step 2a: recurrent rollback for drafting | `NEXUS_SPEC_RECURRENT=1` | off | Prompt lookup, suffix and MTP drafters work on Qwen3.5 with the same output |
| Step 2b: MTP self-drafter | `NEXUS_SPECULATIVE=mtp` | off | The model's own MTP block drafts; 91 % of single guesses accepted on the test prompt |

All three give the same tokens as plain greedy decoding (checked bit for bit, see section 8).

## 2. How it works

```mermaid
flowchart LR
  P[prompt chunk] --> B[forward_batch_layers]
  B -->|GDN layer| G[4 input projections batched, gdn_step per item in order, out_proj batched]
  B -->|attention layer| A[q_proj split into q and gate, attention, sigmoid gate, o_proj]
  B --> T[hidden tap: final residual per position]
  T --> M[MtpRun: history entries h_c + token c+1]
  M --> D[k greedy guesses]
  D --> V[verify tok + guesses in one chain; trail snapshots GDN state per position]
  V -->|rejected| R[restore snapshot of last kept position, cut attention KV]
```

- **Step 1 (`engine.rs` `batch_gated_delta_block`).** The four input projections (`gdn_qkv`, `gdn_z`, `gdn_beta`,
  `gdn_alpha`) and `out_proj` go through `linear_batch` (one weight read for every item; the multi-input kernels are
  bit-identical to the single-input ones). The recurrence (`gated_delta::gdn_step`) runs item by item in item order
  on each item's own sequence state, so a later token of a sequence sees exactly the state the earlier one left.
  The batched attention path learned Qwen3.5's gated `q_proj` (`[q | gate]` per head) and the sigmoid output gate.
  Basalt's prompt path runs the recurrence in chunks of 16 on tensor cores (`gdn_prompt.cu`, which is Apache-2.0,
  adapted from Infernix); nothing from that file was taken. A chunked CPU form would need its own licence check.
- **Step 2a (`SsmTrail`).** When a decode step carries drafts, `begin_step` arms a trail on the state for the
  positions of `tok` and every draft but the last. Each Gated DeltaNet layer then stores a copy of its state after
  each of those positions. `complete_step` restores the copy of the last kept position when a draft is rejected
  (the attention KV is cut back as before) and fails closed if a copy is missing. Mamba, Mamba-2 and short-conv
  layers keep the old refusal.
- **Step 2b (`MtpRun`).** At load, `NEXUS_MTP=1` (implied by `NEXUS_SPECULATIVE=mtp`) keeps the GGUF's first `nextn`
  block as `mtp.*` tensors outside the layer list. The block keeps its own KV history: entry `c` is
  `eh_proj([enorm(embed(token c+1)) | hnorm(output_norm(h_c))])` through the block's attention and FFN at position
  `c` (Basalt's pairing). The main model's final residual of every position is tapped (`hidden_tap`, at most 8,192
  rows between syncs). Each round the drafter catches up on positions verified since the last round, then chains
  `k` guesses (`NEXUS_SPEC_DRAFT`, default 2) and cuts its cache back to the verified entries. `NEXUS_MTP_VOCAB=N`
  scores only the first `N` LM-head rows per guess (draft vocabulary); output is unchanged because the main model
  verifies every guess.

## 3. How it is secure

| Threat | Control | Reference |
|---|---|---|
| Wrong token after a rejected draft (state includes rejected tokens) | Snapshots restored per position; missing snapshot = error, never a guess | CWE-664, fail closed (NIST SI-17) |
| Out-of-bounds reads from projection or tensor shapes | Widths checked against the layer geometry before `gdn_step`; MTP tensors and `eh_proj` shape checked before the drafter is offered; row-prefix matvec checks row size and bounds | CWE-125, CWE-190, CWE-20 |
| Memory growth | Trail only for the window's drafts (<= `PROMPT_LOOKUP_MAX_DRAFT_M`); hidden tap capped at 8,192 rows; pending rows past the current position dropped every round | CWE-400 |
| Converter writing names it should not | MTP tensors only under the fixed `mtp.` prefix, tails limited to 64 plain ASCII bytes | CWE-20 |
| Threads | Row-prefix workers write disjoint ranges and are joined before return | CWE-362 |
| A failing drafter breaking an answer | Any drafter error disables it for the session; decoding continues plainly | fail safe |

Nothing here reads new external input: the model file is the same file the engine already loads.

## 4. How to use it

```bash
# Step 1 is automatic for Qwen3.5 (NEXUS_BATCHED_FORWARD=0 turns the batched pass off for A/B).
nexus-runtime run Qwen3.5-0.8B-Q8_0.gguf --chat --prompt "..."

# Step 2a: any existing drafter on Qwen3.5.
NEXUS_SPECULATIVE=suffix NEXUS_SPEC_POLICY=bucket NEXUS_SPEC_RECURRENT=1 nexus-runtime serve --models-dir models

# Step 2b: the model's own MTP block (implies 2a and keeping the MTP tensors).
NEXUS_SPECULATIVE=mtp NEXUS_SPEC_DRAFT=2 nexus-runtime run Qwen3.5-0.8B-Q8_0.gguf --chat --prompt "..." --json
# "speculative": {"proposed": .., "accepted": ..} shows the hit rate.

# Optional draft vocabulary (first 32,768 token ids only).
NEXUS_SPECULATIVE=mtp NEXUS_MTP_VOCAB=32768 nexus-runtime run ...

# Cost study: one token vs. a verify window of 2..4 tokens, with and without the trail.
cargo run --release -p nexus-runtime --example bsl4_verify_cost -- Qwen3.5-0.8B-Q8_0.gguf 7
```

Drafting needs greedy requests (temperature 0, no repetition penalty), as for every drafter.

## 5. Dependencies

No new dependencies. Test model: `ggml-org/Qwen3.5-0.8B-GGUF` Q8_0 (Apache-2.0, fetched with
`scripts/real/fetch_models.py qwen35-0.8b-gguf`, pinned there by revision and SHA-256).

## 6. Limitations and known risks

- **No speed gain in the cloud yet.** On the 4-vCPU cloud box a 2-token verify costs 1.8-2.2x one token (kernel-bound
  box; the same holds for Qwen2.5-0.5B), so every drafter loses there: MTP 0.76-0.85x, prompt lookup 0.69x, suffix +
  bucket 1.07x on LCB. On memory-bound machines a second token is nearly free (prompt lookup 1.42x on the 5900X in the
  RTM pass). The speed verdict is PC check **BSL-PC-5**; all switches stay off by default until then.
- **Trail copies cost memory bandwidth:** about 1 MB per Gated DeltaNet layer per drafted position on the 0.8B
  (18 MB per position); larger Qwen3.5 models scale with their head count.
- **MTP history is built token by token** on the first decode step (about 1/25 of a token-path prefill). A batched
  history pass is a follow-up.
- **Only the Qwen3.5 dense MTP layout** is recognised (gated attention, dense SwiGLU). The `qwen35moe` MTP block has a
  routed FFN and is not offered yet. Compiled `.nexus` files hold the MTP block only when compiled with `NEXUS_MTP=1`.
- **Image prompts** skip the MTP drafter.

## 7. Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| `"proposed": 0` with `NEXUS_SPECULATIVE=mtp` | model has no usable MTP block, request is not greedy, or the session uses images | use a Qwen3.5 GGUF with `nextn_predict_layers`, temperature 0 |
| Drafter turns itself off mid-answer | AR-10 auto-off after poor acceptance, or a drafter error (logged once) | check stderr; acceptance below the auto-off bar is expected on some prompts |
| Slower with drafting | verify cost on this machine (section 6) | leave drafting off on kernel-bound machines |

## 8. Test evidence

- Step 1: [`HistoryTest/runs/2026-12-13_162102Z_basalt-wave5_1ad973d`](../../HistoryTest/runs/2026-12-13_162102Z_basalt-wave5_1ad973d/RUN.md):
  `tests/bsl19_batch_identity.rs` 4/4 (Qwen3.5-0.8B and Qwen2.5-0.5B: every logit row bit-identical, chain vs token
  path and 4 batch arrangements); prompt timing.
- Steps 2a/2b: [`HistoryTest/runs/2026-12-13_180115Z_basalt-wave5_8996655`](../../HistoryTest/runs/2026-12-13_180115Z_basalt-wave5_8996655/RUN.md):
  LCB 8 problems identical 8/8 for prompt lookup and suffix + bucket; MTP same 400 token ids for k = 1, 2, 3 and the
  draft vocabulary; verify-cost study; lib tests 1,413 pass.
