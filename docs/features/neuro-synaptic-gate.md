# Neuro-Synaptic activation gate (`NNS-0`, `NNS-1`, `NNS-1b` to `NNS-1e`, `NNS-2`, `NNS-3`)

## 1. Overview

The first piece of the Nexus Neuro-Synaptic Runtime plan ([`roadmap/NEURO-SYNAPTIC-PLAN.md`](../roadmap/NEURO-SYNAPTIC-PLAN.md)).
After a dense feed-forward block computes its SwiGLU / GeGLU intermediate, the gate can drop the weakest parts of it
so the down projection does less work ("threshold firing" and "lateral inhibition" in the design document). It also
has a profiler that measures how sparse a real model's activations are.

It is **off by default**. The block-structured form costs too much quality. The element-level form with input-major
weight copies (`NNS-1b`, modes `sdown` and `sffn`) makes the gated projections close to 2x faster and whole tokens 8 to
15 % faster on Phi-4-mini, at a perplexity cost of 7 to 15 %, so it is an opt-in trade-off until per-layer calibration
(`NNS-1c`) lands. Numbers are in section 8.

## 2. How it works

```mermaid
flowchart LR
  A[gate_proj, up_proj] --> B[SwiGLU / GeGLU intermediate]
  B --> P{profile on?}
  P -- yes --> H[energy histogram]
  B --> G{gate mode}
  G -- off --> D[dense down_proj]
  G -- keep / tau --> S[choose 32-wide blocks] --> Z[zero the others] --> K[block-masked down_proj]
  G -- ekeep --> E[zero smallest elements] --> D
```

- `crates/nexus-runtime/src/neuro_gate.rs`: settings (`ActivationGate`, `GateMode`), block selection, element mode,
  counters and the energy histogram, and `matvec_tensor_active_blocks` (row-sharded over threads).
- `crates/nexus-ternary-kernels/src/block_sparse.rs`: Q8_0, Q4_0, F16 and F32 kernels that read only the listed input
  blocks of each weight row. With every block listed, Q8_0 and Q4_0 are bit-identical to the dense kernels.
- `crates/nexus-runtime/src/engine.rs` `run_dense_mlp_block`: the only call site. Other paths fall back to the dense
  kernel on the zeroed input, which gives the same result: GPU offload of `down_proj`, ternary tensors, and the LoRA
  adapter (which sees the zeroed input).

Modes:

| Mode | Setting | What it keeps | Kernel |
|---|---|---|---|
| Off | `off` | everything | dense |
| Block top-K | `keep=<0.05..1>` | the `ceil(keep x blocks)` 32-wide blocks with the most energy | block-masked |
| Block threshold | `tau=<0..4>` | blocks with energy at least `tau` x mean block energy (always the strongest one) | block-masked |
| Element (measurement) | `ekeep=<0.05..1>` | the largest-magnitude `ceil(ekeep x n)` elements | dense (no speed-up) |
| Sparse down (`NNS-1b`) | `sdown=<0.05..1>` | largest `ceil(sdown x n)` elements of the FFN intermediate | input-major sparse `down_proj` |
| Calibrated profile (`NNS-1c`) | `profile` | per-layer keep fractions from an installed `GateProfile` | input-major sparse, per layer |
| Sparse FFN (`NNS-1b`) | `sffn=<0.05..1>` | as `sdown`, and the same fraction of the normalised FFN input | input-major sparse `gate_proj`, `up_proj`, `down_proj` |

Input-major copies (`NNS-1b`): on first use, each gated projection is decoded, transposed and re-quantised to Q8_0 in a
block-major layout (for each 32-output block, the 32 weights of every input, contiguous), held in RAM and reused. The
kernel `axpy_q8_0_block_major` walks one output block at a time, skips the 34-byte blocks of zero inputs and keeps the
32 sums in registers. Projections whose output size is not a multiple of 32, or that are offloaded to the GPU, fall back
to the dense kernel on the same sparse input. `NexusEngine::input_major_bytes()` reports the RAM used.

Calibrated profiles (`NNS-1c`): `NexusEngine::calibrate_gate(ids, eps, percentile)` runs the tokens densely and, for
every dense FFN layer, finds the smallest keep (grid 0.1 to 0.9) whose dropped activations change the `gate_proj` /
`down_proj` output by at most `eps` of its norm; the `percentile` of those per token becomes the layer's level.
`set_gate_profile` installs it and the `profile` mode uses it. `GateProfile::from_json` reads a saved profile with a
strict schema. Measured result: no better than one level for all layers (plan section 7.3).

Scope: the feed-forward (FFN) layers, both while the model writes an answer and while it reads a prompt. The experts
of MoE layers are gated too (`NNS-2`; not in the block modes `keep=` / `tau=`). When a prompt is read in chunks
(`forward_batch`), a gated layer runs token by token, because each token picks its own inputs: the result is the same
as without chunks, but the shared weight read of that layer is lost, so reading a prompt with the gate on can be slower.
Attention projections are not gated.

## 3. How it is secure

| Threat | Control | Reference |
|---|---|---|
| Silent quality change | Off by default; turning it off restores the dense logits bit for bit (tested); changing the gate clears the prompt prefix cache. | `NNS-D3`, `NNS-SR-1` |
| Hostile profile file | `GateProfile::from_json`: 1 MiB cap, `deny_unknown_fields`, version 1 only, at most 4096 layers, keeps in `0.05..=1`, no repeated layer; a profile only holds numbers, never names or paths. | CWE-20, CWE-400, CWE-915 |
| Activation capture for `tpred` training (NNS-5) | `set_ffn_capture` is off by default, records only while an operator or test turns it on, holds FFN inputs in RAM only (never written), and stops at 2 GiB; training uses at most 65,536 rows per layer, rank <= 1024, <= 200 epochs, all predictors under 1 GiB; a diverged fit is dropped (layer runs dense). Run captures only on chosen calibration text, never while serving others' requests. | CWE-200, CWE-400, CWE-754 |
| RAM exhaustion by NNS-5 predictors | `lpred` predictors are built only when that mode is on, with checked sizes, at most 2^31 weights per matrix, and all of one model's predictors under 1 GiB; past the cap the layer runs dense. Non-finite weights are refused. | CWE-400, CWE-190, CWE-20 |
| RAM exhaustion by input-major copies | Built only when a gate mode uses them and freed when the gate goes off; each copy is capped at 2^31 elements with checked size arithmetic. | CWE-400, CWE-190 |
| Bad settings | Allow-list grammar, range checks, 32-byte input cap; `parse_mode` returns a named error; an invalid `NEXUS_NNS_GATE` leaves the gate off with one warning. | CWE-20, CWE-400, `NNS-SR-2`, NIST SI-10 |
| Out-of-bounds reads in kernels | Shape, byte length and the active-block list (strictly increasing, in range) are checked before any loop; AVX2 runs only after runtime detection. | CWE-125, CWE-787, CWE-190 |
| Data races | Each thread writes a disjoint output range; thread count bounded by `matvec_threads()`. | CWE-362, CWE-400 |
| Information exposure | Counters hold block and element counts only, never activation values or prompts. | CWE-200 |
| Unauthorised change over HTTP | `POST /v1/nexus/neuro/set` sits under the management prefix (token, same-origin); it changes only models already loaded (the name is a map key, never a path); the body refuses unknown fields; gate and mass are validated before either is applied; the change is logged with the model name escaped. The P2P-AI profile does not expose either route. | CWE-306, CWE-20, CWE-22, CWE-117, NIST AC-3, AU-3 |
| Safety bypass | The gate changes only which activations the down projection reads; content gates, tool allowlists and media safeguards are untouched. | `NNS-SR-1` |

## 4. How to use it

```bash
# Measure a model (gate off, histogram on):
NEXUS_NNS_PROFILE=1 nexus-runtime run model.nexus --prompt "Hello"

# Try a gate level (quality drops; see section 8 before using it):
NEXUS_NNS_GATE=tau=0.1 nexus-runtime run model.nexus --prompt "Hello"

# Full quality / speed table on a real model (the test prints one NNS_RESULT JSON line):
NEXUS_NNS_MODEL=/path/model.nexus cargo test --release -p nexus-runtime --test nns_gate real_model -- --nocapture
```

From Rust: `engine.set_activation_gate(ActivationGate { mode: ActivationGate::parse_mode("keep=0.9")?, profile: false })`,
`neuro_gate::stats()`, `neuro_gate::reset_stats()`.

Environment variables (read once when a model loads):

| Variable | Values | Default | Effect |
|---|---|---|---|
| `NEXUS_NNS_GATE` | `off`, `profile`, `keep=<f>`, `tau=<f>`, `ekeep=<f>`, `sdown=<f>`, `sffn=<f>`, `pred=<f>`, `lpred=<f>`, `tpred=<f>` | `off` | Gate mode; invalid values leave it off. `pred` (NNS-5): the gate projection picks the neurons that run; `lpred`: a low-rank predictor picks them (research, measured worse); `tpred`: a predictor trained in this process with `NexusEngine::train_ffn_predictors` picks them (research, measured worse). No command and no HTTP route trains one, so the runtime refuses `tpred` from this variable with one warning and leaves the gate off; `POST /v1/nexus/neuro/set` refuses it with HTTP 400. Only Rust code that trained the model's predictors can use it. Dense FFN layers only; with an adapter active they run dense. |
| `NEXUS_NNS_PROFILE` | `1` | unset | Records the block energy histogram on every dense FFN call. |

Over HTTP and in the desktop (`NNS-13`): `GET /v1/nexus/neuro` returns `{"models":[{"model","gate","expert_mass",
"moe","profile","sparse_copies_bytes"}]}` for the loaded models; `POST /v1/nexus/neuro/set` with
`{"model":"qwen3-30b","gate":"sffn=0.5","expert_mass":0.8}` changes them (management token; a field left out keeps its
value, `"expert_mass": null` turns it off). The desktop shows the same in Runtime → Speed. Changes last until the
runtime restarts; use the environment variables for a lasting default.

```bash
curl -s http://127.0.0.1:11436/v1/nexus/neuro
curl -s -X POST http://127.0.0.1:11436/v1/nexus/neuro/set -H "Authorization: Bearer $NEXUS_MANAGEMENT_TOKEN" \
  -H 'content-type: application/json' -d '{"model":"qwen3-30b","expert_mass":0.8}'
```

Training a recovery adapter (`NNS-1d`, research API): `LoraTrainer::set_ffn_sparsity(Some((keep, keep)))` makes the
trainer run the same top-k FFN mask as `sffn=<keep>`, and `LoraTrainer::step_distill(ids, teacher)` trains on a
teacher's top-k next-token probabilities. Teacher rows are validated (same count as the ids, one width of 1 to 1024,
ids inside the vocabulary, finite non-negative probabilities) and a non-finite loss is refused before any weight
changes. `crates/nexus-runtime/tests/nns_recover.rs` shows the whole flow (`NEXUS_NNS_MODEL=<dense .nexus>`).

## 5. Dependencies

No new third-party dependencies. Uses `nexus-ternary-kernels` and `nexus-ollama` from this workspace, `bytemuck` and
`serde` already in the lock file. CVE check: nothing new to check (2026-11-30).

## 6. Limitations and known risks

- Block-structured gating loses quality fast on SwiGLU models (25 % skipped: perplexity +60 % on Qwen2.5 0.5B).
- The `ekeep` mode measures quality only; it runs the dense kernel, so it is not faster.
- `sdown` / `sffn` cost 7 to 15 % perplexity on Phi-4-mini, and per-layer calibration (`profile`) does not reduce
  that at equal sparsity. Training with the gate on (`NNS-1d`) recovers part of it: a rank-8 adapter distilled from
  the dense model on 3,260 tokens took Qwen2.5 0.5B at `sffn=0.5` from 29.50 to 25.29 perplexity (dense 19.65). The
  adapter also slightly worsens the dense model (20.42), so it is meant only for use with the gate on. A larger run
  over 112k WikiText tokens (`NNS-1e`) plateaued at 16 to 61 % of the gap, so a small adapter cannot make 50 %
  sparsity free on this model (plan section 7.7).
- `profile` mode needs an installed profile: from a signed `.nxn` file named by `NEXUS_NNS_NXN`
  ([`.nxn` profiles](neuro-synaptic-nxn.md)) or through the Rust API. Profiles also hold an extra copy of each gated projection in RAM (about 1.06 bytes per weight)
  and re-quantise it along the other axis (with nothing dropped, Qwen2.5 0.5B moves from 19.65 to 19.69).
- Gated layers always run token by token, also while a prompt is read in chunks: dense FFNs and, since `NNS-2`, the
  routed and shared experts of MoE layers (`sffn`, `sdown`, `ekeep` and profile keeps; the block modes `keep=` /
  `tau=` stay dense-only). Attention projections are not gated. On Granite 4.0 H Tiny the MoE gate costs +2 to +6 % perplexity but gives almost no
  speed-up and holds about 5 GiB of sparse copies (plan section 7.8).
- Adaptive expert count (`NNS-3`, `NEXUS_NNS_EXPERTS=mass=<0.5..1>`, separate from `NEXUS_NNS_GATE`): skips the
  weakest routed experts of each token. On Granite 4.0 H Tiny `mass=0.8` skips a quarter of the experts for +5.8 %
  perplexity; `mass=0.7` skips 39 % for +11.7 % and about 10 % speed. On Qwen3-Coder-30B-A3B (owner's PC)
  `mass=0.8` was 40 % faster with no measurable quality loss on a 199-token passage (plan section 7.9). Off by
  default.
- The sparse copies of all projections are capped at 6 GiB per engine (CWE-400); projections past the cap run the
  dense kernel on the sparsified input (same output, no speed-up). `NexusEngine::input_major_bytes()` reports the use.
  The copies are freed when the gate is set to `off` or to a mode that does not use them. A request that is inside a
  gated layer at that moment keeps its copy until the layer is done. Turning the gate on again builds the copies again,
  which makes the first tokens slower. Copies that only a peer stage's own gate built stay until the gate is set again or the model unloads.
- Measured on one small model so far; larger models may tolerate more sparsity and must be measured before a level is
  suggested (a signed `.nxn` profile records what was measured for one model).

## 7. Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| `NEXUS_NNS_GATE ignored, gate stays off` on stderr | The value is not a gate mode of section 4 in range, or it is `tpred=`, which needs a predictor trained by Rust code in the same process. | Use another value from the table in section 4. |
| No blocks skipped | The FFN width is not a multiple of 32, every block passed the threshold, or the model is MoE-only. | Check `neuro_gate::stats()`; use `keep=`. |
| Answers got worse | That is the measured cost of gating. | Turn it off, or use `tau=0.1` (3 % skipped, perplexity +0.6 %). |

## 8. Test evidence

- Unit and synthetic tests, 11 passed: [`2026-11-30_224728Z_runtime_9ca3e3d`](../../HistoryTest/runs/2026-11-30_224728Z_runtime_9ca3e3d/RUN.md).
- Real model, Qwen2.5 0.5B Instruct Q8_0, native: [`2026-11-30_224743Z_runtime_9ca3e3d`](../../HistoryTest/runs/2026-11-30_224743Z_runtime_9ca3e3d/RUN.md).
  Perplexity 19.65 with the gate off; block keep 0.75: 31.64; block tau 0.1: 19.76 (3 % skipped); element keep 0.5:
  19.69 (50 % zeroed); no measurable speed change. Full table in the plan, section 7.1.
- `NNS-1b`, Qwen2.5 0.5B: [`2026-11-30_233849Z_runtime_4693c38`](../../HistoryTest/runs/2026-11-30_233849Z_runtime_4693c38/RUN.md)
  (`sdown=0.5` perplexity 20.09; projections 1.6x to 1.7x faster).
- `NNS-1b`, Phi-4-mini 3.8B: [`2026-11-30_234358Z_runtime_4693c38`](../../HistoryTest/runs/2026-11-30_234358Z_runtime_4693c38/RUN.md)
  (perplexity 13.79 off; `sdown=0.5` 14.75 and 8 % faster; `sffn=0.6` 15.89 and 15 % faster; projections 1.9x faster).
  Full table in the plan, section 7.2.
- `NNS-1c` calibrated profiles: Qwen2.5 0.5B [`2026-12-01_002651Z_runtime_81f05db`](../../HistoryTest/runs/2026-12-01_002651Z_runtime_81f05db/RUN.md),
  Phi-4-mini [`2026-12-01_002930Z_runtime_81f05db`](../../HistoryTest/runs/2026-12-01_002930Z_runtime_81f05db/RUN.md)
  (eps 0.05: 14.83 at mean keep 0.82 / 0.72, against 14.80 for `sffn=0.75`). Plan section 7.3.
- `NNS-1d` trainer sparsity and distillation tests: [`2026-12-01_033751Z_runtime-nns-recover_80ca98d`](../../HistoryTest/runs/2026-12-01_033751Z_runtime-nns-recover_80ca98d/RUN.md),
  [`2026-12-01_034018Z_runtime-nns-recover_ad68407`](../../HistoryTest/runs/2026-12-01_034018Z_runtime-nns-recover_ad68407/RUN.md) (with the LoRA trainer suites, 15 passed). Real recovery runs on Qwen2.5 0.5B:
  cross-entropy (overfit) [`2026-12-01_034049Z_runtime-nns-recover-real_80ca98d`](../../HistoryTest/runs/2026-12-01_034049Z_runtime-nns-recover-real_80ca98d/RUN.md), distillation 64 steps [`2026-12-01_034049Z_runtime-nns-recover-real_80ca98d-2`](../../HistoryTest/runs/2026-12-01_034049Z_runtime-nns-recover-real_80ca98d-2/RUN.md), 192 steps
  [`2026-12-01_034049Z_runtime-nns-recover-real_80ca98d-3`](../../HistoryTest/runs/2026-12-01_034049Z_runtime-nns-recover-real_80ca98d-3/RUN.md). Plan section 7.6.
- `NNS-1e` corpus distillation, stopped at 112.5k tokens: [`2026-12-01_061444Z_runtime-nns-recover-real_57c1a4d`](../../HistoryTest/runs/2026-12-01_061444Z_runtime-nns-recover-real_57c1a4d/RUN.md). `NNS-2` on Granite 4.0 H Tiny:
  [`2026-12-01_062424Z_runtime-nns-moe-real_57c1a4d`](../../HistoryTest/runs/2026-12-01_062424Z_runtime-nns-moe-real_57c1a4d/RUN.md); synthetic MoE, auto-load and recovery tests, 21 passed: [`2026-12-01_062424Z_runtime-nns_57c1a4d`](../../HistoryTest/runs/2026-12-01_062424Z_runtime-nns_57c1a4d/RUN.md).
- `NNS-3` / `NNS-2` on the owner's PC: Qwen3-Coder-30B-A3B [`2026-12-01_065300Z_runtime-nns-moe-pc_be95632`](../../HistoryTest/runs/2026-12-01_065300Z_runtime-nns-moe-pc_be95632/RUN.md), gpt-oss-20b [`2026-12-01_074500Z_runtime-nns-moe-pc_be95632`](../../HistoryTest/runs/2026-12-01_074500Z_runtime-nns-moe-pc_be95632/RUN.md).
- `NNS-3` expert mass on Granite 4.0 H Tiny: [`2026-12-01_065134Z_runtime-nns-moe-real_3f9161d`](../../HistoryTest/runs/2026-12-01_065134Z_runtime-nns-moe-real_3f9161d/RUN.md); tests: [`2026-12-01_065134Z_runtime-nns_3f9161d`](../../HistoryTest/runs/2026-12-01_065134Z_runtime-nns_3f9161d/RUN.md).
- `NNS-1c` unit and synthetic tests on the merge head, 23 passed: [`2026-12-01_004410Z_runtime_e4a68cf`](../../HistoryTest/runs/2026-12-01_004410Z_runtime_e4a68cf/RUN.md).
- `NNS-3` on 1,024 WikiText-2 tokens: Granite 4.0 H Tiny [`2026-12-01_085153Z_runtime-nns-moe-real_babcc61`](../../HistoryTest/runs/2026-12-01_085153Z_runtime-nns-moe-real_babcc61/RUN.md) (`mass=0.8` +2.6 %, 12 % faster); Qwen3-Coder-30B on the PC, baseline only (out of memory) [`2026-12-01_101500Z_runtime-nns-moe-pc_babcc61`](../../HistoryTest/runs/2026-12-01_101500Z_runtime-nns-moe-pc_babcc61/RUN.md).
- `NNS-13` routes and desktop Speed tab: [`2026-12-01_090935Z_runtime-nns_babcc61`](../../HistoryTest/runs/2026-12-01_090935Z_runtime-nns_babcc61/RUN.md) (878 passed), [`2026-12-01_090935Z_claude-ui_babcc61`](../../HistoryTest/runs/2026-12-01_090935Z_claude-ui_babcc61/RUN.md) (393 passed).
- `NNS-5` predicted neurons: Qwen2.5 0.5B low-rank [`2026-12-01_101411Z_runtime-nns-pred-real_c494395`](../../HistoryTest/runs/2026-12-01_101411Z_runtime-nns-pred-real_c494395/RUN.md), gate-guided [`2026-12-01_101412Z_runtime-nns-pred-real_c494395`](../../HistoryTest/runs/2026-12-01_101412Z_runtime-nns-pred-real_c494395/RUN.md), Phi-4-mini [`2026-12-01_101412Z_runtime-nns-pred-real_c494395-2`](../../HistoryTest/runs/2026-12-01_101412Z_runtime-nns-pred-real_c494395-2/RUN.md) (`pred=0.75` +4.2 %, 8.5 % faster). Plan section 7.11.
- `NNS-3` Qwen3-Coder-30B-A3B over 1,024 WikiText-2 tokens on the owner's PC (complete re-run): `mass=0.7` +0.3 % perplexity, 42 % fewer experts, about 2.4x faster [`2026-12-01_112700Z_runtime-nns-moe-pc_babcc61`](../../HistoryTest/runs/2026-12-01_112700Z_runtime-nns-moe-pc_babcc61/RUN.md); post-merge NNS-5 tests [`2026-12-01_104340Z_runtime-nns_a88726f`](../../HistoryTest/runs/2026-12-01_104340Z_runtime-nns_a88726f/RUN.md) (907 passed).
