# NXLLM N5 report: dense-to-MoE and attention-to-SSM by distillation (2026-12-08)

NXLLM-ROADMAP section 6, N5 ("learning-based structural changes") asks for "a published method + report, or an
honest 'does not meet budget'". This page is that report. Both methods are measured on a real model against a
fidelity budget that was fixed before any run. No converter ships from it: NEXUS still has no dense-to-MoE or
attention-to-SSM conversion command, and the status board row stays as it was.

Evidence: run [`2026-12-08_110502Z_nxllm-n5-studies_1fe26f0`](../../HistoryTest/runs/2026-12-08_110502Z_nxllm-n5-studies_1fe26f0/RUN.md)
(`results.json` holds every number below). Script: [`scripts/real/nxllm_n5_studies.py`](../../scripts/real/nxllm_n5_studies.py),
options in [`real-measurement-scripts.md`](../commands/real-measurement-scripts.md).

## Setup

- Model: SmolLM2-135M-Instruct (Llama layout, 30 layers, SwiGLU FFN 576 -> 1536, 9 heads / 3 KV heads), float32.
- Data: WikiText-2 raw (CC BY-SA 3.0; only its SHA-256 is recorded). Evaluation: 40 non-overlapping windows of
  256 tokens from the test split. Training and calibration: random 256-token windows of the train split, batch 4.
- Budget: held-out perplexity at most **+5%** over the dense model. Dense perplexity 33.97, so the line is 35.66.
- Machine: cloud box, 4 vCPU, CPU only. 200 optimiser steps per training stage. Total run 79 minutes.

## Method A: dense FFN to MoE by expert clustering ("MoEfication")

1. In every layer, cluster the 1536 FFN neurons into 8 equal experts with balanced k-means over their normalised
   gate and up weight rows. Regrouping alone does not change the model (checked: same perplexity as dense).
2. Fit a linear router per layer by least squares, predicting each expert's activation norm from the layer
   input, on 8 calibration batches.
3. Route each token to its top-k experts, then distil end to end against the dense model (KL on next-token
   distributions): first the routers only, then routers plus FFN weights.

| Active experts | FFN active | Oracle routing | Router, no training | Routers distilled | Routers + FFN distilled | Verdict |
|---|---:|---:|---:|---:|---:|---|
| 4 of 8 | 50% | 220.8 | 343.3 | 262.4 | 107.5 (3.17x) | does not meet budget |
| 2 of 8 | 25% | 6,575 | 41,326 | 10,617 | 718.8 (21.2x) | does not meet budget |

"Oracle" picks the experts whose real activations are largest, so it is the best any router could do with this
clustering. Even oracle routing at 50% of the FFN loses 6.5x perplexity: SmolLM2's SiLU-gated FFN has no
ReLU-style activation sparsity, so dropping half the neurons removes real signal. Distillation helps a lot (343 to
108) but stays far over budget after 200 steps, and the trend does not suggest a cheap fix.

**Verdict A: does not meet the budget** on this model at this training scale.

## Method B: attention layers to a gated linear recurrence (SSM) by distillation

1. Replace chosen attention layers with a gated linear recurrence, an SSM in its recurrent form:
   `S_t = g_t * S_{t-1} + phi(k_t) v_t^T`, `y_t = phi(q_t)^T S_t / (phi(q_t)^T z_t)`. Its state per head is a fixed
   128 x 64 matrix, so the layer needs no KV cache. Training uses the exact causal parallel form.
2. Start q/k/v/o from the layer's own weights (RoPE kept). The feature map `phi` is a learnable Hedgehog-style map
   `[softmax(Wx), softmax(-Wx)]` with `W` initialised to the identity. A per-head gate starts near 0.98.
3. Stage 1: match each replaced layer's own attention output (relative MSE), with teacher-forced inputs.
   Stage 2: KL distillation of the whole model, training the new layers' parameters and projections.

| Layers replaced | KV cache left | Initial | After stage 1 | After stage 2 | Delta vs dense | Verdict |
|---|---:|---:|---:|---:|---:|---|
| 1 (layer 15) | 97% | 35.39 | 34.35 | 34.26 | +0.87% | meets budget |
| 3 (1, 15, 29) | 90% | 48.94 | 35.18 | 34.79 | +2.42% | meets budget |
| 10 (every third) | 67% | 150.9 | 41.45 | 37.83 | +11.4% | does not meet budget |

**Verdict B: meets the budget for a few layers (up to 3 of 30), not for a third of the model.** The savings it buys
are small at that size (a 10% smaller KV cache at 3 layers). The trend (initial 151 down to 37.8 at 10 layers in
400 steps) suggests that more training would move the line, but this report claims only what was measured.

## What it shows

- Clustering a SwiGLU FFN into experts after training is not a viable conversion at small budgets. A
  method for such models would need much longer distillation or training from the upcycled state. NEXUS already
  has MoE up-cycling for growth (`nexus-runtime grow`), which adds experts rather than removing compute.
- Distilling a few attention layers into a gated linear recurrence works within +5% at small scale. It is the
  more promising of the two methods for the long-context memory goal. A conversion feature would need the
  recurrent decode path in the runtime and a long-context quality check, which this study does not cover.

## Limits

- One small model, one text domain, 256-token windows. Short windows do not test the long-context recall that
  linear recurrences are known to lose; a long-context retrieval test is required before any product use.
- Only 200 steps per stage on CPU. Larger budgets might change both verdicts.
- Method A computes every expert and masks the result: it measures quality only. The FFN fraction is analytic.
- Results are measurements, not a shipped converter. The N5 rule holds: nothing ships without a report, and this
  report does not recommend shipping either converter yet.

## Reproduce

```bash
~/venv-ref/bin/python -I scripts/real/nxllm_n5_studies.py --model <SmolLM2-135M-Instruct folder> \
  --data <folder with WikiText-2 raw test.parquet + train.parquet> --out n5-out \
  --windows 40 --steps 200 --topk 4 2 --ssm-layers 1 3 10 --calib-batches 8 --kmeans-iters 8
```
