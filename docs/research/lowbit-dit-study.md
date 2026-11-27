# Study: low-bit quantisation of diffusion transformer blocks (`UNX-RSH-02`)

Recorded: 2026-11-26. Task: page 09 `UNX-RSH-02` ("Low-bit study on diffusion transformer blocks",
P7, after `UNX-RSH-01`, done when: **report with a verdict**). This document is that report; the
measured artifact is `research/weight-compiler/lowbit_dit_study.py` (dependency-free Python in the
`research/weight-compiler/` line, reusing the `UNX-RSH-01` harness's LCG, quantisers and metrics).

## What was studied

A faithful small **DiT block** (the Peebles & Xie adaLN-zero design — the block type behind modern
image/video diffusion transformers): pre-LayerNorm, **six-way conditioning modulation** (shift,
scale and gate for each of the attention and MLP paths, produced by a linear map from the time
embedding), **scaled single-head self-attention** (softmax over token pairs), **GELU MLP**, and both
residuals added back. Declared dims: 8 tokens × 32 channels, MLP width 64, conditioning width 16;
8 weight matrices' worth of parameters quantised: the fused QKV projection, the adaLN modulator and
both MLP matrices — **weights only**, exactly as a compiler quantises (biases and LayerNorm stay in
the reference precision).

## Method

1. **Reference block.** f32 weights expanded from fixed LCG seeds (documented integers, no floats
   hard-coded); the block's arithmetic is pure Python (LayerNorm, softmax, GELU tanh approximation),
   deterministic and finite-checked.
2. **Task 1 — single-call fidelity.** The block's epsilon-update output over a fixed batch of 4
   (x, t, cond) inputs; worst-batch **cosine** and **relative error** against the f32 reference.
3. **Task 2 — the compounding trajectory.** The `UNX-RSH-01` recurrent-state study showed
   weight-space metrics hide drift, so the block is also iterated as the update rule of a
   **16-step synthetic denoising loop** (`x ← x − 0.25·block(x)`) from a fixed start, measuring the
   **final-state relative error**.
4. **Variants.** `affine-8bit` (127 levels, round-half-away), `affine-4bit` (7 levels, same
   transform), `ternary-absmean-g256` (the shared Absmean RTN transform).
5. **Verdict gates (declared, then applied by measurement):** *meets the budget* = cosine ≥ 0.999,
   single-call relative error ≤ 0.02, trajectory ≤ 0.10; *adopt with limits* = cosine ≥ 0.99,
   trajectory ≤ 0.35; otherwise *does not meet the budget*.
6. **Reproducibility.** `--self-check` recomputes every measure against recorded golden values
   (exit 0 = reproduced); `test_lowbit_dit_study.py` pins the arithmetic, the quantiser bounds,
   the gate boundaries, the verdict ordering and the golden check (14 tests).

## Measured result and verdict

| Precision | Single-call cosine (worst) | Single-call rel. error (worst) | Trajectory final rel. error | **Verdict** |
|---|---|---|---|---|
| f32 reference | 1.0 | 0.0 | 0.0 | (reference) |
| **8-bit affine** | **0.999924** | **0.0123** | **0.0075** | **meets the budget** |
| **4-bit affine** | 0.981327 | 0.2003 | 0.1730 | **does not meet the budget** |
| **ternary Absmean g256** | 0.393416 | 1.9746 | 1.4590 | **does not meet the budget** |

**Verdict: on diffusion transformer blocks, adopt 8-bit weights-only quantisation; 4-bit and ternary
RTN do not meet the budget as-is.** The 8-bit block passes all three gates with margin (cosine
0.9999, worst-batch output error 1.2%, and — the interesting one — the compounding trajectory error
*shrinks* to 0.75%, because the loop's update step is contractive under this block). The 4-bit block
fails the limits gate on cosine (0.9813 < 0.99) with a 20% single-call output error; the ternary
block collapses (cosine 0.39), failing an order of magnitude past every gate.

## Why DiT blocks are harder than the RSH-01 measures

The `UNX-RSH-01` image/speech measures saw ternary degradation of roughly 11 dB PSNR / 0.46 SC —
bad but bounded. The DiT block **amplifies** weight error through three mechanisms, and the study's
numbers show it:

1. **The adaLN modulation multiplies.** Every token is scaled by `(1 + scale)` where `scale` is a
   linear map of the conditioning; a quantised modulator row perturbs *every* token of its channel,
   and the perturbation is multiplicative before attention and the MLP even run.
2. **The gates scale the residuals.** `gate_msa` and `gate_mlp` multiply the attention and MLP
   outputs before the residual add — quantisation error in the modulator lands directly in the
   residual stream, which is what the trajectory then compounds (16 steps).
3. **Softmax renormalises.** Attention scores are exponentiated and renormalised, so systematic
   weight error becomes a skewed attention distribution rather than zero-mean noise — the ternary
   cosine collapse (0.39) is this failure mode dominating.

This is the study's contribution to the `UNX-RSH-07` go/no-go table: for the **image-generation**
component kind (DiT-based), the answer under today's evidence is *8-bit yes; below 8-bit, no
without a better-than-RTN scheme (per-channel scales, GPTQ-style rounding or QAT — the `UNX-RSH-09`
question)*.

## Honest caveats

- The block is **synthetic and small** (8×32, single head): the *mechanisms* (modulation
  multiplication, gate residual scaling, softmax renormalisation) are faithful to the architecture,
  but the numbers are not a substitute for measuring a real trained checkpoint (e.g. a DiT-XL/2 or
  a Stable Diffusion 3-class transformer) — that is a `UNX-QA-07` machine measurement. The verdict's
  *shape* (8-bit comfortably in, 4-bit borderline-out on cosine, ternary out) is expected to
  transfer; the exact margins are not.
- Quantisation is **weights-only, per-tensor affine**. Per-channel scales, GPTQ-style rounding or
  quantisation-aware training are not measured here (the last is `UNX-RSH-09`); per-channel 4-bit
  in particular often beats per-tensor by enough to move the verdict, so the 4-bit verdict is
  "does not meet the budget *as-is under per-tensor RTN*", not a universal impossibility claim.
- Activations are f32 throughout; the dynamics/timestep embedding and conditioning inputs are not
  quantised (consistent with the weights-only compiler convention declared above).
- Single-head attention at 8 tokens under-represents the O(T²) score accumulation of real DiT
  layers; the direction of that effect (more tokens → more averaging → slightly better relative
  behaviour) is noted, not measured.

## Reproduce

```bash
python3 research/weight-compiler/lowbit_dit_study.py --study        # the JSON table above
python3 research/weight-compiler/lowbit_dit_study.py --self-check   # exit 0 = golden values reproduced
python3 research/weight-compiler/test_lowbit_dit_study.py           # 14 tests (~60 s; the study re-runs)
```
