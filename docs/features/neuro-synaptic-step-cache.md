# Neuro-Synaptic diffusion step cache (`NNS-7`)

## 1. Overview

Part of the Nexus Neuro-Synaptic Runtime plan ([`roadmap/NEURO-SYNAPTIC-PLAN.md`](../roadmap/NEURO-SYNAPTIC-PLAN.md)).
A multi-step diffusion model (Stable Diffusion 2.1-base on the native backend, see
[`native-multistep-diffusion.md`](native-multistep-diffusion.md)) runs its U-Net once per denoising step, twice with
classifier-free guidance. Neighbouring steps predict very similar noise, so the step cache lets some steps reuse the
previous step's guided noise prediction instead of running the U-Net again (the idea of DeepCache 2023 and TeaCache
2024, applied here to the whole U-Net).

On SD 2.1-base at 512 x 512 with 20 DDIM steps (4 vCPU cloud), `adaptive=0.1` made pictures about **1.95x faster**
with the same layout and subject; the picture is not identical to the no-cache picture (mean PSNR 25.7 dB). It is
**off by default** (rule `NNS-SR-1`).

## 2. How it works

```mermaid
flowchart LR
  S[step i] --> Q{StepCache.should_skip}
  Q -- no --> U[U-Net x2, guidance] --> E[noise prediction]
  Q -- yes --> R[reuse the previous guided prediction] --> E
  E --> O[StepCache.observe: change rate between computed steps] --> N[scheduler step]
```

- `crates/nexus-runtime/src/neuro_step_cache.rs`:
  - `StepCacheMode`: `Off`, `Every(n)`, `Adaptive(threshold)`, parsed from a short allow-listed text.
  - `StepCache`: per-run state. The first `WARMUP_STEPS` (2) steps and the last step always run the U-Net (early steps
    set the layout, the last one the fine detail).
    - `every=<n>`: after the warm-up, one step in `n` runs the U-Net and the others reuse its prediction.
    - `deep=<n>[:<depth>]` (NNS-7 part 2, research, measured worse): DeepCache inside the U-Net. One step in `n`
      (`2..5`) runs the whole U-Net and keeps every up-block output; the other steps run only the outer `depth`
      (`1` or `2`) down and up blocks and reuse the deeper features (`unet_deepcache.rs`). On CPU a depth-1 pass
      still costs about 60 % of a full pass, so it saved less and changed the picture more than `adaptive=0.1`
      (plan section 7.23, run `2026-12-07_225346Z_runtime-nns-deepcache-real_50c8359`).
    - `adaptive=<threshold>`: after each computed step it measures how much the prediction changed since the previous
      computed step (mean absolute difference relative to the mean magnitude, per step). It keeps reusing while the
      estimated accumulated change stays under the threshold, at most `MAX_CONSECUTIVE_SKIPS` (3) steps in a row.
  - `generate_cached(pipeline, request, mode)`: runs `SdPipeline::generate_with_hooks` with a pre-step skip hook and a
    post-step observer. `Off` calls the pipeline with no hooks, which gives exactly the pixels of `generate` (tested).
- `crates/nexus-runtime/src/image_produce.rs`: the SD 2 multi-step image path calls `generate_cached` with
  `StepCacheMode::from_env()`.

## 3. How it is secure

| Threat | Control | Reference |
|---|---|---|
| A malformed or hostile setting | Allow-list grammar (`off`, `every=2..4`, `adaptive=0.01..1`, `deep=2..5[:1|2]`), at most 32 bytes, non-finite numbers refused; an invalid value leaves the cache off with one warning. | CWE-20, NIST SP 800-53 SI-10, OWASP ASVS V5.1, `NNS-SR-2` |
| Unbounded work or memory | Only one previous prediction (numbers, one latent's size) is kept per run and dropped at the end; skips are capped in a row. | CWE-400, NIST SP 800-53 SC-5 |
| Data leaking between requests | The state lives for one request only; it holds no prompts or pixels. | CWE-200 |
| A corrupt trajectory | The pipeline refuses a skip at step 0 and a replacement of the wrong shape; the policy never asks for either. | CWE-754 |
| Quality silently lower | Off by default; the setting is read only from the operator's environment, never from a request. | `NNS-SR-1` |

## 4. How to use it

```bash
# Recommended trade-off: about 2x faster, closest pictures of the measured settings
NEXUS_NNS_STEP_CACHE=adaptive=0.1 nexus-runtime ...
# Fixed pattern: run the U-Net on every second step after the warm-up
NEXUS_NNS_STEP_CACHE=every=2 nexus-runtime ...
# Off (default)
NEXUS_NNS_STEP_CACHE=off
```

From Rust: `neuro_step_cache::generate_cached(&pipeline, &request, StepCacheMode::parse("adaptive=0.1")?)`; the
result's `skipped_steps` counts the U-Net passes saved.

Measure on your own machine:

```bash
NEXUS_REAL_SD2_DIR=<sd21-base folder> NEXUS_SD2_OUT=<png folder> \
  cargo test --release -p nexus-runtime --test nns_step_cache_real -- --nocapture
```

Optional: `NEXUS_NNS_STEPS` (4..50, default 20), `NEXUS_NNS_SIDE` (256, 384 or 512, default 512),
`NEXUS_NNS_STEP_SETTINGS` (comma-separated settings).

## 5. Dependencies

No new crates. Uses `candle-core` (already used by the diffusion backend) to read the noise prediction.

## 6. Limitations and known risks

- The picture changes: same layout and subject, different details (section 7.12 of the plan). At `adaptive=0.3` a
  faint ghost appeared behind the apple and at `adaptive=0.2` and `0.3` a small table appeared in the reading room.
- Only the native SD 2 multi-step path uses it. SD-Turbo runs 1 to 8 steps, too few to cache between.
- It reuses the whole U-Net output, not inner block features (DeepCache proper); that finer cache is open.
- One setting for the whole runtime; there is no per-request choice and no desktop control yet.

## 7. Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| `NEXUS_NNS_STEP_CACHE ignored, step cache stays off` on stderr | Value outside the grammar. | Use `off`, `every=2`, `every=3`, `every=4`, `adaptive=<0.01..1>` or `deep=<2..5>[:<1|2>]`. |
| No speed-up | Cache off, a 1-8 step model, or very few steps. | Set the variable; use 20 or more steps. |
| Artefacts or a changed scene | Threshold too high. | Lower to `adaptive=0.1` or turn it off. |

## 8. Test evidence

- SD 2.1-base, 3 prompts x 6 settings, 512 px, 20 DDIM steps:
  [`2026-12-01_165246Z_runtime-nns-stepcache-real_9cc7e11`](../../HistoryTest/runs/2026-12-01_165246Z_runtime-nns-stepcache-real_9cc7e11/RUN.md)
  (contact sheet in `artifacts/`).
- Unit tests in `neuro_step_cache.rs` (grammar, warm-up and last step protected, adaptive caps runs) and the NNS / SD
  regression, 868 passed: [`2026-12-01_165411Z_runtime-nns_9cc7e11`](../../HistoryTest/runs/2026-12-01_165411Z_runtime-nns_9cc7e11/RUN.md).
