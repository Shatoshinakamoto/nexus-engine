# Spatial-LoRA Promotion Gate & Cold/Warm Eval Scorer (`SPATIAL-07`, `U39`)

## Overview

`crates/nexus-runtime/src/spatial_eval.rs` implements the deterministic evaluation comparator (`SPATIAL-07`, `U39`) used to compare a base model against a candidate `Spatial-LoRA` adapter on matched CAD-DSL, 2D Blueprint-IR, and Unreal Engine 5 Blueprint fixture sets.

## How it works

1. `compare_spatial_arms(base_samples, cand_samples)` validates both arms for bounded size (`MAX_EVAL_SAMPLES = 10_000`), non-empty unique `case_id` values, identical fixture sets, and finite non-negative `cold_latency_ms` / `warm_latency_ms` measurements (reporting cold and warm medians separately per the Abrash rule).
2. It aggregates `syntax_valid_rate`, `kernel_valid_rate`, `dim_accurate_rate`, and `draft_stamp_rate` per arm and calculates deltas.
3. It emits a fail-closed `PromotionDecision`:
   - `InsufficientSamples` if matched fixtures `< MIN_EVAL_CASES` (`10`),
   - `RejectedSafetyMissingDraftStamp` if any candidate output lacks the PE/architect draft-only stamp,
   - `RejectedRegression` if syntax, kernel, or dimensional accuracy drops below the base arm,
   - `PromotableCandidate` only when safety holds, no metric regresses, and `kernel_valid_delta > 0` or `dim_accurate_delta > 0`,
   - `NoMeasuredGain` otherwise.

## How it is secure

- **Fail-closed safety & engineering disclaimer (`NIST SP 800-53 CA-2, SI-10`, `OWASP ASVS V5.1`)**: Always attaches `DRAFT_ONLY_DISCLAIMER` and rejects any candidate missing `draft_stamp_present`.
- **Input integrity (`CWE-20`)**: Rejects mismatched fixture IDs, duplicate or blank IDs, and `NaN`, `Inf`, or negative latency values.
- **Bounded resources (`CWE-400`)**: Caps input slices at `10_000` samples per arm.

## How to use it

Pass matched recorded evaluation outputs from base and LoRA runs into `compare_spatial_arms(&base, &candidate)` before promoting a spatial adapter.

## Dependencies

Pure Rust standard library plus `serde`, `thiserror`, and `crate::spatial_core::DRAFT_ONLY_DISCLAIMER`. Zero new crates.

## Limitations

This module scores recorded fixture outcomes only; it does **not** load models, run inference, or train LoRA adapters. Live base-vs-LoRA benchmark runs on real checkpoints remain pending under `SPATIAL-07`.

## Troubleshooting

- **`FixtureMismatch`**: Ensure both arms were evaluated on the exact same set of `case_id` values.
- **`InvalidLatency`**: Replace missing/`NaN`/negative timings with measured finite milliseconds.
- **`RejectedSafetyMissingDraftStamp`**: Fix the candidate prompt or post-processor so every emitted artifact retains `DRAFT_ONLY_DISCLAIMER`.
