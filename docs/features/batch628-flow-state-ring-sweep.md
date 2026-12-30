# Flow-Matching Schedules, Hybrid State Carry, Audio Ring, Slice-Swept Serving & Canonical Model Dedup

## Overview

This batch closes five standalone runtime/CLI gaps across `nexus-runtime` and `nexus-bench`:

- **Canonical path dedup (`direct_load.rs`)** — collapses duplicate `dir--` vs. `lmstudio--`/`ollama--` rows when `--models-dir` overlaps an external store, keeping alias resolution intact.
- **Rectified-flow schedule & DiT token-skip gate (`OGEC-8`, `flow_matching_schedule.rs`)** — shifted Euler/midpoint timestep schedules (`1.0 -> 0.0`) and step-bounded token skipping that preserves step `0` and the final step.
- **Hybrid SSM/Mamba state carry (`SWP-R5`, `hybrid_state_carry.rs`)** — integrity-checked cache fencing model SHA-256, prefix SHA-256, epoch, token length, and total RAM bytes.
- **Audio decoder ring (`RCR-12`, `audio_decoder_ring.rs`)** — owner-isolated round-robin ring multiplexing one loaded Whisper or MusicGen engine with sliding windows and mid-piece condition epochs.
- **Slice-swept serving planner (`RCR-7`, `slice_sweep_serve.rs`)** — admits waiting tiles onto resident slices within a RAM budget while prioritizing interactive foreground tiles (`CCR-1`).
- **`nexus-bench meta-metrics` CLI (`U41`, `RUBRIC-01..03`)** — computes `w_judge_micro`, lists `rubrics-v2` count, and warns on `MEA`/`MRA`.

## How it works

Each helper is a pure, deterministic, zero-`unsafe` library module exported from `crates/nexus-runtime/src/lib.rs`, plus `dedup_canonical_paths` inside `direct_load::list_direct_models` and `cmd_meta_metrics` in `crates/nexus-bench/src/bin/nexus-bench.rs`.

## How it is secure

- **Resource bounds (`CWE-400`, `NIST SP 800-53 SC-5`):** Caps `MAX_FLOW_STEPS` (`256`), `MAX_CARRY_SLOTS` (`32`), `MAX_CARRY_BYTES` (`256 MiB`), `MAX_RING_SESSIONS` (`16`), `MAX_WINDOW_MS` (`30_000 ms`), and rejects zero/exhausted slice RAM budgets.
- **Input & digest integrity (`CWE-20`, `CWE-345`, `OWASP ASVS L2 V5.1`):** Validates finite shifts/ratios, 64-char lowercase hex SHA-256 digests, ASCII identifiers, and `nexus-bench` CLI option allow-lists (`cli.rs`).
- **Tenant/owner isolation (`CWE-639`):** `AudioDecoderRing::update_condition` and `remove` verify exact `owner` match and return uniform `NotFound`.
- **Foreground priority (`CCR-1`):** `plan_next_slice_batch` orders interactive tiles ahead of background batch work.

## How to use it

```bash
nexus-bench meta-metrics --cal-items 20 --mae-micro 90000 --agreement-micro 800000 --alias MEA
```

Call `build_flow_schedule`, `allow_dit_token_skip`, `HybridStateCarry`, `AudioDecoderRing`, and `plan_next_slice_batch` directly from `nexus_runtime`.

## Dependencies

Existing workspace crates only: `std`, `serde`, `thiserror`, `serde_json`, `nexus-bench`. Zero new external crates.

## Limitations

- `flow_matching_schedule`, `hybrid_state_carry`, `audio_decoder_ring`, and `slice_sweep_serve` are pure planning/gating modules not yet wired to live GPU Flux/SD3, Mamba-hybrid, Whisper/MusicGen, or disk-streaming serve loops.
- `dedup_canonical_paths` uses `std::fs::canonicalize` fallback to the raw path if unreadable, keeping existing alias resolution unchanged.

## Troubleshooting

- **`InvalidStepCount` / `InvalidShift` / `InvalidRatio`:** Ensure `steps` is in `1..=256`, `shift` is finite in `[0.1, 12.0]`, and ratios are finite in `[0.0, 1.0]`.
- **`ByteBudgetExceeded` / `SlotLimitReached`:** Evict unused SSM carry slots before storing a new handle.
- **`bad_meta_metrics` (`nexus-bench`):** Supply non-negative `--mae-micro` and `--agreement-micro` within `0..=1_000_000`.
