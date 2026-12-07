# 2026-12-07_092048Z_ternary-kernels_55df329 — LC-29 ternary AVX2 matvec decodes 16 weights per load: 1.24x, bit-identical

- **Date (UTC) / duration:** 2026-12-07T09:20:48Z / not recorded
- **Requested by / task or thread:** latency audit LC-29
- **Commit / branch / PR:** 55df3299 / not recorded
- **Area / components under test:** ternary-kernels (bench test)
- **Machine:** cloud container

## What was tested and why

Grouped 2-bit ternary matvec (every Ternary2BitGrouped tensor). Is a faster inner loop possible with exactly the same output bits? Owner rule: ship only measured winners.

## How it was run

examples/ternary_kernel_lab.rs: fixed-seed weights, group size 128 (converter default), Qwen2.5-0.5B FFN shapes 4864x896 and 896x4864 plus odd 1000x1003; 300 interleaved reps per kernel, median; 3 runs. Candidates tried first in the same lab: sign-flip single add (0.85x), four accumulators (0.85x, not bit-identical), 16 weights per 4-byte load (1.3-1.5x, bit-identical), 32 weights per 8-byte load (1.06x). The 16-weight form went into simd.rs. Uncommitted working tree on top of the commit shown (committed right after this run).

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Shipped vs previous: 4864x896 750 vs 931 us (1.24x), 896x4864 752 vs 933 us (1.24x), 1000x1003 190-202 vs 236-251 us (1.24x); bit_equal true on all shapes in all runs. Unit test grouped_avx2_16_wide_matches_scalar_bits (random bytes incl. reserved 0b11, odd groups, tails) passes; nexus-ternary-kernels 60 passed, 1 ignored; nexus-runtime --lib 975 passed, 4 ignored.

passed 1035, failed 0, skipped not counted.

## Failures and analysis

None recorded.

## Verdict: pass

No reason recorded.

## How to reproduce

cargo build --release -p nexus-ternary-kernels --example ternary_kernel_lab && target/release/examples/ternary_kernel_lab 300; cargo test --release -p nexus-ternary-kernels; cargo test --release -p nexus-runtime --lib

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/candidate_d16_lab_version.rs`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/kernels-tests.log`: log of the run
- `logs/runtime-lib.log`: log of the run
- `logs/ternary_kernel_lab.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_092048Z_ternary-kernels_55df329`
