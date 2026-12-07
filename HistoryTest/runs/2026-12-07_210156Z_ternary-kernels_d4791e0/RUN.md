# 2026-12-07_210156Z_ternary-kernels_d4791e0 — LAT-15 NEON twin of the exact attention fast path: bit-identical under qemu-aarch64 (opt-in)

- **Date (UTC) / duration:** 2026-12-07T21:01:56Z / not recorded
- **Requested by / task or thread:** latency audit LAT-15
- **Commit / branch / PR:** d4791e0d / not recorded
- **Area / components under test:** ternary-kernels (unit test)
- **Machine:** cloud container

## What was tested and why

LAT-15: ARM/NEON version of attention_fast.rs (scores 4 tokens per step, values in 4-wide registers), bit-identical to the aarch64 scalar path. No ARM machine is available, so correctness only.

## How it was run

Uncommitted working tree on top of the commit shown (committed right after). Installed qemu-user + gcc-aarch64-linux-gnu + rustup target aarch64-unknown-linux-gnu in the cloud box; cargo test --release -p nexus-ternary-kernels --lib --target aarch64-unknown-linux-gnu run under qemu-aarch64 with NEXUS_NEON_ATTENTION=1 and =0. A deliberate panic in scores_neon confirmed the test reaches the NEON body when =1. fast_kernels.rs test module gated to x86_64 locally only (see NOTE). Then x86 suite.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

aarch64: fast_attention_is_bit_identical_to_scalar, multi_shared_is_bit_identical_to_per_query, multi_shared_refuses..., gqa/window/sinks tests pass with NEON on and off (48 passed). 1 failure in both runs and also WITHOUT this change: block_sparse::all_blocks_active_is_bit_identical_for_q8_0_and_q4_0 (pre-existing on aarch64, NNS-1 code; reported). x86: 61 passed, 1 ignored.

passed 109, failed 1, skipped not counted.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: partial

Speed cannot be measured under emulation, so the NEON body is opt-in (NEXUS_NEON_ATTENTION=1) until timed on real ARM hardware.

## How to reproduce

Check out commit `d4791e0d` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/NOTE.txt`: log of the run
- `logs/arm.log`: log of the run
- `logs/x86.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_210156Z_ternary-kernels_d4791e0`
