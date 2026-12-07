# 2026-12-07_210913Z_ternary-kernels_bd51ab3 — ARM NEON twin for block-sparse Q8_0: all-blocks-active bit-identical under qemu-aarch64

- **Date (UTC) / duration:** 2026-12-07T21:09:13Z / not recorded
- **Requested by / task or thread:** Neuro-Synaptic thread (request from latency thread)
- **Commit / branch / PR:** bd51ab3de0c8ec2da93ad2dadc547f6aaf1ad343 / not recorded
- **Area / components under test:** ternary-kernels (unit test)
- **Machine:** cloud container

## What was tested and why

block_sparse::all_blocks_active_is_bit_identical_for_q8_0_and_q4_0 failed on aarch64 (reported in run 2026-12-07_210156Z_ternary-kernels_d4791e0): the dense matvec_q8_0 uses its NEON kernel on aarch64 while matvec_q8_0_active_blocks fell back to a scalar loop that rounds differently. Added q8_0_active_neon with the same intrinsics in the same order as simd::matvec_q8_0_neon. Q4_0 has no NEON dense kernel, so it already matched. Also gated the x86-only fast_kernels test module so the crate's tests compile on aarch64.

## How it was run

rustup target aarch64-unknown-linux-gnu, apt qemu-user + gcc-aarch64-linux-gnu; cargo test --release -p nexus-ternary-kernels --lib --target aarch64-unknown-linux-gnu with CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_RUNNER='qemu-aarch64 -L /usr/aarch64-linux-gnu'. Run once with the old block_sparse.rs (before) and once with the new one (after); then the x86 suite.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

aarch64 before: 48 passed, 1 failed (q8_0 must be bit-identical with every block active). aarch64 after: 49 passed, 0 failed, 1 ignored. x86_64: 59 passed, 0 failed, 1 ignored.

passed 108, failed 0, skipped not counted.

## Failures and analysis

None after the change. Speed of the NEON twin is not measurable under emulation (no ARM machine).

## Verdict: pass

No reason recorded.

## How to reproduce

Check out commit `bd51ab3de0c8` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/arm_after.log`: log of the run
- `logs/arm_before.log`: log of the run
- `logs/x86.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_210913Z_ternary-kernels_bd51ab3`
