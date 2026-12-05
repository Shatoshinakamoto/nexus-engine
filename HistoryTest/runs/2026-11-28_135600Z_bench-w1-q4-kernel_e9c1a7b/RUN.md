# 2026-11-28_135600Z_bench-w1-q4-kernel_e9c1a7b — W1: Q4_0 AVX2 matvec kernel speed-up and load-time weight verification cost (backfilled from the thread and w1-runtime.m

- **Date (UTC) / duration:** 2026-11-28T13:56:00Z / not recorded
- **Requested by / task or thread:** Archive benchmarks and protect drives (backfill)
- **Commit / branch / PR:** e9c1a7b / #249, #256
- **Area / components under test:** bench-w1-q4-kernel (bench test)
- **Machine:** cloud container

## What was tested and why

W4 found q4_0 decoding at half the speed of q8_0. W1 added an AVX2 Q4_0 kernel and measured it, together with the cost of the new payload SHA-256 check at load. The numbers were reported in the thread and docs/qa/real-run/w1-runtime.md but never archived as a run.

## How it was run

SmolLM2-135M, 48 tokens, greedy, 4-core cloud CPU; Q8_0, Q4_0 before and after the kernel, F16.

Only a written report of this run is available here: the raw logs are not in this folder.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Q8_0 16.7 tok/s; Q4_0 6.9 -> 10.2 tok/s after the AVX2 kernel; F16 3.5 tok/s. Payload verification at load costs one sequential read of the file, about 0.2 s for 270 MB.

passed not counted, failed not counted, skipped not counted.

## Failures and analysis

None recorded.

## Verdict: pass

Speed-up measured; unit test against the scalar reference passed (RRB-052).

## How to reproduce

See docs/qa/real-run/w1-runtime.md.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/src.2zvr/bug-ledger.md`: result file
- `results/src.2zvr/w1-runtime.md`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-28_135600Z_bench-w1-q4-kernel_e9c1a7b`
