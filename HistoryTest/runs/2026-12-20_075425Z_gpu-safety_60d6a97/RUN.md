# 2026-12-20_075425Z_gpu-safety_60d6a97 — Per-backend GPU adapter listing + listing-only diagnostic (FM-PC-GPU-0)

- **Date (UTC) / duration:** 2026-12-20T07:54:25Z / 345.3 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 60d6a976f4df4dd81da3dd85d3d5dfc248fc3c32 / not recorded
- **Area / components under test:** gpu-safety (unit test)
- **Machine:** cloud container

## What was tested and why

gpu_safety per-backend enumeration, adapter report, GPU cell error text; Windows type-check of the DX12 path

## How it was run

/tmp/gpuci.sh (cargo tests of nexus-ternary-kernels, runtime fourth_mode_gpu lib tests, gpu cells test binary (cells ignored), diagnostic on Mesa lavapipe, cross check x86_64-pc-windows-gnu)

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 75, failed 1, skipped 37 (tests); exit code 0; duration 345.3 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

bash the commands in command.txt

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-20_075425Z_gpu-safety_60d6a97`
