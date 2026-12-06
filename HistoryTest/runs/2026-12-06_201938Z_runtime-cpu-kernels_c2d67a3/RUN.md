# 2026-12-06_201938Z_runtime-cpu-kernels_c2d67a3 — Transposed 8-way hsum in exact Q8_0 kernels: A/B on real models

- **Date (UTC) / duration:** 2026-12-06T20:19:38Z / 1339.7 s
- **Requested by / task or thread:** thread: Brainstorm faster parallel runtime methods (RTM-5, RTM-6)
- **Commit / branch / PR:** c2d67a3d592ef04cf24747df37363f69fed966cf / not recorded
- **Area / components under test:** runtime-cpu-kernels (bench test)
- **Machine:** cloud container

## What was tested and why

Decode tok/s, prompt-processing time on a ~256-word prompt, and greedy-token equality with NEXUS_EXACT_TRANSPOSED_HSUM on vs off (NEXUS_CPU_KERNELS=exact). The paths are bit-identical by construction; any token difference fails the run.

## How it was run

python3 -I tests/real/runtime/exact_hsum_ab.py on 5 GGUF models (Q8_0 and K-quant transcoded), 3 reps each, release build, idle 4 vCPU cloud VM.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 1339.7 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

python3 -I tests/real/runtime/exact_hsum_ab.py --models <models dir> --runtime target/release/nexus-runtime --out results/hsum_ab.json --long-words 256

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-06_201938Z_runtime-cpu-kernels_c2d67a3`
