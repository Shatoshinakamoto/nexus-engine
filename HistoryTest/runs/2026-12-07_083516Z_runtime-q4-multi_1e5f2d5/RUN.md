# 2026-12-07_083516Z_runtime-q4-multi_1e5f2d5 — Kernels + runtime library tests and the real E2B tests after the Q4_0 multi-input kernel

- **Date (UTC) / duration:** 2026-12-07T08:35:16Z / 233.1 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 1e5f2d5a5e418f12c8e362e7e48505363b6ee8b1 / not recorded
- **Area / components under test:** runtime-q4-multi (unit test)
- **Machine:** cloud container

## What was tested and why

nexus-ternary-kernels lib tests (incl. q4_0_multi_matches_the_single_input_kernel_bit_for_bit), nexus-runtime lib tests, gemma4_e2b_native (answers + batched equals token path)

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 1028, failed 0, skipped 5 (tests); exit code 0; duration 233.1 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `1e5f2d5a5e41` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_083516Z_runtime-q4-multi_1e5f2d5`
