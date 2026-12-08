# 2026-12-08_193039Z_runtime-prequant_1836da1 — NFL-4 real layer check vs BF16 originals

- **Date (UTC) / duration:** 2026-12-08T19:30:39Z / 29.5 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 1836da10637f3d8071cec686ea4f4f7878e6a419 (plus uncommitted changes) / not recorded
- **Area / components under test:** runtime-prequant (integration test)
- **Machine:** cloud container

## What was tested and why

Decoded GPTQ / AWQ / MLX weights of Qwen2.5-0.5B-Instruct and range-fetched FP8 blocks of Qwen3-0.6B compared with range-fetched BF16 tensors of the pinned originals

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 5, failed 0, skipped 0 (tests); exit code 0; duration 29.5 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `1836da10637f` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-08_193039Z_runtime-prequant_1836da1`
