# 2026-12-12_164458Z_runtime-vision_c592568 — PRC-18 Qwen3-VL regressions rerun with the cloud disk floor lowered

- **Date (UTC) / duration:** 2026-12-12T16:44:58Z / 1.3 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** c592568f90b49111046af5ab1a5751016d6ea0b4 / not recorded
- **Area / components under test:** runtime-vision (unit test)
- **Machine:** cloud container

## What was tested and why

Same suite as run 163959Z; that run's one failure (lora_native update_replay) was the training free-space floor on the 11 GB-free cloud disk, not code. Rerun with NEXUS_GROWTH_MIN_FREE_GIB=1.

## How it was run

cargo test --release, cloud box

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 9, failed 1, skipped 0 (tests); exit code 101; duration 1.3 s.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: fail

The command ended with exit code 101.

## How to reproduce

Check out commit `c592568f90b4` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_164458Z_runtime-vision_c592568`
