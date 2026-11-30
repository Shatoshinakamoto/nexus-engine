# 2026-11-30_234107Z_runtime-deepseek-train_2a1424b — Trainer tests after merging main (PR #366) into the NRT-3b branch

- **Date (UTC) / duration:** 2026-11-30T23:41:07Z / 5.6 s
- **Requested by / task or thread:** Build full native NEXUS runtime (NRT-3b)
- **Commit / branch / PR:** 2a1424bbcff54f077148ffab157ee801d78a3f71 / not recorded
- **Area / components under test:** runtime-deepseek-train (unit test)
- **Machine:** cloud container

## What was tested and why

Re-check after merging the latest main (Rubik's Cube RCR-4 part 2, no overlap with the trainer): whole workspace builds its tests, lora_deepseek and lora_native pass.

## How it was run

cargo test --release -p nexus-runtime --test lora_deepseek --test lora_native (workspace --no-run built cleanly just before)

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 12, failed 0, skipped 0 (tests); exit code 0; duration 5.6 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cargo test --release -p nexus-runtime --test lora_deepseek --test lora_native

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-30_234107Z_runtime-deepseek-train_2a1424b`
