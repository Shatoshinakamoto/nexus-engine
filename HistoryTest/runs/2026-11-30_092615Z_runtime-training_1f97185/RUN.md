# 2026-11-30_092615Z_runtime-training_1f97185 — NRT-9 CLI smoke after merging #345 (CLI now runs on a 16 MiB-stack thread)

- **Date (UTC) / duration:** 2026-11-30T09:26:15Z / 22.5 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 1f971857eb4b5679cfad20c1626a92e5abe52de1 / not recorded
- **Area / components under test:** runtime-training (e2e test)
- **Machine:** cloud container

## What was tested and why

train-lora 2 steps and run --adapter on Qwen 2.5 0.5B, after main changed how the CLI thread starts

## How it was run

nexus-runtime train-lora ... --steps 2; nexus-runtime run ... --adapter

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 22.5 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `1f971857eb4b` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-30_092615Z_runtime-training_1f97185`
