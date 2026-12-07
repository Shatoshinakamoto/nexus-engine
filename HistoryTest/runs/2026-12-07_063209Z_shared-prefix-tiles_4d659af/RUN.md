# 2026-12-07_063209Z_shared-prefix-tiles_4d659af — Shared-prefix attention tiles: upper bound from page reuse

- **Date (UTC) / duration:** 2026-12-07T06:32:09Z / 22.6 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 4d659afaa5ae29fcaf6e04c7dd1a47135f904a96 / not recorded
- **Area / components under test:** shared-prefix-tiles (bench test)
- **Machine:** cloud container

## What was tested and why

Attention kernel (SmolLM2-135M geometry, 30 layers, batch 8, one thread) per query: 8 queries over the same pages per layer (today's shared-prompt batch) vs own pages, at context 64-4096. Short contexts give the compute floor; the gap above it is the most a tiled kernel could remove.

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 22.6 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `4d659afaa5ae` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_063209Z_shared-prefix-tiles_4d659af`
