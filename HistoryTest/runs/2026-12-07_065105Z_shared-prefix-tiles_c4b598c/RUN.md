# 2026-12-07_065105Z_shared-prefix-tiles_c4b598c — Tiles lab: per-query loop vs chunked multi-query loop over shared pages

- **Date (UTC) / duration:** 2026-12-07T06:51:05Z / 7.7 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** c4b598cf7482173f530e637232adf2fc10d4d8a9 / not recorded
- **Area / components under test:** shared-prefix-tiles (bench test)
- **Machine:** cloud container

## What was tested and why

8 queries over the same pages per layer (SmolLM2 geometry, 30 layers, one thread), same dot-product primitive in both loops; checks bit identity and speed at 1.4K and 4K tokens with chunks of 32 and 128.

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 7.7 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `c4b598cf7482` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_065105Z_shared-prefix-tiles_c4b598c`
