# 2026-12-01_203817Z_runtime-ogec_125c731 — OGEC-1b: shared GroupNorm statistics for tiled SD VAE decoding at 768 px (full, plain tiles, downscaled estimate, synced

- **Date (UTC) / duration:** 2026-12-01T20:38:17Z / 2937.3 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 125c73198a2b7f45737a3135424852266b6e0f34 / not recorded
- **Area / components under test:** runtime-ogec (other test)
- **Machine:** cloud container

## What was tested and why

Not described.

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 2937.3 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `125c73198a2b` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-01_203817Z_runtime-ogec_125c731`
