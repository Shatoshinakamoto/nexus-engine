# 2026-12-26_173406Z_claude-ui_b398c9f — NEXUS Desktop in the browser: projects, photos, memory

- **Date (UTC) / duration:** 2026-12-26T17:34:06Z / 54.8 s
- **Requested by / task or thread:** easy-use-ui
- **Commit / branch / PR:** b398c9f5902bbb177d467ef0d7e0d6b61c11c70d / not recorded
- **Area / components under test:** claude-ui (other test)
- **Machine:** cloud container

## What was tested and why

Every view and main flow in light and dark, with axe-core and the real Content-Security-Policy

## How it was run

four parts side by side

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 54.8 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `b398c9f5902b` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_173406Z_claude-ui_b398c9f`
