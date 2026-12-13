# 2026-12-13_065342Z_claude-ui_baa9159 — claude-ui tests after NTI-121

- **Date (UTC) / duration:** 2026-12-13T06:53:42Z / 16.9 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** baa91599 / not recorded
- **Area / components under test:** claude-ui (unit test)
- **Machine:** cloud container

## What was tested and why

All UI tests incl. the Docker Hub source.

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 577, failed 0, skipped 2 (tests); exit code 0; duration 16.9 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `baa91599` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-13_065342Z_claude-ui_baa9159`
