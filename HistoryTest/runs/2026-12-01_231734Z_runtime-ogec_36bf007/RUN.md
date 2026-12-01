# 2026-12-01_231734Z_runtime-ogec_36bf007 — OGEC-7: generator engines released when idle or short of memory (real speech, music, SD-Turbo)

- **Date (UTC) / duration:** 2026-12-01T23:17:34Z / 394.8 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 36bf007b473446527fc77ede1916068ea77af2f3 (plus uncommitted changes) / not recorded
- **Area / components under test:** runtime-ogec (other test)
- **Machine:** cloud container

## What was tested and why

Not described.

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 1; duration 394.8 s.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: fail

The command ended with exit code 1.

## How to reproduce

Check out commit `36bf007b4734` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-01_231734Z_runtime-ogec_36bf007`
