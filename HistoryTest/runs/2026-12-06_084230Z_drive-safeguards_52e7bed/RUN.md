# 2026-12-06_084230Z_drive-safeguards_52e7bed — DRV-13 auto-throttle: nexus-ollama auto_throttle, storage_guard (median baseline), write_guard, big_model tests

- **Date (UTC) / duration:** 2026-12-06T08:42:30Z / 5.6 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 52e7bedc7d03941ce6bf112798fe8a92708dfe5c (plus uncommitted changes) / not recorded
- **Area / components under test:** drive-safeguards (unit test)
- **Machine:** cloud container

## What was tested and why

Not described.

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 42, failed 1, skipped 0 (tests); exit code 101; duration 5.6 s.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: fail

The command ended with exit code 101.

## How to reproduce

Check out commit `52e7bedc7d03` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-06_084230Z_drive-safeguards_52e7bed`
