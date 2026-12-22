# 2026-12-22_102111Z_distil_b815739 — distillation training job and autonomous step on small models, release build, after merging main (b8157397)

- **Date (UTC) / duration:** 2026-12-22T10:21:11Z / 348.8 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** b81573974a08fcdfbc8064099236e78399d92b33 / PR-526
- **Area / components under test:** distil (integration test)
- **Machine:** cloud container

## What was tested and why

Not described.

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 4, failed 1, skipped 0 (tests); exit code 101; duration 348.8 s.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: fail

The command ended with exit code 101.

## How to reproduce

Check out commit `b81573974a08` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_102111Z_distil_b815739`
