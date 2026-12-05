# 2026-12-05_150803Z_runtime_1cea493 — Supervisor refuses hard-linked programs (AUD-NEX-04)

- **Date (UTC) / duration:** 2026-12-05T15:08:03Z / 86.9 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 1cea493321065f27d0835c6953c9dda9ef85f884 (plus uncommitted changes) / not recorded
- **Area / components under test:** runtime (integration test)
- **Machine:** cloud container

## What was tested and why

serving_supervisor integration tests incl. hard link to a file outside the trusted dir; supervised_service unit tests

## How it was run

cargo test -p nexus-runtime --test runtime_integration serving_supervisor; cargo test -p nexus-runtime --lib supervised_service

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 6, failed 0, skipped 0 (tests); exit code 0; duration 86.9 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `1cea49332106` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-05_150803Z_runtime_1cea493`
