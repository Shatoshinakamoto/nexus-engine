# 2026-11-28_161719Z_runtime-server-after-supervisor_0d47df9 — Existing real-server suite after supervisor wiring

- **Date (UTC) / duration:** 2026-11-28T16:17:19Z / 35.8 s
- **Requested by / task or thread:** Wire batching, paging and supervisor into serving
- **Commit / branch / PR:** 0d47df99391b6e8d10271cedc2c55425197e5c24 (plus uncommitted changes) / claude/project-thread-n5y0r4
- **Area / components under test:** runtime-server-after-supervisor (e2e test)
- **Machine:** cloud container

## What was tested and why

The 11 W1 real-server tests and the HF greedy test on the merged tree

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 10, failed 0, skipped 1 (tests); exit code 0; duration 35.8 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `0d47df99391b` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-28_161719Z_runtime-server-after-supervisor_0d47df9`
