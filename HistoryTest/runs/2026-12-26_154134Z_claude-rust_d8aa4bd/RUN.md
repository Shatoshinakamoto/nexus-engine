# 2026-12-26_154134Z_claude-rust_d8aa4bd — Joined engine rows: locks, budgets, person first, test rail, durable turns, events, merge queue

- **Date (UTC) / duration:** 2026-12-26T15:41:34Z / 399.0 s
- **Requested by / task or thread:** Claude (Sheprd thread)
- **Commit / branch / PR:** d8aa4bd26df8d311effda3b1196ef4a63e8859e3 / not recorded
- **Area / components under test:** claude-rust (e2e test)
- **Machine:** cloud container

## What was tested and why

SHP-1, SHP-8, SHP-11, SHP-13, SHP-14, SHP-17 and SHP-24 together on main

## How it was run

replay.sh: the CI jobs that a change of claude-rust, claude-ui and docs can affect

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 338, failed 0, skipped 4 (tests); exit code 1; duration 399.0 s.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: fail

The command ended with exit code 1.

## How to reproduce

Check out commit `d8aa4bd26df8` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_154134Z_claude-rust_d8aa4bd`
