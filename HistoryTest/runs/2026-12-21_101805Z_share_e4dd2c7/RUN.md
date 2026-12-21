# 2026-12-21_101805Z_share_e4dd2c7 — CSH-11: runtime share routes

- **Date (UTC) / duration:** 2026-12-21T10:18:05Z / 9.5 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** e4dd2c7d33f023be3ddff29e38558eb6b91a3f3f / not recorded
- **Area / components under test:** share (integration test)
- **Machine:** cloud container

## What was tested and why

share_routes unit tests (plain names, refusals incl. symlink), management-route predicate, lab test incl. seed root check, clippy, coverage audit

## How it was run

cloud cargo

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 7, failed 0, skipped 0 (tests); exit code 0; duration 9.5 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `e4dd2c7d33f0` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-21_101805Z_share_e4dd2c7`
