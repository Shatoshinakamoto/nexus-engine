# 2026-12-08_091506Z_fourth-mode-caps_ed10747 — CAP-255 / CAP-263 federation tests (real DuckDB, Postgres 16, MariaDB 11.4, git)

- **Date (UTC) / duration:** 2026-12-08T09:15:06Z / 18.4 s
- **Requested by / task or thread:** Claude (fourth mode Domain VII thread)
- **Commit / branch / PR:** ed10747989fdc1f0c501711682fd2e23bb08046a / not recorded
- **Area / components under test:** fourth-mode-caps (integration test)
- **Machine:** cloud container

## What was tested and why

Domain VII CAP-255 federated virtual tables and CAP-263 Arrow/DuckDB analytics: crates/nexus-federation, 8 tests against real engines

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 8, failed 0, skipped 0 (tests); exit code 0; duration 18.4 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `ed10747989fd` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-08_091506Z_fourth-mode-caps_ed10747`
