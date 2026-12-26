# 2026-12-26_171818Z_desktop_5c8de66 — Desktop core: the parity test again after the order of one table was repaired

- **Date (UTC) / duration:** 2026-12-26T17:18:18Z / 1.4 s
- **Requested by / task or thread:** community-hub
- **Commit / branch / PR:** 5c8de6633aa62406813be4804737fc29cca308b0 / claude/project-thread-1v2ag8
- **Area / components under test:** desktop (unit test)
- **Machine:** cloud container

## What was tested and why

CSH-53; the one failed test of run 2026-12-26_171229Z_desktop_487f893-2

## How it was run

cargo test, debug build

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 12, failed 1, skipped 0 (tests); exit code 101; duration 1.4 s.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: fail

The command ended with exit code 101.

## How to reproduce

cd claude-rust && cargo test --locked -p claude-rust-core --test parity

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_171818Z_desktop_5c8de66`
