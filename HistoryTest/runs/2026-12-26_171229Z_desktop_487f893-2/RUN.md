# 2026-12-26_171229Z_desktop_487f893-2 — Desktop core: all tests

- **Date (UTC) / duration:** 2026-12-26T17:12:29Z / 320.1 s
- **Requested by / task or thread:** community-hub
- **Commit / branch / PR:** 487f8938889ae749edd837a621849a17f5fe2e22 / claude/project-thread-1v2ag8
- **Area / components under test:** desktop (unit test)
- **Machine:** cloud container

## What was tested and why

CSH-34, CSH-49, CSH-53, CSH-55 after the merge with #602

## How it was run

cargo test, debug build

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 874, failed 1, skipped 20 (tests); exit code 101; duration 320.1 s.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: fail

The command ended with exit code 101.

## How to reproduce

cd claude-rust && cargo test -j 2 --locked --no-fail-fast -p claude-rust-core

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_171229Z_desktop_487f893-2`
