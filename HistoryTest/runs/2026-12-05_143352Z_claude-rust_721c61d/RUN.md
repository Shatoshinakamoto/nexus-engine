# 2026-12-05_143352Z_claude-rust_721c61d — claude-rust-core tests with the Develop board (DEV-1, DEV-5)

- **Date (UTC) / duration:** 2026-12-05T14:33:52Z / 5.0 s
- **Requested by / task or thread:** Develop tab thread
- **Commit / branch / PR:** 721c61d13428d6d3e28a4eb43863c78f294206b9 / claude/project-thread-lyy4qa
- **Area / components under test:** claude-rust (unit test)
- **Machine:** cloud container

## What was tested and why

Board core unit tests (gates, refusals, cycles, approval reset, round trip) and the bridge test for approved checks, workflow import, credit scan and audit log, plus the rest of the app core and parity suites.

## How it was run

cargo test -p claude-rust-core in claude-rust/

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 199, failed 0, skipped 0 (tests); exit code 0; duration 5.0 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cd claude-rust && cargo test -p claude-rust-core

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-05_143352Z_claude-rust_721c61d`
