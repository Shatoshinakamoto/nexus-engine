# 2026-12-01_100824Z_claude-rust_f03d9a0 — Desktop shell core tests: new runtime actions, endpoint builders, confirmations, parity fixtures

- **Date (UTC) / duration:** 2026-12-01T10:08:24Z / 4.7 s
- **Requested by / task or thread:** thread Desktop parity part 2
- **Commit / branch / PR:** f03d9a0f5d2b83372d53af728d4ab72717e616ee (plus uncommitted changes) / claude/project-thread-7r2735
- **Area / components under test:** claude-rust (unit test)
- **Machine:** cloud container

## What was tested and why

RUNTIME_ACTIONS 89 / SENSITIVE 31, endpoint key picking and task id checks, describe wording for the 6 new sensitive actions, LONG_ACTIONS, parity fixtures.

## How it was run

cargo test -p claude-rust-core in claude-rust

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 184, failed 0, skipped 0 (tests); exit code 0; duration 4.7 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `f03d9a0f5d2b` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-01_100824Z_claude-rust_f03d9a0`
