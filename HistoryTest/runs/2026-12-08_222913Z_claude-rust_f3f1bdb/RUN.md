# 2026-12-08_222913Z_claude-rust_f3f1bdb — claude-rust-core tests + parity after adding site-learning actions

- **Date (UTC) / duration:** 2026-12-08T22:29:13Z / 28.0 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** f3f1bdb997726952ebcae696c6e06eca98a5a67c / not recorded
- **Area / components under test:** claude-rust (unit test)
- **Machine:** cloud container

## What was tested and why

claude-rust-core unit, bridge (sensitive actions incl. sitesSettingsSet declined), parity fixtures regenerated from the TypeScript rules

## How it was run

cargo test -p claude-rust-core in claude-rust

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 377, failed 0, skipped 0 (tests); exit code 0; duration 28.0 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `f3f1bdb99772` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-08_222913Z_claude-rust_f3f1bdb`
