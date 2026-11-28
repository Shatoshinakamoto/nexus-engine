# 2026-11-28_132540Z_claude-rust_f09da63-3 — claude-rust cargo tests and packaging script tests

- **Date (UTC) / duration:** 2026-11-28T13:25:40Z / not recorded
- **Requested by / task or thread:** W6 desktop real-run thread
- **Commit / branch / PR:** f09da63f196dab6b1ec96bf9b240d0d88e78e801 / claude/project-thread-4k41l7
- **Area / components under test:** claude-rust (unit test)
- **Machine:** cloud container

## What was tested and why

cargo test --workspace in claude-rust (core and src-tauri, including the new approvals test for closing an expired dialog) and the packaging/signing script tests.

## How it was run

cargo test --locked --workspace; npm test in claude-rust.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

189 cargo tests and 27 script tests pass.

passed 216, failed 0, skipped not counted.

## Failures and analysis

None recorded.

## Verdict: pass

No reason recorded.

## How to reproduce

Check out commit `f09da63f196d` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/cargo-test.log`: log of the run
- `logs/package-scripts.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-11-28_132540Z_claude-rust_f09da63-3`
