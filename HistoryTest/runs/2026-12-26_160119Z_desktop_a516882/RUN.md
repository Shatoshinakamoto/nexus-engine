# 2026-12-26_160119Z_desktop_a516882 — Desktop core with keeping items (CSH-51, CSH-52), after merging main

- **Date (UTC) / duration:** 2026-12-26T16:01:19Z / 96.1 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** a5168826064a74d2c297d1ebaa0947042991fbe7 / not recorded
- **Area / components under test:** desktop (unit test)
- **Machine:** cloud container

## What was tested and why

claude-rust-core: endpoints, confirmations, parity

## How it was run

cargo test

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 743, failed 0, skipped 20 (tests); exit code 0; duration 96.1 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cd claude-rust && cargo test --locked -p claude-rust-core

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_160119Z_desktop_a516882`
