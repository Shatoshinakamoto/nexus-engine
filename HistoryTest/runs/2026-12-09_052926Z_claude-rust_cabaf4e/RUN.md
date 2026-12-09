# 2026-12-09_052926Z_claude-rust_cabaf4e — claude-rust-core tests incl. embodb bridge parity (EMB-13b)

- **Date (UTC) / duration:** 2026-12-09T05:29:26Z / 23.4 s
- **Requested by / task or thread:** thread Design embodied-AI database architectures
- **Commit / branch / PR:** cabaf4eedaf592554c726ed3a6353f8e75c74bb9 / not recorded
- **Area / components under test:** claude-rust (unit test)
- **Machine:** cloud container

## What was tested and why

claude-rust-core suite with regenerated parity fixtures: the Rust bridge builds the same embodbStatus/embodbTools/embodbConfigSet calls as claude-ui for every fixture body (including hostile switch bodies), action lists and the sensitive list match, and the approval text describes the switch.

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 377, failed 0, skipped 0 (tests); exit code 0; duration 23.4 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `cabaf4eedaf5` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-09_052926Z_claude-rust_cabaf4e`
