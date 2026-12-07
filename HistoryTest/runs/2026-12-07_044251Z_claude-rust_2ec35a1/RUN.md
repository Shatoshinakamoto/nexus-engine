# 2026-12-07_044251Z_claude-rust_2ec35a1 — claude-rust core lib + parity tests with coord bridge methods

- **Date (UTC) / duration:** 2026-12-07T04:42:51Z / 41.2 s
- **Requested by / task or thread:** Build coordinator workflows into NEXUS (CWF-9)
- **Commit / branch / PR:** 2ec35a13f34e8524fee87fabe7801758f3ca2e74 (plus uncommitted changes) / not recorded
- **Area / components under test:** claude-rust (unit test)
- **Machine:** cloud container

## What was tested and why

Core library tests (coord, develop, bridge) and the TS/Rust parity test after adding coord.get/coord.act to both method lists and regenerating parity fixtures.

## How it was run

cargo test -p claude-rust-core --lib; cargo test -p claude-rust-core --test parity

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 262, failed 0, skipped 0 (tests); exit code 0; duration 41.2 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `2ec35a13f34e` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_044251Z_claude-rust_2ec35a1`
