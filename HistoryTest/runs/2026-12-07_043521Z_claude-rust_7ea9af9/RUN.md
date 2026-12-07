# 2026-12-07_043521Z_claude-rust_7ea9af9 — coord + develop unit tests incl. coord::portable

- **Date (UTC) / duration:** 2026-12-07T04:35:21Z / 0.3 s
- **Requested by / task or thread:** Build coordinator workflows into NEXUS (CWF)
- **Commit / branch / PR:** 7ea9af985b9cae2a3937fca8ef7df31c8c6c2627 / not recorded
- **Area / components under test:** claude-rust (unit test)
- **Machine:** cloud container

## What was tested and why

Unit tests of crate::coord (16, adds portable_leaves_out_live_state) and crate::develop.

## How it was run

cargo test -p claude-rust-core --lib -- coord:: develop::

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 29, failed 0, skipped 0 (tests); exit code 0; duration 0.3 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `7ea9af985b9c` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_043521Z_claude-rust_7ea9af9`
