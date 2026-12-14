# 2026-12-12_222311Z_claude-rust_e72935b — NTI-90 BEFORE: rustls without prefer-post-quantum (expected to fail: X25519 negotiated)

- **Date (UTC) / duration:** 2026-12-12T22:23:11Z / 15.4 s
- **Requested by / task or thread:** NTI verification rows
- **Commit / branch / PR:** e72935bd11ec6cad0b2d411f31ee5bd7c561eaae (plus uncommitted changes) / not recorded
- **Area / components under test:** claude-rust (integration test)
- **Machine:** cloud container

## What was tested and why

Not described.

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 0, failed 2, skipped 0 (tests); exit code 101; duration 15.4 s.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: fail

The command ended with exit code 101.

## How to reproduce

Check out commit `e72935bd11ec` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_222311Z_claude-rust_e72935b`
