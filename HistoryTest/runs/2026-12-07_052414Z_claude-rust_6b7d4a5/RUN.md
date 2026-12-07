# 2026-12-07_052414Z_claude-rust_6b7d4a5 — claude-rust-core suite with settings export/share

- **Date (UTC) / duration:** 2026-12-07T05:24:14Z / 56.4 s
- **Requested by / task or thread:** thread: Add project settings export and share codes
- **Commit / branch / PR:** 6b7d4a5e493bcd4da2105ed08320c8113fdf90b6 / not recorded
- **Area / components under test:** claude-rust (unit test)
- **Machine:** cloud container

## What was tested and why

Whole claude-rust-core suite (lib + parity) after adding settings_bundle/pack/cm/share/bridge and merging main (80 bridge methods).

## How it was run

CARGO_PROFILE_DEV_DEBUG=0 cargo test -p claude-rust-core

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 304, failed 0, skipped 0 (tests); exit code 0; duration 56.4 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cd claude-rust && CARGO_PROFILE_DEV_DEBUG=0 cargo test -p claude-rust-core

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_052414Z_claude-rust_6b7d4a5`
