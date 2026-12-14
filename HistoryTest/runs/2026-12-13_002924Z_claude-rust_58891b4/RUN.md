# 2026-12-13_002924Z_claude-rust_58891b4 — claude-rust-core lib + parity after NTI-78 (bridge methods 109 -> 112)

- **Date (UTC) / duration:** 2026-12-13T00:29:24Z / 59.2 s
- **Requested by / task or thread:** NTI-78
- **Commit / branch / PR:** 58891b4e1fee3fdfe618b08a7fd30fcab280bcbd (plus uncommitted changes) / not recorded
- **Area / components under test:** claude-rust (unit test)
- **Machine:** cloud container

## What was tested and why

Whole claude-rust-core library suite and the TypeScript/Rust parity test after adding browse.start/status/stop (BRIDGE_METHODS 112, regenerated parity fixtures) and the ScriptedDialog answer queue.

## How it was run

cargo test -p claude-rust-core --lib --test parity (debug, -j 2).

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 520, failed 0, skipped 4 (tests); exit code 0; duration 59.2 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cd claude-rust && cargo test -p claude-rust-core --lib --test parity

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-13_002924Z_claude-rust_58891b4`
