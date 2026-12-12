# 2026-12-12_124913Z_claude-rust_74b5306 — claude-rust-core lib tests + clippy after adding agent_fast (nexus fast, stdin task)

- **Date (UTC) / duration:** 2026-12-12T12:49:13Z / 62.1 s
- **Requested by / task or thread:** Plan native tools and integrations for NEXUS (NTI-40)
- **Commit / branch / PR:** 74b53065bb15ddcf55c11a6f598d85186b3f50f3 (plus uncommitted changes) / not recorded
- **Area / components under test:** claude-rust (unit test)
- **Machine:** cloud container

## What was tested and why

Regression check of claude-rust-core after NTI-40 (new agent_fast module, nexus.rs fast subcommand and '-' task); clippy on the crate with warnings shown.

## How it was run

cargo test -p claude-rust-core --lib; cargo clippy -p claude-rust-core --bin nexus --lib (in claude-rust/).

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 371, failed 0, skipped 0 (tests); exit code 0; duration 62.1 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cd claude-rust && cargo test -p claude-rust-core --lib && cargo clippy -p claude-rust-core --bin nexus --lib

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_124913Z_claude-rust_74b5306`
