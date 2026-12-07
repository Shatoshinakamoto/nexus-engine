# 2026-12-07_054511Z_claude-rust-audit-kit_9aae12d — claude-rust core lib tests incl. audit_kit + quality.plan bridge (QAH)

- **Date (UTC) / duration:** 2026-12-07T05:45:11Z / 25.4 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 9aae12d040104cc2160bb4c08291c67696a3c6da (plus uncommitted changes) / not recorded
- **Area / components under test:** claude-rust-audit-kit (unit test)
- **Machine:** cloud container

## What was tested and why

All claude-rust-core library tests after adding audit_kit.rs (8 tests) and the quality.plan bridge test, merged with main.

## How it was run

cargo test -q -p claude-rust-core --lib in claude-rust/

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 301, failed 0, skipped 0 (tests); exit code 0; duration 25.4 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cd claude-rust && cargo test -q -p claude-rust-core --lib

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_054511Z_claude-rust-audit-kit_9aae12d`
