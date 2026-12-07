# 2026-12-07_063015Z_claude-rust-audit-kit_ae0614f — claude-rust core lib tests incl. SARIF findings (QAH-9)

- **Date (UTC) / duration:** 2026-12-07T06:30:15Z / 26.3 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** ae0614fa71e4d2b7a6fa3c3699123f42fb9fb974 / not recorded
- **Area / components under test:** claude-rust-audit-kit (unit test)
- **Machine:** cloud container

## What was tested and why

All claude-rust-core library tests after adding SARIF parsing, collect_findings and quality.findings.

## How it was run

cargo test -q -p claude-rust-core --lib

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 303, failed 0, skipped 0 (tests); exit code 0; duration 26.3 s.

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

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_063015Z_claude-rust-audit-kit_ae0614f`
