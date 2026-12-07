# 2026-12-07_050623Z_claude-rust-docs-kit_4e89154 — claude-rust-core suite with docs_kit + docs_cli (DOC-1..9)

- **Date (UTC) / duration:** 2026-12-07T05:06:23Z / 8.7 s
- **Requested by / task or thread:** DOC thread
- **Commit / branch / PR:** 4e89154b20ff4ad6818e63bbcc1c75a57cc0c7dd / not recorded
- **Area / components under test:** claude-rust-docs-kit (unit test)
- **Machine:** cloud container

## What was tested and why

Whole claude-rust-core test suite after adding the documenter modules (14 new tests: confinement, scaffold idempotence, every DK-C finding, index region, rev validation, git drafts insert-only, CSV/run digest, census rules, memory tamper, settings, summary, CLI).

## How it was run

cargo test -p claude-rust-core in claude-rust/ (debug)

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 276, failed 0, skipped 0 (tests); exit code 0; duration 8.7 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cd claude-rust && cargo test -p claude-rust-core

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_050623Z_claude-rust-docs-kit_4e89154`
