# 2026-12-13_053621Z_claude-rust_add432e — NTI-112 claude-rust core lib + claude-ui tests

- **Date (UTC) / duration:** 2026-12-13T05:36:21Z / not recorded
- **Requested by / task or thread:** NTI-112
- **Commit / branch / PR:** add432eb67cebe789cb122892b637f2aafe06f7e / not recorded
- **Area / components under test:** claude-rust (unit test)
- **Machine:** cloud container

## What was tested and why

claude-rust core library tests (incl. 7 cli_worker tests and the CLI worker card bridge test) and the claude-ui test suite (incl. cli-worker-card.test.ts) and build after NTI-112.

## How it was run

cargo test -p claude-rust-core --lib; npm test and npm run build in claude-ui

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

core lib 533 passed, 0 failed, 5 ignored; claude-ui 570 tests, 567 passed, 0 failed; build ok

passed 1100, failed 0, skipped not counted.

## Failures and analysis

None recorded.

## Verdict: pass

No reason recorded.

## How to reproduce

Run the commands in How.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/core-lib.log`: log of the run
- `logs/test.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-13_053621Z_claude-rust_add432e`
