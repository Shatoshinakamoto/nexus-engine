# 2026-12-07_212151Z_claude-rust_772f8d4 — claude-rust core tests after retrievalModelDefaultsSet and sweepRun key changes

- **Date (UTC) / duration:** 2026-12-07T21:21:51Z / 47.5 s
- **Requested by / task or thread:** Thread: Finish sweep modes roadmap
- **Commit / branch / PR:** 772f8d40077545c3fd322681fdfb4d309218b6cf (plus uncommitted changes) / not recorded
- **Area / components under test:** claude-rust (unit test)
- **Machine:** cloud container

## What was tested and why

claude-rust-core (bridge methods, endpoint allow-lists, sensitive-action confirmation text, parity fixtures regenerated from claude-ui/src/shared) after adding the sensitive runtime action retrievalModelDefaultsSet and the source/extras keys of sweepRun.

## How it was run

cargo test -p claude-rust-core in claude-rust/ (debug, no debuginfo); parity fixtures were regenerated with parity/generate-fixtures.ts before the run.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 354, failed 0, skipped 0 (tests); exit code 0; duration 47.5 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cd claude-rust && ../claude-ui/node_modules/.bin/tsx parity/generate-fixtures.ts --check && cargo test -p claude-rust-core

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_212151Z_claude-rust_772f8d4`
