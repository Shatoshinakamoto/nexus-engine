# 2026-12-21_100618Z_sheet_bf76780 — nexus-sheet tests + clippy (OMS-E1)

- **Date (UTC) / duration:** 2026-12-21T10:06:18Z / 0.9 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** bf767807ef519f7220d98c06e4f70704084552ec / not recorded
- **Area / components under test:** sheet (unit test)
- **Machine:** cloud container

## What was tested and why

crates/nexus-sheet: units, exact arithmetic, uncertainty, cycles, all-errors diagnostics, golden example, hostile input caps

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 13, failed 0, skipped 0 (tests); exit code 0; duration 0.9 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cargo test -p nexus-sheet && cargo clippy -p nexus-sheet --all-targets -- -D warnings

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-21_100618Z_sheet_bf76780`
