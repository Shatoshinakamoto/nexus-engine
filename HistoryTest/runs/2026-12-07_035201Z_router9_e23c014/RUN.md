# 2026-12-07_035201Z_router9_e23c014 — nexus-router9 unit tests after candidate and keeper fixes

- **Date (UTC) / duration:** 2026-12-07T03:52:01Z / not recorded
- **Requested by / task or thread:** Improve 9router local models
- **Commit / branch / PR:** e23c014066d6d61901d5a17dcc078e5c82029a4d / not recorded
- **Area / components under test:** router9 (unit test)
- **Machine:** cloud container

## What was tested and why

Small-helper candidate slots and keeper size recording.

## How it was run

cargo test -p nexus-router9; cargo clippy -p nexus-router9 --all-targets -D warnings.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

32/32 pass, clippy clean.

passed 32, failed 0, skipped not counted.

## Failures and analysis

None recorded.

## Verdict: pass

All pass.

## How to reproduce

Run the commands at this commit.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/u5.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_035201Z_router9_e23c014`
