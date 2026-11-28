# 2026-11-28_145216Z_w5-workspace-followup_355d009 — W5 follow-up full workspace

- **Date (UTC) / duration:** 2026-11-28T14:52:16Z / not recorded
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 355d009 / not recorded
- **Area / components under test:** w5-workspace-followup (unit test)
- **Machine:** cloud container

## What was tested and why

cargo test --release --workspace --no-fail-fast after F11/F13/F15 fixes

## How it was run

cargo test --release --workspace --no-fail-fast

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

993 passed, 0 failed

passed 993, failed 0, skipped not counted.

## Failures and analysis

None recorded.

## Verdict: pass

No reason recorded.

## How to reproduce

Check out commit `355d009` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/ws.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-11-28_145216Z_w5-workspace-followup_355d009`
