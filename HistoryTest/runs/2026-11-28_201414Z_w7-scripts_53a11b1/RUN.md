# 2026-11-28_201414Z_w7-scripts_53a11b1 — Windows build and validation scripts, CRLF and isolation scripts

- **Date (UTC) / duration:** 2026-11-28T20:14:14Z / not recorded
- **Requested by / task or thread:** W7 Windows real-run
- **Commit / branch / PR:** 53a11b10 / main
- **Area / components under test:** w7-scripts (build test)
- **Machine:** user PC (Windows)

## What was tested and why

Not described.

## How it was run

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: partial

No reason recorded.

## How to reproduce

Check out commit `53a11b10` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/win/isolation-spike.txt`: log of the run
- `logs/win/w-allval.log`: log of the run
- `logs/win/w-buildall3.log`: log of the run
- `logs/win/w-crlf.log`: log of the run
- `logs/win/w-rustval3.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-11-28_201414Z_w7-scripts_53a11b1`
