# 2026-12-27_012002Z_ci_44c03e7 — Workflow replay: Sheprd engine batch on the joint merge 905be3f345db

- **Date (UTC) / duration:** 2026-12-27T01:20:02Z / 508.6 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 44c03e71e6f0be5db1c397ca971ce5aeecde10ec / not recorded
- **Area / components under test:** ci (integration test)
- **Machine:** cloud container

## What was tested and why

Not described.

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 355, failed 1, skipped 6 (tests); exit code 1; duration 508.6 s.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: fail

The command ended with exit code 1.

## How to reproduce

Check out commit `44c03e71e6f0` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/replay.sh`: other evidence
- `artifacts/replay2.sh`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.nxs`: every timed run as a sheet; `nexus-sheet print` recalculates the statistics
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-27_012002Z_ci_44c03e7`
