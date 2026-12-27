# 2026-12-26_212908Z_e2e_23cc032 — E2E tier 2 with the database repairs

- **Date (UTC) / duration:** 2026-12-26T21:29:08Z / 34.6 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 23cc0321c94f27817fcf5f1312ed43e83cbe7e67 / not recorded
- **Area / components under test:** e2e (e2e test)
- **Machine:** cloud container

## What was tested and why

End-to-end tier 2 on the release programs built from this change merged with main.

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 1; duration 34.6 s.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: fail

The command ended with exit code 1.

## How to reproduce

Check out commit `23cc0321c94f` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_212908Z_e2e_23cc032`
