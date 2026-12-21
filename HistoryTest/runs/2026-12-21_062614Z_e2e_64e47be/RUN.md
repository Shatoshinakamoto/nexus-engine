# 2026-12-21_062614Z_e2e_64e47be — E2E tiers 1-2 after nexus-share (CSH-1..7)

- **Date (UTC) / duration:** 2026-12-21T06:26:14Z / 29.9 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 64e47bef14417dcaa75f0126148804339bbb5851 / not recorded
- **Area / components under test:** e2e (e2e test)
- **Machine:** cloud container

## What was tested and why

Docs/security static gates F-20 for the new crate and pages

## How it was run

run_e2e.py --tier 1 and --tier 2

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 29.9 s.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: partial

The command ended with exit code 0.

## How to reproduce

Check out commit `64e47bef1441` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-21_062614Z_e2e_64e47be`
