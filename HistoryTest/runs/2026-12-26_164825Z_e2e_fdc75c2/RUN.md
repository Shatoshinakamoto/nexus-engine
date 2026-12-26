# 2026-12-26_164825Z_e2e_fdc75c2 — End-to-end tiers 1 and 2 after merging main

- **Date (UTC) / duration:** 2026-12-26T16:48:25Z / 40.6 s
- **Requested by / task or thread:** easy-use-ui
- **Commit / branch / PR:** fdc75c204af61cf2c4ac4a7168f3141e6fb87a86 / not recorded
- **Area / components under test:** e2e (other test)
- **Machine:** cloud container

## What was tested and why

Repository rules and service checks on the merged tree (main changed only docs, site and test records)

## How it was run

run_e2e.py, two tiers side by side

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 40.6 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `fdc75c204af6` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_164825Z_e2e_fdc75c2`
