# 2026-12-26_225712Z_e2e_46fad5e — End-to-end tiers 1 and 2 after the merge

- **Date (UTC) / duration:** 2026-12-26T22:57:12Z / 34.2 s
- **Requested by / task or thread:** easy-use-ui
- **Commit / branch / PR:** 46fad5ea9de6d8ec07f4961c59912de0f0053a06 / not recorded
- **Area / components under test:** e2e (other test)
- **Machine:** cloud container

## What was tested and why

End-to-end tiers 1 and 2 after the merge

## How it was run

tiers side by side

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 2; duration 34.2 s.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: fail

The command ended with exit code 2.

## How to reproduce

Check out commit `46fad5ea9de6` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.nxs`: every timed run as a sheet; `nexus-sheet print` recalculates the statistics
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_225712Z_e2e_46fad5e`
