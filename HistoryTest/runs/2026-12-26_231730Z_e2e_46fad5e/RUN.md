# 2026-12-26_231730Z_e2e_46fad5e — End-to-end tiers 1 and 2 with the Python libraries

- **Date (UTC) / duration:** 2026-12-26T23:17:30Z / 42.5 s
- **Requested by / task or thread:** easy-use-ui
- **Commit / branch / PR:** 46fad5ea9de6d8ec07f4961c59912de0f0053a06 / not recorded
- **Area / components under test:** e2e (other test)
- **Machine:** cloud container

## What was tested and why

Tiers 1 and 2 again; the earlier run lacked numpy and safetensors

## How it was run

e2e.sh in the venv

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 42.5 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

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

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_231730Z_e2e_46fad5e`
