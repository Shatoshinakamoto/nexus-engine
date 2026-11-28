# 2026-11-28_160836Z_w1-serving-portability_d30b15e — w1-serving-portability

- **Date (UTC) / duration:** 2026-11-28T16:08:36Z / 87.3 s
- **Requested by / task or thread:** claude
- **Commit / branch / PR:** d30b15e / not recorded
- **Area / components under test:** w1-serving-portability (e2e test)
- **Machine:** cloud container

## What was tested and why

test_serving_real.py with the shared .exe lookup and strict mode; missing binary now fails

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 4, failed 2, skipped 0 (tests); exit code 1; duration 87.3 s.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: fail

The command ended with exit code 1.

## How to reproduce

Check out commit `d30b15e` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-28_160836Z_w1-serving-portability_d30b15e`
