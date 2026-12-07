# 2026-12-07_213727Z_runtime-ogec_dc818f6 — fetch_models.py tests after adding the mimi lock entry

- **Date (UTC) / duration:** 2026-12-07T21:37:27Z / 0.4 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** dc818f6dcbe9ec394da8eae9d7004c24a439ce0e (plus uncommitted changes) / not recorded
- **Area / components under test:** runtime-ogec (unit test)
- **Machine:** cloud container

## What was tested and why

Not described.

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 1; duration 0.4 s.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: fail

The command ended with exit code 1.

## How to reproduce

Check out commit `dc818f6dcbe9` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_213727Z_runtime-ogec_dc818f6`
