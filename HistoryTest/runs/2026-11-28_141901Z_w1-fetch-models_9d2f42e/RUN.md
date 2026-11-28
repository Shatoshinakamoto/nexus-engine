# 2026-11-28_141901Z_w1-fetch-models_9d2f42e — RR-W1 offline checks of the model downloader

- **Date (UTC) / duration:** 2026-11-28T14:19:01Z / 0.1 s
- **Requested by / task or thread:** W1-runtime-real-run
- **Commit / branch / PR:** 9d2f42e8e4e446b97933db04da384b194ce4b0c3 / claude/project-thread-vkwi0g
- **Area / components under test:** w1-fetch-models (unit test)
- **Machine:** cloud container

## What was tested and why

Lock file sanity and safety refusals of scripts/real/fetch_models.py.

## How it was run

unittest, no network.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 8, failed 0, skipped 0 (tests); exit code 0; duration 0.1 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

python3 -I tests/real/runtime/test_fetch_models.py

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-28_141901Z_w1-fetch-models_9d2f42e`
