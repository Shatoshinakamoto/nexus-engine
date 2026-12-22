# 2026-12-22_082402Z_bench_a3bc8f1 — Adapters: item shards

- **Date (UTC) / duration:** 2026-12-22T08:24:02Z / 0.2 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** a3bc8f1bd2ba1966fc220b76098b137a74b05b60 (plus uncommitted changes) / not recorded
- **Area / components under test:** bench (unit test)
- **Machine:** cloud container

## What was tested and why

Shards of a job cover every item once; bad and empty shards refused

## How it was run

python3 -I -m unittest test_nbs_adapters

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 13, failed 0, skipped 0 (tests); exit code 0; duration 0.2 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `a3bc8f1bd2ba` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_082402Z_bench_a3bc8f1`
