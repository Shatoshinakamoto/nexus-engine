# 2026-12-21_094439Z_bench_8799ba3 — nexus-bench gate after name-key joining (28 unit tests)

- **Date (UTC) / duration:** 2026-12-21T09:44:39Z / 0.2 s
- **Requested by / task or thread:** Plan network benchmark scoring and universal score
- **Commit / branch / PR:** 8799ba3adff2deead6b811d03470e3f8895ef638 / not recorded
- **Area / components under test:** bench (integration test)
- **Machine:** cloud container

## What was tested and why

fmt, clippy, unit tests incl. name keys, end-to-end CLI scoring

## How it was run

bash scripts/real/nbs_score_check.sh

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 1; duration 0.2 s.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: fail

The command ended with exit code 1.

## How to reproduce

bash scripts/real/nbs_score_check.sh

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-21_094439Z_bench_8799ba3`
