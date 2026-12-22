# 2026-12-22_080507Z_bench_ded80c0 — Host cards and minimum-score peer filter (NBS-43/44): crate tests

- **Date (UTC) / duration:** 2026-12-22T08:05:07Z / 8.1 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** ded80c0d6175331542bc4d6c95307c5733023568 (plus uncommitted changes) / not recorded
- **Area / components under test:** bench (unit test)
- **Machine:** cloud container

## What was tested and why

nexus-bench host.rs: card checks, newest-result rule, Wilson bound, confirmation by admitted peers, error metrics; all older crate tests

## How it was run

cargo test -p nexus-bench

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 88, failed 0, skipped 0 (tests); exit code 0; duration 8.1 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `ded80c0d6175` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_080507Z_bench_ded80c0`
