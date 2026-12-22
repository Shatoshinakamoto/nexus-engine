# 2026-12-22_053734Z_bench_9529b52 — nexus-share unit tests after NBS-26 index scores

- **Date (UTC) / duration:** 2026-12-22T05:37:34Z / 4.3 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 9529b529b90ce89e9f6a74f4186abd83d01fe7a4 (plus uncommitted changes) / not recorded
- **Area / components under test:** bench (unit test)
- **Machine:** cloud container

## What was tested and why

nexus-share crate tests incl. benchmark_scores_filter_and_sort and the index upgrade path

## How it was run

cargo test -p nexus-share

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 58, failed 0, skipped 0 (tests); exit code 0; duration 4.3 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `9529b529b90c` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_053734Z_bench_9529b52`
