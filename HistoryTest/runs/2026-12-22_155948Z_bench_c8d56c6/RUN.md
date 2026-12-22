# 2026-12-22_155948Z_bench_c8d56c6 — nexus-bench and nexus-share: tests, format, clippy and the F-20 static scans on the merged tree

- **Date (UTC) / duration:** 2026-12-22T15:59:48Z / 48.6 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** c8d56c6bf2134e41cd073496d21911ef5e0a99c7 / not recorded
- **Area / components under test:** bench (unit test)
- **Machine:** cloud container

## What was tested and why

NBS-56 and the NBS-26 fix on the tree merged with main 8044f739b, after the upgrade test stopped building SQL text (T2-F20-01, CWE-89)

## How it was run

cargo test, fmt and clippy of the two crates with Rust 1.100.1; tests/e2e/run_e2e.py --feature F-20, tiers 1 and 2. T1-F20-05 and T2-F20-05 need a built nexus-proxy, which this checkout does not have

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 234, failed 0, skipped 0 (tests); exit code 0; duration 48.6 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

the commands of logs/output.log at this commit

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_155948Z_bench_c8d56c6`
