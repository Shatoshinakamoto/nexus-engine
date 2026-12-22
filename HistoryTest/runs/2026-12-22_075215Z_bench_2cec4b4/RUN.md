# 2026-12-22_075215Z_bench_2cec4b4 — NBS-37 docs and source checks: E2E tier 2, F-20

- **Date (UTC) / duration:** 2026-12-22T07:52:15Z / 28.9 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 2cec4b4218640da134b97c2448ebefd35e2190a6 / not recorded
- **Area / components under test:** bench (e2e test)
- **Machine:** cloud container

## What was tested and why

Repository-wide docs, citation and static-scan checks after the NBS-37 change.

## How it was run

tests/e2e/run_e2e.py --tier 2 --feature F-20

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 4, failed 1, skipped not counted; exit code 1; duration 28.9 s.

## Failures and analysis

The *-05 case needs the nexus-proxy binary, which is not built on this machine: test setup, not a product fault.

## Verdict: partial

The command ended with exit code 1.

## How to reproduce

Check out commit `2cec4b421864` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_075215Z_bench_2cec4b4`
