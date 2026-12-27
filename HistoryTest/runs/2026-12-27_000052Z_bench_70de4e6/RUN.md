# 2026-12-27_000052Z_bench_70de4e6 — nexus-bench, nexus-distil and nexus-runtime library + bench_swarm_lab tests

- **Date (UTC) / duration:** 2026-12-27T00:00:52Z / not recorded
- **Requested by / task or thread:** Claude (cloud thread)
- **Commit / branch / PR:** 70de4e66c1a1b17687418af28211346f45565f77 / claude/project-thread-6wg5kf
- **Area / components under test:** bench (unit test)
- **Machine:** cloud container

## What was tested and why

Benchmark branch (jobs in several parts, developer answer check) after merging main

## How it was run

cargo test --offline -p nexus-bench -p nexus-distil; cargo test --offline -p nexus-runtime --lib --test bench_swarm_lab; debug profile without debug info. Other nexus-runtime test files were not run.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 2099, failed 0, skipped not counted.

## Failures and analysis

None recorded.

## Verdict: pass

No reason recorded.

## How to reproduce

Check out commit `70de4e66c1a1` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/bench-distil.log`: log of the run
- `logs/runtime.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-27_000052Z_bench_70de4e6`
