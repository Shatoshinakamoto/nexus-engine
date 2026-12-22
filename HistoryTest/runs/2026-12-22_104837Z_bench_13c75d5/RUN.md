# 2026-12-22_104837Z_bench_13c75d5 — NBS-47 runtime pick route: nexus-runtime library tests for bench_pick and bench_swarm

- **Date (UTC) / duration:** 2026-12-22T10:48:37Z / 187.7 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 13c75d519708cf571d6b4fff020b203734b3cddc (plus uncommitted changes) / not recorded
- **Area / components under test:** bench (unit test)
- **Machine:** cloud container

## What was tested and why

The new module crates/nexus-runtime/src/bench_pick.rs (settings, result loading, models listing, content-id cache, smallest-passing pick that stops hashing at the first pass) and the neighbouring bench_swarm tests.

## How it was run

cargo test --locked -p nexus-runtime --lib bench_ on the cloud machine (4 cores, no GPU)

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 2, failed 0, skipped 1 (tests); exit code 0; duration 187.7 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `13c75d519708` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_104837Z_bench_13c75d5`
