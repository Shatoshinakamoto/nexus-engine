# 2026-12-22_093827Z_bench_290f34b — Benchmark records between real swarm managers (NBS-34)

- **Date (UTC) / duration:** 2026-12-22T09:38:27Z / 24.7 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 290f34ba423f70d6314894effc80752c9c3ea2cf (plus uncommitted changes) / not recorded
- **Area / components under test:** bench (integration test)
- **Machine:** cloud container

## What was tested and why

NBS-34: records travel between real swarm managers over encrypted sessions; switch off shares nothing; a node that alters records is refused; community package tests still pass; nexus-bench and nexus-swarm suites

## How it was run

cargo test: nexus-runtime lab tests bench_swarm_lab and share_community_lab, then all tests of nexus-bench and nexus-swarm

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 265, failed 0, skipped 0 (tests); exit code 0; duration 24.7 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `290f34ba423f` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_093827Z_bench_290f34b`
