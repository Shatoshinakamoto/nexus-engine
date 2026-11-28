# 2026-11-28_155801Z_runtime-batching-real_7c2f9b9 — Real model: concurrent chat equals serial under a tight KV budget

- **Date (UTC) / duration:** 2026-11-28T15:58:01Z / 104.5 s
- **Requested by / task or thread:** Wire batching, paging and supervisor into serving
- **Commit / branch / PR:** 7c2f9b95d697948ab621dd0d3a4eb7ba2a8e3e34 (plus uncommitted changes) / claude/project-thread-n5y0r4
- **Area / components under test:** runtime-batching-real (e2e test)
- **Machine:** cloud container

## What was tested and why

Two real servers (plain, NEXUS_BATCHING=1 with 192-token KV budget); 8 concurrent chat requests, streamed and not, equal serial replies; preemption observed; oversized prompt refused

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 4, failed 0, skipped 0 (tests); exit code 0; duration 104.5 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `7c2f9b95d697` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-28_155801Z_runtime-batching-real_7c2f9b9`
