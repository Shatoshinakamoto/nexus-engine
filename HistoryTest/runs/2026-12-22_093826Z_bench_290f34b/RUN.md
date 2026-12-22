# 2026-12-22_093826Z_bench_290f34b — Benchmark record routes in the real runtime (NBS-34)

- **Date (UTC) / duration:** 2026-12-22T09:38:26Z / 0.8 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 290f34ba423f70d6314894effc80752c9c3ea2cf (plus uncommitted changes) / not recorded
- **Area / components under test:** bench (e2e test)
- **Machine:** cloud container

## What was tested and why

NBS-34: the built nexus-runtime with swarm, share_community and share_bench on: token needed, a signed job kept, listed and returned byte for byte, altered record refused, switch off and on

## How it was run

scripts/real/nbs_bench_swarm_routes.sh as an unprivileged user with the debug binaries

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 0.8 s.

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

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_093826Z_bench_290f34b`
