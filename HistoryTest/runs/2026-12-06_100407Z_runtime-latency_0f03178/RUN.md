# 2026-12-06_100407Z_runtime-latency_0f03178 — Latency rounds merged + scheduler pacing (LAT-23): runtime, kernels, proxy, router9 tests

- **Date (UTC) / duration:** 2026-12-06T10:04:07Z / 483.5 s
- **Requested by / task or thread:** Find latency improvements across source code
- **Commit / branch / PR:** 0f0317829f0c15cac07346e2ea2615a77991980a (plus uncommitted changes) / not recorded
- **Area / components under test:** runtime-latency (unit test)
- **Machine:** cloud container

## What was tested and why

Full nexus-runtime suite, nexus-ternary-kernels, nexus-proxy and nexus-router9 after merging the cloud round 2 and the PC round 1, with the batching scheduler kept in step with reading callers (LAT-23).

## How it was run

cargo test --release -p nexus-runtime -p nexus-ternary-kernels -p nexus-proxy -p nexus-router9 --no-fail-fast

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 1428, failed 3, skipped 9 (tests); exit code 101; duration 483.5 s.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: fail

The command ended with exit code 101.

## How to reproduce

Check out commit `0f0317829f0c` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-06_100407Z_runtime-latency_0f03178`
