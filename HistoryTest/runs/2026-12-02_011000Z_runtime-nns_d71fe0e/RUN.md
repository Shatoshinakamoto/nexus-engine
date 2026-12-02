# 2026-12-02_011000Z_runtime-nns_d71fe0e — NNS-10 regression: full nexus-runtime test suite with the matvec pool

- **Date (UTC) / duration:** 2026-12-02T01:10:00Z / not recorded
- **Requested by / task or thread:** NNS-10 fast paths
- **Commit / branch / PR:** d71fe0e9 / claude/project-thread-d4u7oq
- **Area / components under test:** runtime-nns (unit test)
- **Machine:** cloud container

## What was tested and why

Full regression after moving sharded matvecs onto the persistent pool.

## How it was run

Cloud container, 4 vCPU, cargo test --release -p nexus-runtime (real-model tests skip without their env vars).

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

1117 passed, 0 failed, 7 ignored.

passed 1117, failed 0, skipped not counted.

## Failures and analysis

none

## Verdict: pass

No reason recorded.

## How to reproduce

cargo test --release -p nexus-runtime

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/full.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-02_011000Z_runtime-nns_d71fe0e`
