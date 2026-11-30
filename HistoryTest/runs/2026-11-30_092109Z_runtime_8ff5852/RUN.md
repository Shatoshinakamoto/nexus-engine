# 2026-11-30_092109Z_runtime_8ff5852 — Windows debug stack overflow fix: suite under a 1 MiB main stack

- **Date (UTC) / duration:** 2026-11-30T09:21:09Z / not recorded
- **Requested by / task or thread:** claude
- **Commit / branch / PR:** 8ff58524d69572bd660c32ae720e4d68780c5974 (plus uncommitted changes) / not recorded
- **Area / components under test:** runtime (unit test)
- **Machine:** cloud container

## What was tested and why

nexus-runtime main() now drives the CLI on a 16 MiB named thread with a boxed top-level future; reproduced the PC failure on Linux with ulimit -s 1024 (debug --help aborted before, exit 0 after, also at 512K)

## How it was run

ulimit -s 1024; cargo test -q -p nexus-runtime -p nexus-ollama --no-fail-fast

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

947 passed, 0 failed, 6 ignored under a 1 MiB main stack; debug --help: before exit 134 (abort) at 1024K, after exit 0 at 512K and 1024K

passed 947, failed 0, skipped 6.

## Failures and analysis

None recorded.

## Verdict: pass

PC run found 5 CLI integration tests failing on Windows because the debug exe overflowed its 1 MiB main stack

## How to reproduce

ulimit -s 1024; ./target/debug/nexus-runtime --help

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/stackfix-test.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-30_092109Z_runtime_8ff5852`
