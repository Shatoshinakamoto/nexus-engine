# 2026-12-26_201545Z_runtime_2b10ed4 — cargo test -p nexus-runtime, all of it, in five parts

- **Date (UTC) / duration:** 2026-12-26T20:15:45Z / not recorded
- **Requested by / task or thread:** community-hub
- **Commit / branch / PR:** 2b10ed4d0030b0796bb2a355c2f74e2c89fbc74f / claude/project-thread-1v2ag8
- **Area / components under test:** runtime (unit test)
- **Machine:** cloud container

## What was tested and why

The same step of ci.yml for the package nexus-runtime: library, programs, doc tests and 228 test programs in four parts.

## How it was run

As the run for the other packages. The test programs of a part filled the disk. One response header with a public key was removed from the log before archiving.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 3731, failed 27, skipped not counted.

## Failures and analysis

27 tests in 7 test programs failed for lack of free disk: training, merging, converting and growing keep 10 GiB and more free and refuse otherwise (messages like: needs 4.00 GiB plus 10.00 GiB kept free, but only 6.64 GiB). Not a fault of the product. They passed after a clean-up, see the run right after this one.

## Verdict: partial

27 tests could not run with so little free disk

## How to reproduce

ws-tests.sh lib 1/4 2/4 3/4 0/4

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/ws-tests.sh`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/ws-runtime.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_201545Z_runtime_2b10ed4`
