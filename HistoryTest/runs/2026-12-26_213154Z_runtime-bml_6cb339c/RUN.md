# 2026-12-26_213154Z_runtime-bml_6cb339c — The documentation link check again, after the test record existed: end-to-end tiers 1 and 2 and the docs tests

- **Date (UTC) / duration:** 2026-12-26T21:31:54Z / 45.0 s
- **Requested by / task or thread:** thread: Learn big-model speed tricks from TPU video
- **Commit / branch / PR:** 6cb339ce83424fd053d8c8daa96ed40e0da79612 / claude/project-thread-37a4f5
- **Area / components under test:** runtime-bml (integration test)
- **Machine:** cloud container

## What was tested and why

The one check the record 2026-12-26_133000Z_runtime-bml_6cb339c could not pass before it existed.

## How it was run

Same programs and checkout, after the pages link that record.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Tier 1: 100 of 100. Tier 2: 100 of 100. docs-tests: passed.

passed 200, failed 0, skipped 0; duration 45.0 s.

## Failures and analysis

None.

## Verdict: pass

The waiting check passes.

## How to reproduce

python3 tests/e2e/run_e2e.py --tier 1; --tier 2; python3 -I scripts/docs-tests.py

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/after-record/docs-tests.log`: log of the run
- `logs/after-record/e2e-1.log`: log of the run
- `logs/after-record/e2e-2.log`: log of the run
- `logs/after-record/inv.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_213154Z_runtime-bml_6cb339c`
