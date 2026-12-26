# 2026-12-26_185958Z_runtime-memory_e9fc09d — PR 589 with main merged twice: Rust workspace, release build, E2E tiers, real models

- **Date (UTC) / duration:** 2026-12-26T18:59:58Z / not recorded
- **Requested by / task or thread:** Fix Desktop RAM spike and model eject
- **Commit / branch / PR:** e9fc09d6862f9bd3c3573c7e1628073b97e21099 / 589
- **Area / components under test:** runtime-memory (other test)
- **Machine:** cloud container

## What was tested and why

The merge of main into PR 589. 20d36588a ran everything; e9fc09d68 (main e6627d6aa on top) ran clippy, the desktop, script and Python tests, nexus-distil, the runtime library and the tests of the files main changed.

## How it was run

Commands of ci.yml, run by hand in parts because of the disk size.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

20d36588a: Rust workspace 6,266 passed; 14 more failed in the first run because less than 16 GiB of disk was free, and passed when their seven test files ran again with more space. End-to-end tiers 234 of 234. Real-model tests 5 of 5. Gateway integration passed. e9fc09d68: runtime library 1,795 passed and every other listed run passed (not counted again below).

passed 6519, failed 0, skipped 0.

## Failures and analysis

The 14 first failures are the disk safeguard of the test machine (10 GiB plus the need of the task), not a product fault; see rust-tests-summary.log.

## Verdict: pass

Every test passed on the merged code; the failures of the first run were test setup.

## How to reproduce

cargo test --locked --workspace; python3 tests/e2e/run_e2e.py --tier 1..4

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/after-main-e6627d6aa.log`: log of the run
- `logs/e2e1.log`: log of the run
- `logs/e2e2.log`: log of the run
- `logs/e2e3.log`: log of the run
- `logs/e2e4.log`: log of the run
- `logs/real.log`: log of the run
- `logs/rust-tests-summary.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_185958Z_runtime-memory_e9fc09d`
