# 2026-12-26_222343Z_runtime-bml_025a7e4 — BML-7: no prompt reuse once callers name tenants or workspaces

- **Date (UTC) / duration:** 2026-12-26T22:23:43Z / not recorded
- **Requested by / task or thread:** thread: Learn big-model speed tricks from TPU video
- **Commit / branch / PR:** 025a7e4ca19db179e88401f3aa448630f6f5340d / bml7-local (not pushed yet)
- **Area / components under test:** runtime-bml (integration test)
- **Machine:** cloud container

## What was tested and why

That a second caller gets no reuse of a first caller's prompt, and that nothing else changed.

## How it was run

Library tests of nexus-runtime; test files runtime_integration, lc40_prefix_cache_default, bml7_prefix_callers, fourth_mode_xiv_layer and fourth_mode_xiv_profile_rows; clippy with warnings as errors.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

1,818 library tests passed (10 ignored); 108 tests in the five files passed (3 ignored); clippy passed. bml7_prefix_callers: after one request with x-nexus-tenant the same prompt gives the same answer with no reuse and nothing kept; with NEXUS_PREFIX_CACHE set, reuse goes on.

passed 1926, failed 0, skipped 13.

## Failures and analysis

None in these runs. While the change was written, the new test failed twice (no TLS provider in the test; entries were dropped only at the next use) and clippy once; fixed before this run.

## Verdict: pass

No reason recorded.

## How to reproduce

cargo test -p nexus-runtime --locked --lib --test runtime_integration --test lc40_prefix_cache_default --test bml7_prefix_callers --test fourth_mode_xiv_layer --test fourth_mode_xiv_profile_rows; cargo clippy -p nexus-runtime --all-targets --locked -- -D warnings

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/rec2/clippy.log`: log of the run
- `logs/rec2/tests.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_222343Z_runtime-bml_025a7e4`
