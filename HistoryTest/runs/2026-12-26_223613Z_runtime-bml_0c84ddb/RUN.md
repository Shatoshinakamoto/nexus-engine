# 2026-12-26_223613Z_runtime-bml_0c84ddb — Kept prompts are not reused across tenants (on main cf06d37b1)

- **Date (UTC) / duration:** 2026-12-26T22:36:13Z / not recorded
- **Requested by / task or thread:** thread: Learn big-model speed tricks from TPU video
- **Commit / branch / PR:** 0c84ddb64416ef4b1f8adbcb1b28277803ff81d9 / prefix-callers-main (not pushed yet)
- **Area / components under test:** runtime-bml (integration test)
- **Machine:** cloud container

## What was tested and why

That a second caller gets no reuse of a first caller's prompt once a request names a tenant, and that the runtime tests around it still pass.

## How it was run

Library tests of nexus-runtime and the test files that touch the prefix cache, tenant headers or the status route; clippy with warnings as errors; format check; site build and check.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

1,917 tests passed, 13 ignored, after runtime_integration ran again (67 of 67). Clippy and format check passed. Site: 860 pages checked, no problems.

passed 1917, failed 0, skipped 13.

## Failures and analysis

In the first run two tests of runtime_integration failed with status 422 where 200 was expected: the disk had about 15 GiB free, under the floor of the model conversion. After old test programs were deleted the file passed.

## Verdict: pass

No reason recorded.

## How to reproduce

cargo test -p nexus-runtime --locked --lib --test prefix_callers_apart --test lc40_prefix_cache_default --test runtime_integration; cargo clippy -p nexus-runtime --all-targets --locked -- -D warnings

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/rec3/clippy.log`: log of the run
- `logs/rec3/first-run.log`: log of the run
- `logs/rec3/runtime_integration-rerun.log`: log of the run
- `logs/rec3/site.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_223613Z_runtime-bml_0c84ddb`
