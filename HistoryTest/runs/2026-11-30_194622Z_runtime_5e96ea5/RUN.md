# 2026-11-30_194622Z_runtime_5e96ea5 — nexus-runtime desktop routes, native jobs and aggregate tests (whole-round path choice)

- **Date (UTC) / duration:** 2026-11-30T19:46:22Z / 24.0 s
- **Requested by / task or thread:** Bring all new features into the desktop app
- **Commit / branch / PR:** 5e96ea58179f922c52d4197f916df57b29d216f8 (plus uncommitted changes) / claude/project-thread-sygs2g
- **Area / components under test:** runtime (integration test)
- **Machine:** cloud container

## What was tested and why

Desktop .nxu tools plus the aggregate fix that picks the factored path from the whole round's dense work (new regression test many_small_targets_over_the_round_cap_go_factored).

## How it was run

cargo test (debug); synthetic toy .nexus model and throwaway keys in the cargo temp folder.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 49, failed 0, skipped 0 (tests); exit code 0; duration 24.0 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cargo test -p nexus-runtime --test desktop_routes --test aggregate_cli --lib -- native_work desktop_routes lora_job grow aggregate

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-30_194622Z_runtime_5e96ea5`
