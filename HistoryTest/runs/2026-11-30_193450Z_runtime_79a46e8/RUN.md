# 2026-11-30_193450Z_runtime_79a46e8 — nexus-runtime desktop routes, native jobs and aggregate tests (after the element-cap fix)

- **Date (UTC) / duration:** 2026-11-30T19:34:50Z / 22.7 s
- **Requested by / task or thread:** Bring all new features into the desktop app
- **Commit / branch / PR:** 79a46e89711d0a5950da74c431629bcd5a77751e (plus uncommitted changes) / claude/project-thread-sygs2g
- **Area / components under test:** runtime (integration test)
- **Machine:** cloud container

## What was tested and why

Desktop .nxu tools plus the aggregate fix (factored path when expanding a target would pass the round's element cap): runtime library tests for native_work, desktop_routes, lora_job, grow and aggregate, and the desktop_routes and aggregate_cli integration tests.

## How it was run

cargo test (debug); synthetic toy .nexus model and throwaway keys in the cargo temp folder.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 48, failed 0, skipped 0 (tests); exit code 0; duration 22.7 s.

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

Check this folder: `python3 scripts/history_test.py verify 2026-11-30_193450Z_runtime_79a46e8`
