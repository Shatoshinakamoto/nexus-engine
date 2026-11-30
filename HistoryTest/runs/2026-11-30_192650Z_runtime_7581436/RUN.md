# 2026-11-30_192650Z_runtime_7581436 — nexus-runtime desktop routes, native jobs and aggregate tests

- **Date (UTC) / duration:** 2026-11-30T19:26:50Z / 63.0 s
- **Requested by / task or thread:** Bring all new features into the desktop app
- **Commit / branch / PR:** 7581436acaa22e48f57622048fb0ab0a2c84031b / claude/project-thread-sygs2g
- **Area / components under test:** runtime (integration test)
- **Machine:** cloud container

## What was tested and why

Desktop .nxu tools (owner request 2026-11-30: every model capability in the desktop app): runtime verify route, aggregate job (shared aggregate_job.rs with the update aggregate command), plus the existing desktop parity routes and native job tests.

## How it was run

cargo test (debug) on the runtime library and the desktop_routes and aggregate_cli integration tests; synthetic toy .nexus model and throwaway keys in the cargo temp folder.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 48, failed 0, skipped 0 (tests); exit code 0; duration 63.0 s.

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

Check this folder: `python3 scripts/history_test.py verify 2026-11-30_192650Z_runtime_7581436`
