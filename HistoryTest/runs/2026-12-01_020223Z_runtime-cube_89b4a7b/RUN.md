# 2026-12-01_020223Z_runtime-cube_89b4a7b — RCR-4: cancel for batched requests

- **Date (UTC) / duration:** 2026-12-01T02:02:23Z / 154.4 s
- **Requested by / task or thread:** Claude (project thread)
- **Commit / branch / PR:** 89b4a7bfca0ad8db0ab22dbf23746aa19c370584 / claude/project-thread-60hfpv
- **Area / components under test:** runtime-cube (integration test)
- **Machine:** cloud container

## What was tested and why

RunningRequest::cancel / Canceller / GenSession::cancel with lib, cube injection, adapter and serving tests

## How it was run

cargo test --release -p nexus-runtime --lib --test cube_inject --test cube_inject_http --test cube_adapters --test runtime_integration

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 831, failed 0, skipped 6 (tests); exit code 0; duration 154.4 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cargo test --release -p nexus-runtime --lib --test cube_inject --test cube_inject_http --test cube_adapters --test runtime_integration

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-01_020223Z_runtime-cube_89b4a7b`
