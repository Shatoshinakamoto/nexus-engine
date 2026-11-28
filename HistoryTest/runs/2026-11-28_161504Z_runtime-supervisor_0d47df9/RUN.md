# 2026-11-28_161504Z_runtime-supervisor_0d47df9 — nexus-runtime cargo suite with the supervisor wired into the server

- **Date (UTC) / duration:** 2026-11-28T16:15:04Z / 129.2 s
- **Requested by / task or thread:** Wire batching, paging and supervisor into serving
- **Commit / branch / PR:** 0d47df99391b6e8d10271cedc2c55425197e5c24 (plus uncommitted changes) / claude/project-thread-n5y0r4
- **Area / components under test:** runtime-supervisor (unit test)
- **Machine:** cloud container

## What was tested and why

Cargo suites after wiring supervisor.rs into the running server (supervised_service, routes, management guard)

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 674, failed 0, skipped 5 (tests); exit code 0; duration 129.2 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `0d47df99391b` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-11-28_161504Z_runtime-supervisor_0d47df9`
