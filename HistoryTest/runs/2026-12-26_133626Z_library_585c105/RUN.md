# 2026-12-26_133626Z_library_585c105 — Open library: unit, lint, desktop and docs checks (KNOW-13..23)

- **Date (UTC) / duration:** 2026-12-26T13:36:26Z / 412.5 s
- **Requested by / task or thread:** thread: Build a public book and dataset library
- **Commit / branch / PR:** 585c10539903afa0b87abc03a7cd2ff3c9b5d3d0 / claude/project-thread-68pavo
- **Area / components under test:** library (unit test)
- **Machine:** cloud container

## What was tested and why

Local replay of the CI checks the open library change touches: rustfmt, nexus-library/nexus-sitelearn/nexus-runtime tests, clippy -D warnings, claude-ui typecheck and tests, claude-rust-core parity, coverage audit, docs tests, E2E suite validation, conflict markers.

## How it was run

Scratch script run from the repository root in the cloud container; debug info off as in CI.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 736, failed 0, skipped 0 (tests); exit code 101; duration 412.5 s.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: fail

The command ended with exit code 101.

## How to reproduce

Check out commit `585c10539903` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_133626Z_library_585c105`
