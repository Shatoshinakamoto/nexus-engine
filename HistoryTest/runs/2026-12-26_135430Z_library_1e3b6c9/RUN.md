# 2026-12-26_135430Z_library_1e3b6c9 — Open library: unit, lint, desktop and docs checks on the final code

- **Date (UTC) / duration:** 2026-12-26T13:54:30Z / 460.2 s
- **Requested by / task or thread:** thread: Build a public book and dataset library
- **Commit / branch / PR:** 1e3b6c919c2990051a61d3794efa16c44c0ac736 / claude/project-thread-68pavo
- **Area / components under test:** library (unit test)
- **Machine:** cloud container

## What was tested and why

Second local replay of the CI checks the open library change touches, after the parity order fix and the download-all fix: rustfmt, nexus-library/nexus-sitelearn/nexus-runtime tests, clippy -D warnings, claude-ui typecheck and tests, claude-rust-core parity, coverage audit, docs tests, E2E suite validation, conflict markers.

## How it was run

Same scratch script as the first check run, cloud container, debug info off as in CI.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 736, failed 0, skipped 0 (tests); exit code 1; duration 460.2 s.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: fail

The command ended with exit code 1.

## How to reproduce

Check out commit `1e3b6c919c29` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_135430Z_library_1e3b6c9`
