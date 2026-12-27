# 2026-12-26_140251Z_library_acc22e0 — Open library: unit, lint, desktop and docs checks, final

- **Date (UTC) / duration:** 2026-12-26T14:02:51Z / 442.6 s
- **Requested by / task or thread:** thread: Build a public book and dataset library
- **Commit / branch / PR:** acc22e06c2820471036ad677b6fcb5f13f23eb75 / claude/project-thread-68pavo
- **Area / components under test:** library (unit test)
- **Machine:** cloud container

## What was tested and why

Third local replay of the CI checks the open library change touches, after linking the unlinked docs pages: rustfmt, nexus-library/nexus-sitelearn/nexus-runtime tests, clippy -D warnings, claude-ui typecheck and tests, claude-rust-core parity, coverage audit, docs tests, E2E suite validation, conflict markers.

## How it was run

Same scratch script as the earlier check runs, cloud container, debug info off as in CI.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 736, failed 0, skipped 0 (tests); exit code 0; duration 442.6 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `acc22e06c282` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_140251Z_library_acc22e0`
