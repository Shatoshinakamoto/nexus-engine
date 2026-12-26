# 2026-12-26_142029Z_library_4cf5b44 — Open library and open-knowledge fixes: unit, lint, desktop and docs checks

- **Date (UTC) / duration:** 2026-12-26T14:20:29Z / 420.6 s
- **Requested by / task or thread:** thread: Build a public book and dataset library
- **Commit / branch / PR:** 4cf5b449ba6daf0adad19aeaf321de0500ab51ca / claude/project-thread-68pavo
- **Area / components under test:** library (unit test)
- **Machine:** cloud container

## What was tested and why

Local replay of the CI checks after the second review's open-knowledge fixes (list licence rule, importers refusing over-limit files, one read-only SQL rule in runtime and desktop): rustfmt, nexus-library/nexus-sitelearn/nexus-runtime tests, clippy -D warnings, claude-ui typecheck and tests, claude-rust-core parity, coverage audit, docs tests, E2E suite validation, conflict markers.

## How it was run

Same scratch script as the earlier check runs, cloud container, debug info off as in CI.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 737, failed 0, skipped 0 (tests); exit code 0; duration 420.6 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `4cf5b449ba6d` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_142029Z_library_4cf5b44`
