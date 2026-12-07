# 2026-12-07_220501Z_fourth-mode-caps_dcf920d — Fourth mode contract tests: + Domain VII SQLite-NX (CAP-242..268, 539, 540) (evidence run)

- **Date (UTC) / duration:** 2026-12-07T22:05:01Z / 162.4 s
- **Requested by / task or thread:** Build fourth-mode embedded database engine thread
- **Commit / branch / PR:** dcf920dad7f60216f5e7223dfa837996dcf81a0b / not recorded
- **Area / components under test:** fourth-mode-caps (unit test)
- **Machine:** cloud container

## What was tested and why

All fourth mode contract tests (nexus-ollama, nexus-runtime, nexus-proxy, nexus-airlock) plus the new Domain VII SQLite-NX contract tests in nexus-store (feature sqlite-nx) and the CAP-539/540 /v1/nexus/db HTTP test in nexus-proxy

## How it was run

cargo test in the Linux cloud container (debug profile, no debug info), one test thread for the runtime and proxy files

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 90, failed 0, skipped 0 (tests); exit code 0; duration 162.4 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

see command.txt

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_220501Z_fourth-mode-caps_dcf920d`
