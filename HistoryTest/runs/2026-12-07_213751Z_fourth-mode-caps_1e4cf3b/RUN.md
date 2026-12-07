# 2026-12-07_213751Z_fourth-mode-caps_1e4cf3b — Fourth mode contract tests: + CAP-441, CAP-323 (evidence run)

- **Date (UTC) / duration:** 2026-12-07T21:37:51Z / 100.6 s
- **Requested by / task or thread:** Claude (roadmap thread)
- **Commit / branch / PR:** 1e4cf3b82dbc17c26cb992a117bcad959b238036 / not recorded
- **Area / components under test:** fourth-mode-caps (unit test)
- **Machine:** cloud container

## What was tested and why

All fourth mode contract tests (nexus-ollama, nexus-runtime, nexus-proxy, nexus-airlock) incl. new CAP-441 binary interception over real image files and CAP-323 arithmetic vs a direct tree evaluation; nexus-airlock unit tests

## How it was run

cargo test in the Linux cloud container (debug profile, no debug info)

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 73, failed 0, skipped 0 (tests); exit code 0; duration 100.6 s.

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

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_213751Z_fourth-mode-caps_1e4cf3b`
