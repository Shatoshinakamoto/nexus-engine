# 2026-12-07_213051Z_fourth-mode-caps_7c235bd — Fourth mode contract tests: CAP-028, CAP-541, state API (evidence run)

- **Date (UTC) / duration:** 2026-12-07T21:30:51Z / 52.5 s
- **Requested by / task or thread:** Claude (roadmap thread)
- **Commit / branch / PR:** 7c235bd3410432e162f0b701c5a9ea78ae18e8a1 (plus uncommitted changes) / not recorded
- **Area / components under test:** fourth-mode-caps (unit test)
- **Machine:** cloud container

## What was tested and why

Contract tests for named fourth mode capabilities in nexus-ollama, nexus-runtime and nexus-proxy (CAP-028 segment encryption, CAP-541 artifact slices, Domain XIV state/dataset routes over HTTP), nexus-airlock unit tests, and a second CAP-541 pass with output shown for the latency medians

## How it was run

cargo test in the Linux cloud container (debug profile, no debug info); latencies are debug-build in-process medians of 101 queries on a 64 KiB artifact

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 71, failed 0, skipped 0 (tests); exit code 0; duration 52.5 s.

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

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_213051Z_fourth-mode-caps_7c235bd`
