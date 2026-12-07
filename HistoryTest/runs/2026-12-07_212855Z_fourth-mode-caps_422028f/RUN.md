# 2026-12-07_212855Z_fourth-mode-caps_422028f — Fourth mode contract tests: CAP-028, CAP-541, state API

- **Date (UTC) / duration:** 2026-12-07T21:28:55Z / 85.5 s
- **Requested by / task or thread:** Claude (roadmap thread)
- **Commit / branch / PR:** 422028f7e37171bce0f143151edbac0dc2fa6144 (plus uncommitted changes) / not recorded
- **Area / components under test:** fourth-mode-caps (unit test)
- **Machine:** cloud container

## What was tested and why

Contract tests for named fourth mode capabilities in nexus-ollama, nexus-runtime and nexus-proxy (now incl. CAP-028 segment encryption, CAP-541 artifact slices and the Domain XIV state/dataset routes over HTTP), plus nexus-airlock unit tests

## How it was run

cargo test of the three contract test files and nexus-airlock in the Linux cloud container (debug profile, no debug info)

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 71, failed 0, skipped 0 (tests); exit code 0; duration 85.5 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cargo test -p nexus-ollama --test fourth_mode_cap_contracts -- --test-threads=1 && cargo test -p nexus-runtime --test fourth_mode_cap_contracts -- --test-threads=1 && cargo test -p nexus-proxy --test fourth_mode_cap_contracts -- --test-threads=1 --nocapture && cargo test -p nexus-airlock

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_212855Z_fourth-mode-caps_422028f`
