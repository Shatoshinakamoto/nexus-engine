# 2026-12-07_211202Z_fourth-mode-caps_593c4ac — Fourth mode contract tests (evidence run)

- **Date (UTC) / duration:** 2026-12-07T21:12:02Z / 10.4 s
- **Requested by / task or thread:** Claude (roadmap thread)
- **Commit / branch / PR:** 593c4acdefc07cdc765e58a985bccf94938d6015 / not recorded
- **Area / components under test:** fourth-mode-caps (unit test)
- **Machine:** cloud container

## What was tested and why

47 contract tests for named fourth mode capabilities plus runtime evidence wiring

## How it was run

cargo test of both contract test files in the Linux cloud container

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 66, failed 0, skipped 0 (tests); exit code 0; duration 10.4 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cargo test -p nexus-ollama --test fourth_mode_cap_contracts -- --test-threads=1 && cargo test -p nexus-runtime --test fourth_mode_cap_contracts -- --test-threads=1

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_211202Z_fourth-mode-caps_593c4ac`
