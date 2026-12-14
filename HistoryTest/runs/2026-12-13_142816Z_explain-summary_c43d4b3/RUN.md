# 2026-12-13_142816Z_explain-summary_c43d4b3 — NTI-136 tests: explain summaries, bridge, claude-ui, ui-smoke

- **Date (UTC) / duration:** 2026-12-13T14:28:16Z / 118.7 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** c43d4b3d / not recorded
- **Area / components under test:** explain-summary (unit test)
- **Machine:** cloud container

## What was tested and why

Unit tests for the NTI-136 changes (no-change claims dropped, half-diff retry, follow-up call) plus the NTI-135 explain/bridge/UI suites

## How it was run

bash tests.sh

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 599, failed 0, skipped 2 (tests); exit code 0; duration 118.7 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

bash tests.sh (in projects/input)

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `projects/input/tests.sh`: test project as it was given to the test
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-13_142816Z_explain-summary_c43d4b3`
