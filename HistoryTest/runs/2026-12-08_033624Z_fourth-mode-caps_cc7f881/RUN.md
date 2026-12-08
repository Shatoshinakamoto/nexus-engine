# 2026-12-08_033624Z_fourth-mode-caps_cc7f881 — FM-V evidence: all TEST_FILES incl. Domain VIII batch 2 + profile rows

- **Date (UTC) / duration:** 2026-12-08T03:36:24Z / 495.7 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** cc7f881e2b7fc8b0613b0f4263a540cdc063c3ed (plus uncommitted changes) / not recorded
- **Area / components under test:** fourth-mode-caps (unit test)
- **Machine:** cloud container

## What was tested and why

Every fourth-mode CAP evidence test file (scripts/fourth_mode_cap_evidence.py TEST_FILES), incl. new nexus-proxy fourth_mode_mcp_nx_more_caps (16) and fourth_mode_mcp_nx_profiles (37); cap292/cap320 also run the claude-ui node tests.

## How it was run

cargo test per TEST_FILES entry, one test thread each, debug info off

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 608, failed 0, skipped 0 (tests); exit code 0; duration 495.7 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `cc7f881e2b7f` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-08_033624Z_fourth-mode-caps_cc7f881`
