# 2026-12-08_042116Z_fourth-mode-caps_e5d820d — FM-V evidence: every TEST_FILES file + nexus-fm-sys (adds grid B 901..932, CAP-033, deep grids Domains 1-2)

- **Date (UTC) / duration:** 2026-12-08T04:21:16Z / 228.1 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** e5d820d508e8be6fea7c5104e429df0acabcbe3a / not recorded
- **Area / components under test:** fourth-mode-caps (unit test)
- **Machine:** cloud container

## What was tested and why

Fourth mode CAP evidence over every file in scripts/fourth_mode_cap_evidence.py TEST_FILES plus nexus-fm-sys unit tests; re-run after installing claude-ui dev dependencies (npm ci --ignore-scripts) that the MCP-NX desktop tests need

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 388, failed 1, skipped 0 (tests); exit code 101; duration 228.1 s.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: fail

The command ended with exit code 101.

## How to reproduce

Check out commit `e5d820d508e8` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-08_042116Z_fourth-mode-caps_e5d820d`
