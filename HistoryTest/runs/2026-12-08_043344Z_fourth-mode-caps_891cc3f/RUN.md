# 2026-12-08_043344Z_fourth-mode-caps_891cc3f — FM-V evidence: every TEST_FILES file + nexus-fm-sys (adds grid B 901..932, CAP-033, deep grids Domains 1-2)

- **Date (UTC) / duration:** 2026-12-08T04:33:44Z / 384.8 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 891cc3f912856cc31adc2a48945d56cb1676dd7e / not recorded
- **Area / components under test:** fourth-mode-caps (unit test)
- **Machine:** cloud container

## What was tested and why

Fourth mode CAP evidence over every file in scripts/fourth_mode_cap_evidence.py TEST_FILES plus nexus-fm-sys unit tests (claude-ui dev dependencies installed with npm ci --ignore-scripts)

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 853, failed 0, skipped 0 (tests); exit code 101; duration 384.8 s.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: fail

The command ended with exit code 101.

## How to reproduce

Check out commit `891cc3f91285` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-08_043344Z_fourth-mode-caps_891cc3f`
