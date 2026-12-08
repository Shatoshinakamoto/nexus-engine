# 2026-12-08_044355Z_fourth-mode-caps_6995c35 — FM-V evidence: every TEST_FILES file + nexus-fm-sys (adds grid B 901..932, CAP-033, deep grids Domains 1-2)

- **Date (UTC) / duration:** 2026-12-08T04:43:55Z / 341.3 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 6995c35421392e0c6937a839ee079391651c671a / not recorded
- **Area / components under test:** fourth-mode-caps (unit test)
- **Machine:** cloud container

## What was tested and why

Fourth mode CAP evidence over every file in scripts/fourth_mode_cap_evidence.py TEST_FILES plus nexus-fm-sys unit tests (claude-ui dev dependencies installed with npm ci --ignore-scripts)

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 890, failed 0, skipped 0 (tests); exit code 0; duration 341.3 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `6995c3542139` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-08_044355Z_fourth-mode-caps_6995c35`
