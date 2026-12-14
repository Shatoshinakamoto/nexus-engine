# 2026-12-13_143027Z_explain-summary-grades_c43d4b3 — NTI-136 hand grades of the 69 kept sentences

- **Date (UTC) / duration:** 2026-12-13T14:30:27Z / 0.0 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** c43d4b3d / not recorded
- **Area / components under test:** explain-summary-grades (manual test)
- **Machine:** cloud container

## What was tested and why

Every kept sentence of the NTI-136 gate read against its diff: correct / vague (nothing false) / partly / wrong. Target: at least 90% with no false claim.

## How it was run

grades/*.txt written by hand, totals by grade_totals.py

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 0.0 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

python3 -I grade_totals.py grades

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `projects/input/20130a93.txt`: test project as it was given to the test
- `projects/input/dd1fd0c5.txt`: test project as it was given to the test
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-13_143027Z_explain-summary-grades_c43d4b3`
