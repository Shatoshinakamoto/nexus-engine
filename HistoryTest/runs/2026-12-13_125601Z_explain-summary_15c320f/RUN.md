# 2026-12-13_125601Z_explain-summary_15c320f — NTI-135 change view + summaries: unit, bridge and UI tests (after the axe fix)

- **Date (UTC) / duration:** 2026-12-13T12:56:01Z / 114.7 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 15c320f25a237a255b8134182f52e049b5e03bb2 (plus uncommitted changes) / not recorded
- **Area / components under test:** explain-summary (unit test)
- **Machine:** cloud container

## What was tested and why

Same as 2026-12-13_125218Z_explain-summary_52014fa, which failed 2 axe checks (the Change button's accessible name did not contain its visible text); fixed and re-run

## How it was run

tests.sh

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 596, failed 0, skipped 2 (tests); exit code 0; duration 114.7 s.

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
- `projects/input/gate.sh`: test project as it was given to the test
- `projects/input/grade_totals.py`: test project as it was given to the test
- `projects/input/score.py`: test project as it was given to the test
- `projects/input/tests.sh`: test project as it was given to the test
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-13_125601Z_explain-summary_15c320f`
