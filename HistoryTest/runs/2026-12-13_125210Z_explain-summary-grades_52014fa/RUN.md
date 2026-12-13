# 2026-12-13_125210Z_explain-summary-grades_52014fa — NTI-135 held-out summaries graded sentence by sentence

- **Date (UTC) / duration:** 2026-12-13T12:52:10Z / 0.0 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 52014fa36d66a7ce2967d3f58af02d207f7a0e19 (plus uncommitted changes) / not recorded
- **Area / components under test:** explain-summary-grades (manual test)
- **Machine:** cloud container

## What was tested and why

Every kept file, function and overall sentence of the held-out gate run 2026-12-13_113124Z_explain-summary-gate_52014fa (commits 5391c739, 8a7053be; 7B model) read against its diff and graded correct / partly / wrong / vague (grades in artifacts). Gate: at least 85% with no false claim

## How it was run

manual reading by Claude (author of 5391c739, not of 8a7053be); totals by grade_totals.py

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 0.0 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

python3 grade_totals.py artifacts/grades

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/grades/5391c739.json`: other evidence
- `artifacts/grades/8a7053be.json`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `projects/input/gate.sh`: test project as it was given to the test
- `projects/input/grade_totals.py`: test project as it was given to the test
- `projects/input/score.py`: test project as it was given to the test
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-13_125210Z_explain-summary-grades_52014fa`
