# 2026-12-13_125218Z_explain-summary_52014fa — NTI-135 change view + summaries: unit, bridge and UI tests

- **Date (UTC) / duration:** 2026-12-13T12:52:18Z / 116.8 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 52014fa36d66a7ce2967d3f58af02d207f7a0e19 (plus uncommitted changes) / not recorded
- **Area / components under test:** explain-summary (unit test)
- **Machine:** cloud container

## What was tested and why

explain_view (per-file diff split, hunks per symbol, caps, Markdown escaping), explain_summary (format parsing, grounding drops, failed calls listed), the bridge test (change view in explain; summarize is person only, a declined dialog sends nothing, ungrounded sentence dropped, audit has counts only), claude-ui tests incl. the card's diff/summary rendering and the preview mock, ui-smoke

## How it was run

tests.sh

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 596, failed 0, skipped 2 (tests); exit code 1; duration 116.8 s.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: fail

The command ended with exit code 1.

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

Check this folder: `python3 scripts/history_test.py verify 2026-12-13_125218Z_explain-summary_52014fa`
