# 2026-12-13_143027Z_explain-summary-gate_c43d4b3 — NTI-136 gate: 7B summaries of 2 NEW held-out commits

- **Date (UTC) / duration:** 2026-12-13T14:30:27Z / 0.0 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** c43d4b3d / not recorded
- **Area / components under test:** explain-summary-gate (eval test)
- **Machine:** cloud container

## What was tested and why

Coverage and grounding of nexus explain --summarize (qwen2.5-7b-instruct-q4_k_m, native runtime, 4 cloud cores) on held-out commits dd1fd0c5 and 20130a93, chosen before any output (choice.txt). Target: files and functions 100%.

## How it was run

gate.sh dd1fd0c5 20130a93 ran the summaries (results/gate.log: 1053 s and 3040 s, 0 failed calls, 0 retries, 0 follow-ups, 0 no-change claims); this recorded command re-scores the saved JSON with the NTI-135 scorer (independent grounding re-check).

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 0.0 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

nexus-runtime serve --models-dir DIR --port 11436 with the 7B; bash gate.sh dd1fd0c5 20130a93; python3 -I score.py OUT

## Files in this snapshot

- `NOTES.md`: dated notes and corrections added to this run
- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `projects/input/choice.txt`: test project as it was given to the test
- `projects/input/gate.sh`: test project as it was given to the test
- `projects/input/score.py`: test project as it was given to the test
- `projects/input/tests.sh`: test project as it was given to the test
- `results/out/20130a93.json`: result file
- `results/out/dd1fd0c5.json`: result file
- `results/out/gate.log`: result file
- `results/out/runtime.log`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-13_143027Z_explain-summary-gate_c43d4b3`
