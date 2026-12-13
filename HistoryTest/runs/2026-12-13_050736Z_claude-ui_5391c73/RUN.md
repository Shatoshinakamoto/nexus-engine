# 2026-12-13_050736Z_claude-ui_5391c73 — NTI-108 Prove the marks button: claude-ui tsc, tests, browser smoke

- **Date (UTC) / duration:** 2026-12-13T05:07:36Z / 113.7 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 5391c73980bc8b7430ffdfc20cde0f8c19bd70e1 / not recorded
- **Area / components under test:** claude-ui (unit test)
- **Machine:** cloud container

## What was tested and why

Prove form and ProveResult on the Explain card, parseProvePaths/proveSummary, mock explainProve (person only, payload checks, runs nothing), plus the whole claude-ui suite and the ui-smoke browser pass

## How it was run

tsc --noEmit; npm test; npm run build; node tests/ui-smoke.mjs

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 570, failed 0, skipped 2 (tests); exit code 0; duration 113.7 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

bash ui.sh (in projects/input)

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `projects/input/ui.sh`: test project as it was given to the test
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-13_050736Z_claude-ui_5391c73`
