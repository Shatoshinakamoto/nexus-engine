# 2026-11-24_040900Z_claude-ui_7e0b559 — UI smoke test with the new inbox flow, first development run on uncommitted code (165 of 167)

- **Date (UTC) / duration:** 2026-11-24T04:09:00Z / not recorded
- **Requested by / task or thread:** NEXUS Desktop redesign thread: PR 4c, development runs
- **Commit / branch / PR:** 7e0b559 / claude/project-thread-4nhwej
- **Area / components under test:** claude-ui (e2e test)
- **Machine:** cloud container

## What was tested and why

First run of the new inbox and left-running flow of tests/ui-smoke.mjs. Ran on uncommitted changes on top of 7e0b559 (the commit line names that base); they became commit 2257ac1, so the recorded runs at 2257ac1 are the reproducible evidence.

## How it was run

node tests/ui-smoke.mjs --out <scratch folder> in claude-ui after npm run build, as root in the cloud container.

Only a written report of this run is available here: the raw logs are not in this folder.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

165 of 167 checks passed.

passed 165, failed 2, skipped not counted.

## Failures and analysis

'[light] the inbox has no allow button' and '[dark] the inbox has no allow button' failed: the check matched any button whose name starts with Allow, and the Activity view's 'Allowed' filter button matched. A fault of the test, not of the app: the check now matches only the exact allow labels (Allow, Allow once, Run once, Approve).

## Verdict: fail

2 checks failed (a test fault, fixed in the test).

## How to reproduce

Check out commit `7e0b559` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `NOTES.md`: dated notes and corrections added to this run
- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/report.json`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-24_040900Z_claude-ui_7e0b559`
