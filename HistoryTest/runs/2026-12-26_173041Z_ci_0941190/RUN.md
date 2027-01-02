# 2026-12-26_173041Z_ci_0941190 — Quick checks of the Actions workflow, run locally

- **Date (UTC) / duration:** 2026-12-26T17:30:41Z / 66.0 s
- **Requested by / task or thread:** community-hub
- **Commit / branch / PR:** 0941190ea603585ff61b6ce1072e065b52ef4500 (plus uncommitted changes) / claude/project-thread-1v2ag8
- **Area / components under test:** ci (other test)
- **Machine:** cloud container

## What was tested and why

The whole branch; run 172948Z failed on a roadmap link that was already missing on main

## How it was run

the commands of ci.yml

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 338, failed 0, skipped 4 (tests); exit code 0; duration 66.0 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

see .github/workflows/ci.yml

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_173041Z_ci_0941190`
