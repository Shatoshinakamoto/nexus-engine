# 2026-11-23_224608Z_claude-ui_9e3fbe2 — Shared UI smoke test with the setup wizard: development rerun on uncommitted code (149 of 149)

- **Date (UTC) / duration:** 2026-11-23T22:46:08Z / 54.0 s
- **Requested by / task or thread:** NEXUS Desktop redesign thread: PR 4b, first-run setup
- **Commit / branch / PR:** 9e3fbe2bb9bf585646c50cd02483d84b31a670ab / claude/project-thread-4nhwej
- **Area / components under test:** claude-ui (e2e test)
- **Machine:** cloud container

## What was tested and why

The rerun after the fixes named in the previous record (radio groups, Skeleton, the dialog wait). Ran on uncommitted PR 4b changes on top of 9e3fbe2 (the commit line names that base), before commit 7ceaacf; the code it ran is not in any commit, so this run cannot be reproduced exactly.

## How it was run

As in the previous record. Only report.json is kept.

Only a written report of this run is available here: the raw logs are not in this folder.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 149, failed 0, skipped 0; duration 54.0 s.

## Failures and analysis

None recorded.

## Verdict: pass

All 149 checks passed, with no axe findings, console errors, page errors or CSP violations, on uncommitted code; the committed code is verified by 2026-11-23_231058Z_claude-ui_7ceaacf.

## How to reproduce

Check out commit `9e3fbe2bb9bf` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/report.json`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-23_224608Z_claude-ui_9e3fbe2`
