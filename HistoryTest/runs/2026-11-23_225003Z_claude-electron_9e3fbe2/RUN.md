# 2026-11-23_225003Z_claude-electron_9e3fbe2 — Electron smoke test with a fresh install: development run on uncommitted code (23 of 23)

- **Date (UTC) / duration:** 2026-11-23T22:50:03Z / 10.1 s
- **Requested by / task or thread:** NEXUS Desktop redesign thread: PR 4b, first-run setup
- **Commit / branch / PR:** 9e3fbe2bb9bf585646c50cd02483d84b31a670ab / claude/project-thread-4nhwej
- **Area / components under test:** claude-electron (e2e test)
- **Machine:** cloud container

## What was tested and why

The first run of the Electron smoke test with the new fresh-install launch (checks 20-22: the wizard opens and nothing starts; Skip saves only setupDone and starts the proxy and gateway; quitting stops them). Ran on uncommitted PR 4b changes on top of 9e3fbe2 (the commit line names that base), before commit 7ceaacf; the code it ran is not in any commit, so this run cannot be reproduced exactly.

## How it was run

As the command shows, as an ordinary user. The output folder is kept in results/.

Only a written report of this run is available here: the raw logs are not in this folder.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 23, failed 0, skipped 0; duration 10.1 s.

## Failures and analysis

None recorded.

## Verdict: pass

All 23 checks passed on uncommitted code; the committed code is verified by 2026-11-23_231158Z_claude-electron_7ceaacf-2.

## How to reproduce

Check out commit `9e3fbe2bb9bf` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/electron-smoke-1-pass/claude-desktop.json`: result file
- `results/electron-smoke-1-pass/main-process.log`: result file
- `results/electron-smoke-1-pass/netlog-first-run.json`: result file
- `results/electron-smoke-1-pass/netlog.json`: result file
- `results/electron-smoke-1-pass/results.json`: result file
- `results/electron-smoke-1-pass/summary.txt`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-23_225003Z_claude-electron_9e3fbe2`
