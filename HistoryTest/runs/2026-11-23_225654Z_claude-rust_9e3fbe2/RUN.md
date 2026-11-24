# 2026-11-23_225654Z_claude-rust_9e3fbe2 — Tauri end-to-end test with a fresh install: development rerun on uncommitted code (30 of 30)

- **Date (UTC) / duration:** 2026-11-23T22:56:54Z / 23.5 s
- **Requested by / task or thread:** NEXUS Desktop redesign thread: PR 4b, first-run setup
- **Commit / branch / PR:** 9e3fbe2bb9bf585646c50cd02483d84b31a670ab / claude/project-thread-4nhwej
- **Area / components under test:** claude-rust (e2e test)
- **Machine:** cloud container

## What was tested and why

The real claude-rust window through WebKitWebDriver (release build), with the new fresh-install launch (checks 27-29) after the earlier 26 checks. Ran on uncommitted PR 4b changes on top of 9e3fbe2 (the commit line names that base), before commit 7ceaacf; the code it ran is not in any commit, so this run cannot be reproduced exactly.

## How it was run

As the command shows, as an ordinary user. results.json, summary.txt, sockets.json and driver.log are kept (the screenshots and the data folder are not, apart from the wizard's first screen in the failed run).

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 30, failed 0, skipped 0; duration 23.5 s.

## Failures and analysis

None recorded.

## Verdict: pass

All 30 checks passed on uncommitted code with the fixed check 28; the committed code is verified by 2026-11-23_231524Z_claude-rust_7ceaacf.

## How to reproduce

Check out commit `9e3fbe2bb9bf` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/driver.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/results.json`: result file
- `results/sockets.json`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-23_225654Z_claude-rust_9e3fbe2`
