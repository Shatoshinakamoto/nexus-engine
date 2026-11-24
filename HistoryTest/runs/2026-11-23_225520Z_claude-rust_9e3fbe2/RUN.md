# 2026-11-23_225520Z_claude-rust_9e3fbe2 — Tauri end-to-end test with a fresh install: development run on uncommitted code (29 of 30)

- **Date (UTC) / duration:** 2026-11-23T22:55:20Z / 36.8 s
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

passed 29, failed 1, skipped 0; duration 36.8 s.

## Failures and analysis

Check 28 'skipping the setup saves only that it is done, then starts the proxy and the gateway' timed out with 'Home did not open after skipping the setup'. The saved settings were unchanged and the activity log had no config.set entry, so the click on the dialog's Skip setup button never reached the app's handler. The test clicked as soon as the button was in the page, while the dialog was still rising into place; the exact cause was not proven. Fixed in tests/e2e/tauri-smoke.mjs: wait until the dialog is open, then 300 ms for its animation, take a screenshot, click; on failure, save a screenshot and the window's text. No product change. Checks 29 and 30 still passed. The rerun is the next record.

## Verdict: fail

Check 28 failed; the cause was in the test's timing, and the test was fixed (see Failures).

## How to reproduce

Check out commit `9e3fbe2bb9bf` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `NOTES.md`: dated notes and corrections added to this run
- `RUN.md`: this description
- `artifacts/20-first-run.png`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/driver.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/results.json`: result file
- `results/sockets.json`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-23_225520Z_claude-rust_9e3fbe2`
