# 2026-12-26_200146Z_windows-checks_e6627d6 — Windows checks of the safety-claims branch (W-1 to W-18)

- **Date (UTC) / duration:** 2026-12-26T20:01:46Z / not recorded
- **Requested by / task or thread:** Fix false safety claims in NEXUS
- **Commit / branch / PR:** e6627d6aa / main (#602)
- **Area / components under test:** windows-checks (manual test)
- **Machine:** user PC (Windows)

## What was tested and why

The commands W-1 to W-18 for Windows: sandboxed code, key files, model names, network paths, zero retention, line ends.

## How it was run

By command on a Windows PC, build of main at e6627d6aa. No graphics card used.

Only a written report of this run is available here: the raw logs are not in this folder.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

16 of 18 checks passed, W-1 failed on four tests, W-18 was not run. See results/windows-checks.md.

passed 16, failed 1, skipped 1.

## Failures and analysis

W-1: three tests put a program in a temporary folder that other accounts may change, and the check of the IDE's program refuses that correctly; a fourth used a folder name that is not absolute on Windows. The tests were wrong, not the program.

## Verdict: partial

One check failed because of faults in its tests, and one needs a person at the window.

## How to reproduce

Build main at e6627d6aa on Windows and repeat the commands.

## Files in this snapshot

- `NOTES.md`: dated notes and corrections added to this run
- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- `results/windows-checks.md`: result file

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_200146Z_windows-checks_e6627d6`
