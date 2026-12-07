# 2026-12-07_193220Z_nt-pc-pass_6e29c12 — Network-training checks in the full PC pass (nt14 verify, replay, network serve, Qwen2-VL)

- **Date (UTC) / duration:** 2026-12-07T19:32:20Z / not recorded
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 6e29c127 / not recorded
- **Area / components under test:** nt-pc-pass (integration test)
- **Machine:** user PC (Windows)

## What was tested and why

The four checks listed in NETWORK-TRAINING-ROADMAP 'Checks for the later full PC pass'.

## How it was run

Remote session on the owner's PC, detached worktree on A:, see pc-report.md

Only a written report of this run is available here: the raw logs are not in this folder.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

nt14 verify ok (388 s); PC replay ok; network serve test 1 passed; Qwen2-VL 2B accurate. Cross-machine replay: PC (Ryzen 5900X, Windows) and cloud (Xeon, Linux) give different adapter bytes (loss differs at the 7th digit).

passed 4, failed 1, skipped not counted.

## Failures and analysis

Cross-machine bit-identity does not hold between these machines; replay verifies only on the same CPU/OS class.

## Verdict: partial

No reason recorded.

## How to reproduce

Check out commit `6e29c127` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/pc-report.md`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_193220Z_nt-pc-pass_6e29c12`
