# 2026-12-26_194500Z_distil_e6627d6 — nexus-distil on Windows

- **Date (UTC) / duration:** 2026-12-26T19:45:00Z / not recorded
- **Requested by / task or thread:** Plan autonomous decentralized distillation training
- **Commit / branch / PR:** e6627d6aa1413dc243351eecb7dabfa4ab4ec6aa / not recorded
- **Area / components under test:** distil (unit test)
- **Machine:** user PC (Windows)

## What was tested and why

The library and program tests of nexus-distil after pull request 606 on Windows.

## How it was run

cargo test -p nexus-distil

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

97 library tests and 9 program tests pass.

passed 106, failed 0, skipped not counted.

## Failures and analysis

None recorded.

## Verdict: pass

No reason recorded.

## How to reproduce

Check out commit `e6627d6aa141` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `NOTES.md`: dated notes and corrections added to this run
- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/distil-win.txt`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_194500Z_distil_e6627d6`
