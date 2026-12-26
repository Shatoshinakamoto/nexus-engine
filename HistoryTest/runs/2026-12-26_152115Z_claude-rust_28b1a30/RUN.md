# 2026-12-26_152115Z_claude-rust_28b1a30 — Core library with the chooser, the hand-off folder and the secret check

- **Date (UTC) / duration:** 2026-12-26T15:21:15Z / not recorded
- **Requested by / task or thread:** FocusQueue and Kairos-IDE concepts plan
- **Commit / branch / PR:** 28b1a304b2d8ab5c969e70715aa18c9247bf1da5 / not recorded
- **Area / components under test:** claude-rust (unit test)
- **Machine:** cloud container

## What was tested and why

All tests of claude-rust-core after today's main was merged (FQK-3, 6, 7, 13, 42, 43).

## How it was run

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

826 passed, 0 failed, 20 ignored (they need a network, a model or a server).

passed 826, failed 0, skipped 20.

## Failures and analysis

None recorded.

## Verdict: pass

No reason recorded.

## How to reproduce

Check out commit `28b1a304b2d8` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `NOTES.md`: dated notes and corrections added to this run
- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/ci3-core.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_152115Z_claude-rust_28b1a30`
