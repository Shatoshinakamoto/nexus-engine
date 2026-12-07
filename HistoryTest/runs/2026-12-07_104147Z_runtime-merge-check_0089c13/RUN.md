# 2026-12-07_104147Z_runtime-merge-check_0089c13 — Post-merge check of today's native-runtime changes on main

- **Date (UTC) / duration:** 2026-12-07T10:41:47Z / 567.3 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 0089c137521f3e62d66028f257af36ab3dd536b9 / not recorded
- **Area / components under test:** runtime-merge-check (unit test)
- **Machine:** cloud container

## What was tested and why

After merging main (0089c137): kernels lib, runtime lib (sweep parser, Gemma 4 template, batched PLE), real E2B tests (answers + batched equals token path)

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 1039, failed 0, skipped 5 (tests); exit code 0; duration 567.3 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `0089c137521f` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_104147Z_runtime-merge-check_0089c13`
