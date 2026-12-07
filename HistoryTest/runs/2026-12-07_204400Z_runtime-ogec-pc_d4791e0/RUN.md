# 2026-12-07_204400Z_runtime-ogec-pc_d4791e0 — OGEC PC pass: VITS voice + idle release pass; video loop skipped (no ffmpeg)

- **Date (UTC) / duration:** 2026-12-07T20:44:00Z / not recorded
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** d4791e0d1bed6334f26d3c1ca7ab930f8ab71322 / not recorded
- **Area / components under test:** runtime-ogec-pc (e2e test)
- **Machine:** user PC (Windows)

## What was tested and why

Plan 9.18 PC checks: VITS voice (OGEC-6c), video loop and tiny decode (OGEC-9/9b), idle release (OGEC-7) on the owner's Windows PC, CPU only

## How it was run

Remote Control session, detached worktree on A:, release build; see report.txt

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 17, failed 0, skipped 2.

## Failures and analysis

B (video loop) and C (tiny decode) skipped: ffmpeg is not on PATH on the PC; nothing was installed

## Verdict: partial

No reason recorded.

## How to reproduce

Check out commit `d4791e0d1bed` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/report.txt`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_204400Z_runtime-ogec-pc_d4791e0`
