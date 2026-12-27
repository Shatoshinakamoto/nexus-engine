# 2026-12-26_190331Z_share_31256c5 — Signed test records and scores by hardware, real adapter and programs

- **Date (UTC) / duration:** 2026-12-26T19:03:31Z / 55.7 s
- **Requested by / task or thread:** community-hub
- **Commit / branch / PR:** 31256c534757e9abb85c2a880d133bd9191f7761 / claude/project-thread-1v2ag8
- **Area / components under test:** share (integration test)
- **Machine:** cloud container

## What was tested and why

CSH-28 again on the merged code, and CSH-31: which results are shown for hardware like this computer's.

## How it was run

see command.txt

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 43, failed 0, skipped 0 (packages); exit code 0; duration 55.7 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

the command in command.txt

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_190331Z_share_31256c5`
