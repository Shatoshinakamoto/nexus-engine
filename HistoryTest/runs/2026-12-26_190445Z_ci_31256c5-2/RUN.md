# 2026-12-26_190445Z_ci_31256c5-2 — End-to-end tiers 1 and 2 after the merge with #606

- **Date (UTC) / duration:** 2026-12-26T19:04:45Z / 57.7 s
- **Requested by / task or thread:** community-hub
- **Commit / branch / PR:** 31256c534757e9abb85c2a880d133bd9191f7761 / claude/project-thread-1v2ag8
- **Area / components under test:** ci (e2e test)
- **Machine:** cloud container

## What was tested and why

The same tiers that the Actions run does, with debug programs.

## How it was run

see command.txt

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 57.7 s.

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

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_190445Z_ci_31256c5-2`
