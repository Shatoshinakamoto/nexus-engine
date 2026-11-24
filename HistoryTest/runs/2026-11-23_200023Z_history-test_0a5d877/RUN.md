# 2026-11-23_200023Z_history-test_0a5d877 — Test archive integrity check with gitleaks

- **Date (UTC) / duration:** 2026-11-23T20:00:23Z / 1.0 s
- **Requested by / task or thread:** NEXUS Desktop redesign thread: final scans before push
- **Commit / branch / PR:** 0a5d877fe2f5f0aac52e9590999cf4063d9fc5e7 / claude/project-thread-4nhwej
- **Area / components under test:** history-test (scan test)
- **Machine:** cloud container

## What was tested and why

Every recorded run against its manifest (SHA-256 of every file, the chain link, secret patterns), the index files, and gitleaks over HistoryTest/runs, before the push.

## How it was run

python3 -I scripts/history_test.py verify with gitleaks 8.30.1 on PATH.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 77, failed 0, skipped 0 (packages); exit code 0; duration 1.0 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `0a5d877fe2f5` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-23_200023Z_history-test_0a5d877`
