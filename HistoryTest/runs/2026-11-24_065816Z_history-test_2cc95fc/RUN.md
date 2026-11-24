# 2026-11-24_065816Z_history-test_2cc95fc — Test archive integrity and append-only check after the SQLite fix and step N1, records commit

- **Date (UTC) / duration:** 2026-11-24T06:58:16Z / 3.2 s
- **Requested by / task or thread:** NEXUS Desktop redesign thread: universal app step N1 and the SQLite fix
- **Commit / branch / PR:** 2cc95fc1d1e4c924bdd666e5d50a47e0d0d4401b / claude/project-thread-4nhwej
- **Area / components under test:** history-test (scan test)
- **Machine:** cloud container

## What was tested and why

Every recorded run against its manifest (SHA-256 of every file, the chain link, secret patterns), the index files, gitleaks over HistoryTest/runs, and that no run already on the pushed branch was changed apart from added notes.

## How it was run

python3 -I scripts/history_test.py verify --base origin/claude/project-thread-4nhwej, with gitleaks 8.30.1 on PATH.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 3.2 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `2cc95fc1d1e4` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-24_065816Z_history-test_2cc95fc`
