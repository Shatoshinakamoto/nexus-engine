# 2026-11-23_201807Z_history-test_f28c843 — Test archive check after the last note, before the push

- **Date (UTC) / duration:** 2026-11-23T20:18:07Z / 0.9 s
- **Requested by / task or thread:** NEXUS Desktop redesign thread: last checks before push
- **Commit / branch / PR:** f28c8436775ecf7a1550d834fae8e8aad5975527 / claude/project-thread-4nhwej
- **Area / components under test:** history-test (scan test)
- **Machine:** cloud container

## What was tested and why

The archive check of 2026-11-23_201740Z_history-test_f28c843 again, after a correction note was added to 2026-11-23_201636Z_history-test_0a5d877: every run against its manifest, the index files, gitleaks over HistoryTest/runs (which reads the notes too), and the append-only check against the pushed branch.

## How it was run

python3 -I scripts/history_test.py verify --base origin/claude/project-thread-4nhwej, with gitleaks 8.30.1 on PATH.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 0.9 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `f28c8436775e` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-23_201807Z_history-test_f28c843`
