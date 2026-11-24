# 2026-11-24_084434Z_security-scan_1406573 — The secret-scan ignore list hides only the reviewed finding, after the in-app update feed

- **Date (UTC) / duration:** 2026-11-24T08:44:34Z / 20.0 s
- **Requested by / task or thread:** NEXUS Desktop redesign thread: in-app update feed (plan 10.4)
- **Commit / branch / PR:** 140657373d6a28bdfa5ef2c796675bea6fe3ee05 / claude/project-thread-4nhwej
- **Area / components under test:** security-scan (scan test)
- **Machine:** cloud container

## What was tested and why

That .gitleaksignore hides nothing but the reviewed false positive (line 10 of the parity fixtures) in the branch's commits, now with the PR 5 commits: no finding with the list, and every finding without it a reviewed entry.

## How it was run

artifacts/check_gitleaks_ignore.py in git mode: two gitleaks scans of a no-checkout shared clone (so the clone has no .gitleaksignore of its own), with and without the repository's list.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 1; duration 20.0 s.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: fail

The command ended with exit code 1.

## How to reproduce

Check out commit `140657373d6a` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/check_gitleaks_ignore.py`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-24_084434Z_security-scan_1406573`
