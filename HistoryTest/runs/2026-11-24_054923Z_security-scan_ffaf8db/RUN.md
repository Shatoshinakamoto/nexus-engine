# 2026-11-24_054923Z_security-scan_ffaf8db — The secret-scan ignore list hides only the reviewed finding, at the Windows-fix records commit ffaf8db

- **Date (UTC) / duration:** 2026-11-24T05:49:23Z / 18.1 s
- **Requested by / task or thread:** NEXUS Desktop redesign thread: Windows checks of PR 4, last checks before push
- **Commit / branch / PR:** ffaf8db3057e364d14e010b4d9aba04ba870342f / claude/project-thread-4nhwej
- **Area / components under test:** security-scan (scan test)
- **Machine:** cloud container

## What was tested and why

That .gitleaksignore hides nothing but the reviewed false positive (line 10 of the parity fixtures) in the branch's commits, now with the Windows-fix commits: no finding with the list, and every finding without it a reviewed entry.

## How it was run

artifacts/check_gitleaks_ignore.py in git mode: two gitleaks scans of a no-checkout shared clone (so the clone has no .gitleaksignore of its own), with and without the repository's list.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 18.1 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `ffaf8db3057e` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/check_gitleaks_ignore.py`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-24_054923Z_security-scan_ffaf8db`
