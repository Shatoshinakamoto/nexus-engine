# 2026-11-24_054914Z_security-scan_ffaf8db — gitleaks over the branch's commits at the Windows-fix records commit ffaf8db

- **Date (UTC) / duration:** 2026-11-24T05:49:14Z / 8.3 s
- **Requested by / task or thread:** NEXUS Desktop redesign thread: Windows checks of PR 4, last checks before push
- **Commit / branch / PR:** ffaf8db3057e364d14e010b4d9aba04ba870342f / claude/project-thread-4nhwej
- **Area / components under test:** security-scan (scan test)
- **Machine:** cloud container

## What was tested and why

Secrets in any commit of the branch (origin/main..HEAD), now including the Windows-fix commits 6daaa21, 9f60e8e and their records and the commit with its recorded runs, with the repository's .gitleaksignore (one reviewed false positive, docs/files/gitleaks-ignore.md).

## How it was run

gitleaks 8.30.1 git --log-opts=origin/main..HEAD --redact from the repository root; the JSON report (redacted) is in results/.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 8.3 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `ffaf8db3057e` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/gitleaks-branch.json`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-24_054914Z_security-scan_ffaf8db`
