# 2026-11-24_051600Z_history-test_0974e6a — Windows: fixtures line endings, fixtures check and archive verify at 0974e6a

- **Date (UTC) / duration:** 2026-11-24T05:16:00Z / not recorded
- **Requested by / task or thread:** NEXUS Desktop redesign thread: Windows checks of PR 4
- **Commit / branch / PR:** 0974e6a860abc001a25d7b40fb5cf12fb7547ccd / claude/project-thread-4nhwej
- **Area / components under test:** history-test (scan test)
- **Machine:** user PC (Windows)

## What was tested and why

That fixtures.json keeps LF in a Windows checkout with core.autocrlf=true, that it is up to date, and that every archived run verifies on Windows.

## How it was run

Run by the Claude Code session on the owner's PC in a temporary detached worktree (%TEMP%\nexus-wt-0974e6a), removed afterwards; the owner's checkout was only fetched. The report was sent as text and is in logs/; the full logs stay on the PC.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

i/lf w/lf attr/text eol=lf; fixtures.json is up to date; 210 runs checked, 0 problem groups (gitleaks not installed on the PC, built-in scan only).

passed not counted, failed not counted, skipped not counted.

## Failures and analysis

None recorded.

## Verdict: pass

All three exit 0.

## How to reproduce

Check out commit `0974e6a860ab` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/pc-report-0974e6a.md`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-24_051600Z_history-test_0974e6a`
