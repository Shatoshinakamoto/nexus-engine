# 2026-11-24_053600Z_history-test_6daaa21 — Windows: fixtures line endings, fixtures check and archive verify at 6daaa21

- **Date (UTC) / duration:** 2026-11-24T05:36:00Z / not recorded
- **Requested by / task or thread:** NEXUS Desktop redesign thread: Windows checks of PR 4
- **Commit / branch / PR:** 6daaa21338944bfbb3a1e140e0c3a6efe8d1bf97 / claude/project-thread-4nhwej
- **Area / components under test:** history-test (scan test)
- **Machine:** user PC (Windows)

## What was tested and why

fixtures.json keeps LF with core.autocrlf=true, is up to date, and every archived run verifies on Windows.

## How it was run

Run by the Claude Code session on the owner's PC in a temporary detached worktree (%TEMP%\nexus-wt-6daaa21), removed afterwards; the owner's checkout was only fetched. The report was sent as text and is in logs/.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

i/lf w/lf; up to date; 210 runs checked, 0 problem groups (gitleaks not installed on the PC).

passed not counted, failed not counted, skipped not counted.

## Failures and analysis

None recorded.

## Verdict: pass

All three exit 0.

## How to reproduce

Check out commit `6daaa2133894` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/pc-report-6daaa21.md`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-24_053600Z_history-test_6daaa21`
