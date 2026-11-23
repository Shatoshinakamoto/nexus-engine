# 2026-11-23_193003Z_history-test_6845144 — Test archive integrity check on a Windows checkout (34 runs)

- **Date (UTC) / duration:** 2026-11-23T19:30:03Z / 4.0 s
- **Requested by / task or thread:** NEXUS Desktop redesign thread: Windows checks on the owner's PC
- **Commit / branch / PR:** 6845144e0aff5b47d0ec6918891058ef6f2e8ae7 / claude/project-thread-4nhwej
- **Area / components under test:** history-test (scan test)
- **Machine:** user PC (Windows)

## What was tested and why

Whether the SHA-256 of every archived file still matches on a Windows checkout with core.autocrlf=true, now that .gitattributes marks HistoryTest/** as -text (NIST AU-10).

## How it was run

On the owner's Windows PC, in a detached git worktree of 6845144 at %TEMP%\nexus-wt-6845144 (the owner's own checkout was only fetched, never changed; the worktree was removed afterwards). Run by a Claude Code session on the PC through Remote Control, which sent the logs back as text. From the worktree root: python scripts\history_test.py verify (Python 3.14.10). gitleaks is not installed on the PC, so only the recorder's built-in secret scan ran. The worktree had the 34 runs committed up to 6845144. Start time: the PC did not report clock times; 19:30:03Z is when its session was started, and the report came back between 19:39Z and 19:41Z.

The run was made elsewhere; its raw logs were copied in afterwards.

Collected from `%TEMP%\nexus-wt-logs-6845144 on the owner's Windows PC, sent as text by the Claude Code session there` on 2026-11-23T19:47:00Z.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Exit 0 after 4.0 s: 34 runs checked, 0 problem groups (every manifest, the chain and the index match). git status --short printed nothing afterwards, so verify left the worktree clean.

passed 34, failed 0, skipped 0; duration 4.0 s.

## Failures and analysis

None.

## Verdict: pass

The command ended with exit code 0 and every run was intact.

## How to reproduce

On Windows with core.autocrlf=true, at 6845144: python scripts\history_test.py verify

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/pc-report-6845144.md`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/E1-history-verify.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-23_193003Z_history-test_6845144`
