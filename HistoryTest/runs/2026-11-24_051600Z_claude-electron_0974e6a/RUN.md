# 2026-11-24_051600Z_claude-electron_0974e6a — Windows: Electron type check, unit tests and build at 0974e6a (127 of 132, 1 failed)

- **Date (UTC) / duration:** 2026-11-24T05:16:00Z / not recorded
- **Requested by / task or thread:** NEXUS Desktop redesign thread: Windows checks of PR 4
- **Commit / branch / PR:** 0974e6a860abc001a25d7b40fb5cf12fb7547ccd / claude/project-thread-4nhwej
- **Area / components under test:** claude-electron (unit test)
- **Machine:** user PC (Windows)

## What was tested and why

The Electron shell on Windows: npm ci, type check, unit tests, and the build with the MCP gateway bundle.

## How it was run

Run by the Claude Code session on the owner's PC in a temporary detached worktree (%TEMP%\nexus-wt-0974e6a), removed afterwards; the owner's checkout was only fetched. The report was sent as text and is in logs/; the full logs stay on the PC.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Type check and build exit 0 (gateway.js SHA-256 9d127de1...730d, the same as the Linux bundle). Unit tests 127 passed, 1 failed, 4 skipped (file modes and symbolic links need POSIX).

passed 127, failed 1, skipped 4.

## Failures and analysis

test/setup.test.ts 'a checkout that is not a folder is reported; a bad one is refused before anything is looked at': the test used the POSIX path rule (windows: false) with a C:\ temporary path, so findSetup refused it as not absolute. A test fault, not an app defect.

## Verdict: fail

1 unit test failed (test fault, fixed in 6daaa21).

## How to reproduce

Check out commit `0974e6a860ab` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `NOTES.md`: dated notes and corrections added to this run
- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/pc-report-0974e6a.md`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-24_051600Z_claude-electron_0974e6a`
