# 2026-11-24_102730Z_claude-rust_23df4fc — Parity fixtures check on Windows

- **Date (UTC) / duration:** 2026-11-24T10:27:30Z / not recorded
- **Requested by / task or thread:** NEXUS Desktop redesign thread: Windows run of desktop phases 7-10 on the owner's PC
- **Commit / branch / PR:** 23df4fc9f0fa9b3a423a7eeacd4e2ac46dbc1a34 / main (PR #19 merged)
- **Area / components under test:** claude-rust (unit test)
- **Machine:** user PC (Windows)

## What was tested and why

Whether claude-rust/parity/fixtures.json matches the TypeScript generator on a Windows checkout.

## How it was run

On the owner's Windows PC, in a detached git worktree of 23df4fc (main after PR #19) at %TEMP%\nexus-wt-23df4fc; the owner's own checkout was only fetched, never changed, and the worktree was removed afterwards. Run by a Claude Code session on the PC through Remote Control, which reported back in writing (artifacts/). Start time: when the session was started; the PC did not report clock times. From the worktree root: claude-ui\node_modules\.bin\tsx claude-rust\parity\generate-fixtures.ts --check.

Only a written report of this run is available here: the raw logs are not in this folder.

Collected from `written report from the Claude Code session on the owner's Windows PC (Remote Control); raw logs stayed there` on 2026-11-24T10:44:15Z.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Exit 0: 'parity: fixtures.json is up to date'.

passed not counted, failed not counted, skipped not counted.

## Failures and analysis

None.

## Verdict: pass

Exit code 0.

## How to reproduce

claude-ui\node_modules\.bin\tsx claude-rust\parity\generate-fixtures.ts --check

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/pc-report-23df4fc.md`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-24_102730Z_claude-rust_23df4fc`
