# 2026-11-23_193003Z_claude-rust_6845144-5 — Parity fixtures keep LF and are up to date on a Windows checkout

- **Date (UTC) / duration:** 2026-11-23T19:30:03Z / 3.2 s
- **Requested by / task or thread:** NEXUS Desktop redesign thread: Windows checks on the owner's PC
- **Commit / branch / PR:** 6845144e0aff5b47d0ec6918891058ef6f2e8ae7 / claude/project-thread-4nhwej
- **Area / components under test:** claude-rust (unit test)
- **Machine:** user PC (Windows)

## What was tested and why

Whether the .gitattributes rule of 6845144 keeps claude-rust/parity/fixtures.json at LF on a checkout with core.autocrlf=true, and whether the generator now writes the same file on Windows.

## How it was run

On the owner's Windows PC, in a detached git worktree of 6845144 at %TEMP%\nexus-wt-6845144 (the owner's own checkout was only fetched, never changed; the worktree was removed afterwards). Run by a Claude Code session on the PC through Remote Control, which sent the logs back as text. From the worktree root: git ls-files --eol claude-rust/parity/fixtures.json, then claude-ui\node_modules\.bin\tsx claude-rust\parity\generate-fixtures.ts --check. Start time: the PC did not report clock times; 19:30:03Z is when its session was started, and the report came back between 19:39Z and 19:41Z.

The run was made elsewhere; its raw logs were copied in afterwards.

Collected from `%TEMP%\nexus-wt-logs-6845144 on the owner's Windows PC, sent as text by the Claude Code session there` on 2026-11-23T19:47:00Z.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

git ls-files --eol: exit 0, 0.7 s, "i/lf w/lf attr/text eol=lf" (LF in the index and in the working tree). --check: exit 0, 2.5 s, "parity: fixtures.json is up to date".

passed not counted, failed not counted, skipped not counted; duration 3.2 s.

## Failures and analysis

None. Both causes of the 4eeb097 failure are fixed.

## Verdict: pass

Both commands ended with exit code 0 and the file is byte-identical to the generator's output.

## How to reproduce

On Windows with core.autocrlf=true, at 6845144: git ls-files --eol claude-rust/parity/fixtures.json; claude-ui\node_modules\.bin\tsx claude-rust\parity\generate-fixtures.ts --check

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/pc-report-6845144.md`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/D1-ls-files-eol.log`: log of the run
- `logs/D2-fixtures-check.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-23_193003Z_claude-rust_6845144-5`
