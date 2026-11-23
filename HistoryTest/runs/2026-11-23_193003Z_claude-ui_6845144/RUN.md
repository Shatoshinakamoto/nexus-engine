# 2026-11-23_193003Z_claude-ui_6845144 — claude-ui install and build on Windows (needed by the claude-rust build)

- **Date (UTC) / duration:** 2026-11-23T19:30:03Z / 8.5 s
- **Requested by / task or thread:** NEXUS Desktop redesign thread: Windows checks on the owner's PC
- **Commit / branch / PR:** 6845144e0aff5b47d0ec6918891058ef6f2e8ae7 / claude/project-thread-4nhwej
- **Area / components under test:** claude-ui (build test)
- **Machine:** user PC (Windows)

## What was tested and why

Install and build of the shared interface, which the Tauri app embeds. Its tests were not run again: claude-ui did not change since 4eeb097, where they passed on this PC.

## How it was run

On the owner's Windows PC, in a detached git worktree of 6845144 at %TEMP%\nexus-wt-6845144 (the owner's own checkout was only fetched, never changed; the worktree was removed afterwards). Run by a Claude Code session on the PC through Remote Control, which sent the logs back as text. In claude-ui: npm ci; npm run build. The log of this step was not sent; the written report is in artifacts/. Start time: the PC did not report clock times; 19:30:03Z is when its session was started, and the report came back between 19:39Z and 19:41Z.

Only a written report of this run is available here: the raw logs are not in this folder.

Collected from `%TEMP%\nexus-wt-logs-6845144 on the owner's Windows PC, sent as text by the Claude Code session there` on 2026-11-23T19:47:00Z.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

npm ci: exit 0, 5.0 s, 0 vulnerabilities (same esbuild allowScripts warning as before). npm run build: exit 0, 3.5 s (vite built in 711 ms).

passed not counted, failed not counted, skipped not counted; duration 8.5 s.

## Failures and analysis

None.

## Verdict: pass

Both commands ended with exit code 0, as reported by the session on the PC.

## How to reproduce

cd claude-ui; npm ci; npm run build

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/pc-report-6845144.md`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-23_193003Z_claude-ui_6845144`
