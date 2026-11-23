# 2026-11-23_193003Z_claude-rust_6845144-4 — claude-rust release build (Windows)

- **Date (UTC) / duration:** 2026-11-23T19:30:03Z / 222.8 s
- **Requested by / task or thread:** NEXUS Desktop redesign thread: Windows checks on the owner's PC
- **Commit / branch / PR:** 6845144e0aff5b47d0ec6918891058ef6f2e8ae7 / claude/project-thread-4nhwej
- **Area / components under test:** claude-rust (build test)
- **Machine:** user PC (Windows)

## What was tested and why

Whether the Tauri app still builds in release mode on Windows after the fix.

## How it was run

On the owner's Windows PC, in a detached git worktree of 6845144 at %TEMP%\nexus-wt-6845144 (the owner's own checkout was only fetched, never changed; the worktree was removed afterwards). Run by a Claude Code session on the PC through Remote Control, which sent the logs back as text. In claude-rust: cargo build -p claude-rust --release, after the claude-ui build. The app was not started. The log is the last 30 lines of the build, which the PC kept as they were (mostly Compiling lines), with the user profile folder replaced with %USERPROFILE%. Start time: the PC did not report clock times; 19:30:03Z is when its session was started, and the report came back between 19:39Z and 19:41Z.

The run was made elsewhere; its raw logs were copied in afterwards.

Collected from `%TEMP%\nexus-wt-logs-6845144 on the owner's Windows PC, sent as text by the Claude Code session there` on 2026-11-23T19:47:00Z.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Exit 0 after 222.8 s (Finished in 3 min 42 s). target\release\claude-rust.exe: 15,536,128 bytes, SHA-256 99FBA2E2D6690073A4B3C1DD85CA6B6C6227C280839747D732A067C035D53B1C. The program was deleted with the worktree; its size and digest are what is kept.

passed not counted, failed not counted, skipped not counted; duration 222.8 s.

## Failures and analysis

None.

## Verdict: pass

The build ended with exit code 0.

## How to reproduce

On Windows with the MSVC build tools: build claude-ui, then cd claude-rust; cargo build -p claude-rust --release

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/pc-report-6845144.md`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/C4-release-tail.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-23_193003Z_claude-rust_6845144-4`
