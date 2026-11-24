# 2026-11-23_190617Z_claude-rust_4eeb097-5 — claude-rust release build (Windows)

- **Date (UTC) / duration:** 2026-11-23T19:06:17Z / 219.7 s
- **Requested by / task or thread:** NEXUS Desktop redesign thread: Windows checks on the owner's PC
- **Commit / branch / PR:** 4eeb097aade8bd919c5779a147a3adcd9aa31360 / claude/project-thread-4nhwej
- **Area / components under test:** claude-rust (build test)
- **Machine:** user PC (Windows)

## What was tested and why

Whether the Tauri app builds in release mode on Windows with the MSVC tool chain.

## How it was run

On the owner's Windows PC, in a detached git worktree of 4eeb097 at %TEMP%\nexus-wt-4eeb097 (the owner's own checkout was only fetched, never changed; the worktree was removed afterwards). Run by a Claude Code session on the PC through Remote Control, which reported back in writing. In claude-rust: cargo build -p claude-rust --release (claude-ui had been built first, since the app embeds claude-ui\dist). The app was not started. The log stayed on the PC; the written report is in artifacts/. Start time: the PC did not report clock times; 19:06:17Z is when its session was started, and the written report came back at 19:15:33Z.

Only a written report of this run is available here: the raw logs are not in this folder.

Collected from `written report from the Claude Code session on the owner's Windows PC (its logs stayed in %TEMP%\nexus-wt-logs there)` on 2026-11-23T19:47:00Z.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Exit 0 after 219.7 s (3 min 39 s). target\release\claude-rust.exe: 15,539,200 bytes, SHA-256 9B55190D0E5F149B875D04DF24EAADB8ABC7522849CBE03F63DF32063AC6C63E. The program was deleted with the worktree; its size and digest are what is kept.

passed not counted, failed not counted, skipped not counted; duration 219.7 s.

## Failures and analysis

None.

## Verdict: pass

The build ended with exit code 0, as reported by the session on the PC.

## How to reproduce

On Windows with the MSVC build tools: build claude-ui (npm ci; npm run build), then cd claude-rust; cargo build -p claude-rust --release

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/pc-report-4eeb097.md`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-11-23_190617Z_claude-rust_4eeb097-5`
