# 2026-11-23_190617Z_claude-rust_4eeb097-6 — Parity fixtures are up to date with the TypeScript generator, on a Windows checkout

- **Date (UTC) / duration:** 2026-11-23T19:06:17Z / 1.5 s
- **Requested by / task or thread:** NEXUS Desktop redesign thread: Windows checks on the owner's PC
- **Commit / branch / PR:** 4eeb097aade8bd919c5779a147a3adcd9aa31360 / claude/project-thread-4nhwej
- **Area / components under test:** claude-rust (unit test)
- **Machine:** user PC (Windows)

## What was tested and why

Whether claude-rust/parity/fixtures.json, the answers of the TypeScript rules that the Rust parity tests compare against, is byte-identical to what the generator writes on Windows.

## How it was run

On the owner's Windows PC, in a detached git worktree of 4eeb097 at %TEMP%\nexus-wt-4eeb097 (the owner's own checkout was only fetched, never changed; the worktree was removed afterwards). Run by a Claude Code session on the PC through Remote Control, which reported back in writing. From the worktree root: claude-ui\node_modules\.bin\tsx claude-rust\parity\generate-fixtures.ts --check. The session then regenerated the file in the worktree to find the cause and restored it. The logs were sent as text: on the PC, lines starting with Compiling, Checking, Downloaded or Downloading were left out of the cargo logs and the user profile folder was replaced with %USERPROFILE%; here the transport's HTML escape for '>' (&gt;) was turned back into '>'. Start time: the PC did not report clock times; 19:06:17Z is when its session was started, and the written report came back at 19:15:33Z.

The run was made elsewhere; its raw logs were copied in afterwards.

Collected from `%TEMP%\nexus-wt-logs on the owner's Windows PC, sent as text by the Claude Code session there` on 2026-11-23T19:47:00Z.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Exit 1 after 1.5 s: "fixtures.json is out of date".

passed not counted, failed not counted, skipped not counted; duration 1.5 s.

## Failures and analysis

Two causes, both found by the session on the PC. (1) Git for Windows with core.autocrlf=true checked fixtures.json out with CRLF on all 34 lines, and --check compares bytes. (2) One childEnv case gave a different answer on Windows: for base {NO_PROXY: "a", no_proxy: "b"} with plan NO_PROXY=c the committed file had "c,b,127.0.0.1,localhost,::1" and Windows produced "c,127.0.0.1,localhost,::1", because the TypeScript childEnv uses the Windows rules (names compared without case) by default when it runs on Windows. A portability fault in the generator and the checkout rules, not in the product. Fixed in 6845144: .gitattributes keeps fixtures.json LF, and the generator writes every childEnv case for both rule sets with a windows flag, so the file is the same everywhere; the Rust child_env takes the same flag.

## Verdict: fail

Exit code 1: the check failed.

## How to reproduce

On Windows with core.autocrlf=true, at 4eeb097: claude-ui\node_modules\.bin\tsx claude-rust\parity\generate-fixtures.ts --check

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/pc-report-4eeb097.md`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/R4-fixtures-check.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-11-23_190617Z_claude-rust_4eeb097-6`
