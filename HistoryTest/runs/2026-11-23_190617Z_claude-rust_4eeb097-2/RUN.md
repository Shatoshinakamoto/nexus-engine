# 2026-11-23_190617Z_claude-rust_4eeb097-2 — claude-rust workspace tests on Windows (stopped at the first failing test binary)

- **Date (UTC) / duration:** 2026-11-23T19:06:17Z / 79.8 s
- **Requested by / task or thread:** NEXUS Desktop redesign thread: Windows checks on the owner's PC
- **Commit / branch / PR:** 4eeb097aade8bd919c5779a147a3adcd9aa31360 / claude/project-thread-4nhwej
- **Area / components under test:** claude-rust (unit test)
- **Machine:** user PC (Windows)

## What was tested and why

Whether the claude-rust workspace (Tauri app and core crate) passes its tests on Windows.

## How it was run

On the owner's Windows PC, in a detached git worktree of 4eeb097 at %TEMP%\nexus-wt-4eeb097 (the owner's own checkout was only fetched, never changed; the worktree was removed afterwards). Run by a Claude Code session on the PC through Remote Control, which reported back in writing. In claude-rust: cargo test --workspace. The logs were sent as text: on the PC, lines starting with Compiling, Checking, Downloaded or Downloading were left out of the cargo logs and the user profile folder was replaced with %USERPROFILE%; here the transport's HTML escape for '>' (&gt;) was turned back into '>'. Start time: the PC did not report clock times; 19:06:17Z is when its session was started, and the written report came back at 19:15:33Z.

The run was made elsewhere; its raw logs were copied in afterwards.

Collected from `%TEMP%\nexus-wt-logs on the owner's Windows PC, sent as text by the Claude Code session there` on 2026-11-23T19:47:00Z.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Exit 101 after 79.8 s. App crate: 8 of 8 passed. Core crate: 92 of 93 passed, 1 failed. Cargo stopped after the core crate's test binary, so the parity tests did not run here (see the --no-fail-fast run). The build warned about an unused import.

passed not counted, failed not counted, skipped not counted; duration 79.8 s.

## Failures and analysis

models::tests::formats_and_roots panicked at core\src\models.rs:540:59 with Err("Folders must be absolute paths."): the test used Path::new("/home/[REDACTED:username]") as the home folder, which is not an absolute path on Windows. A test fault, not a product fault: normalise_root rightly refuses a relative folder. Warning: unused import crate::fsutil::test_dir at core\src\spawn.rs:740, used only by POSIX-only tests. Both fixed in 6845144 (a Windows home folder in the test, #[cfg(unix)] on the import); see the Windows re-run of 6845144.

## Verdict: fail

Exit code 101 and one failing test.

## How to reproduce

On Windows: cd claude-rust; cargo test --workspace (at 4eeb097)

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/pc-report-4eeb097.md`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/R1-cargo-test.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 2 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-11-23_190617Z_claude-rust_4eeb097-2`
