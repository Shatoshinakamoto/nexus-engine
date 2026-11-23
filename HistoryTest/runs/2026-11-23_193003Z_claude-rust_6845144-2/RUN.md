# 2026-11-23_193003Z_claude-rust_6845144-2 — claude-rust workspace tests on Windows (112 tests)

- **Date (UTC) / duration:** 2026-11-23T19:30:03Z / 100.7 s
- **Requested by / task or thread:** NEXUS Desktop redesign thread: Windows checks on the owner's PC
- **Commit / branch / PR:** 6845144e0aff5b47d0ec6918891058ef6f2e8ae7 / claude/project-thread-4nhwej
- **Area / components under test:** claude-rust (unit test)
- **Machine:** user PC (Windows)

## What was tested and why

Whether the claude-rust workspace passes all its tests on Windows after the portability fixes of 6845144 (Windows home folder in the models test, Windows rules for child environments, fixtures pinned to both rule sets).

## How it was run

On the owner's Windows PC, in a detached git worktree of 6845144 at %TEMP%\nexus-wt-6845144 (the owner's own checkout was only fetched, never changed; the worktree was removed afterwards). Run by a Claude Code session on the PC through Remote Control, which sent the logs back as text. In claude-rust: cargo test --workspace --no-fail-fast. The logs were sent as text: on the PC, lines starting with Compiling, Checking, Downloaded or Downloading were left out of the cargo logs and the user profile folder was replaced with %USERPROFILE%; here the transport's HTML escape for '>' (&gt;) was turned back into '>'. Start time: the PC did not report clock times; 19:30:03Z is when its session was started, and the report came back between 19:39Z and 19:41Z.

The run was made elsewhere; its raw logs were copied in afterwards.

Collected from `%TEMP%\nexus-wt-logs-6845144 on the owner's Windows PC, sent as text by the Claude Code session there` on 2026-11-23T19:47:00Z.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Exit 0 after 100.7 s. 112 passed, 0 failed, 0 ignored: app crate 8, core crate 94 (including netenv::tests::windows_rules_compare_names_without_case and models::tests::formats_and_roots), parity 10, doc tests 0. The unused-import warning is gone. 5 core tests and 3 app tests are compiled only on Linux or POSIX systems and run in the cloud runs.

passed not counted, failed not counted, skipped not counted; duration 100.7 s.

## Failures and analysis

None.

## Verdict: pass

Exit code 0 and every test passed.

## How to reproduce

On Windows: cd claude-rust; cargo test --workspace --no-fail-fast (at 6845144)

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/pc-report-6845144.md`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/C2-cargo-test.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-11-23_193003Z_claude-rust_6845144-2`
