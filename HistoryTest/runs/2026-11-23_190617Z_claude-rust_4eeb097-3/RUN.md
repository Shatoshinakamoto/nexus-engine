# 2026-11-23_190617Z_claude-rust_4eeb097-3 — claude-rust workspace tests on Windows, all test binaries (110 of 111)

- **Date (UTC) / duration:** 2026-11-23T19:06:17Z / 9.2 s
- **Requested by / task or thread:** NEXUS Desktop redesign thread: Windows checks on the owner's PC
- **Commit / branch / PR:** 4eeb097aade8bd919c5779a147a3adcd9aa31360 / claude/project-thread-4nhwej
- **Area / components under test:** claude-rust (unit test)
- **Machine:** user PC (Windows)

## What was tested and why

The same tests as the run before, without stopping at the first failing binary, so that the parity tests run too.

## How it was run

On the owner's Windows PC, in a detached git worktree of 4eeb097 at %TEMP%\nexus-wt-4eeb097 (the owner's own checkout was only fetched, never changed; the worktree was removed afterwards). Run by a Claude Code session on the PC through Remote Control, which reported back in writing. In claude-rust: cargo test --workspace --no-fail-fast. Abridged on the PC before it was sent: only the lines that differ from the first run were sent. The logs were sent as text: on the PC, lines starting with Compiling, Checking, Downloaded or Downloading were left out of the cargo logs and the user profile folder was replaced with %USERPROFILE%; here the transport's HTML escape for '>' (&gt;) was turned back into '>'. Start time: the PC did not report clock times; 19:06:17Z is when its session was started, and the written report came back at 19:15:33Z.

The run was made elsewhere; its raw logs were copied in afterwards.

Collected from `%TEMP%\nexus-wt-logs on the owner's Windows PC, sent as text by the Claude Code session there` on 2026-11-23T19:47:00Z.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Exit 101 after 9.2 s. 111 tests: 110 passed, 1 failed, 0 ignored. App crate 8 of 8, core crate 92 of 93, parity 10 of 10, doc tests 0. Fewer tests than in the cloud runs because 5 core tests and 3 app tests are compiled only on Linux or POSIX systems.

passed 110, failed 1, skipped 0; duration 9.2 s.

## Failures and analysis

The same single failure as the run before (models::tests::formats_and_roots, a test fault fixed in 6845144). All 10 parity tests passed against the fixtures as checked out (JSON does not mind CRLF line ends), although the file was not byte-identical to the generator's output on this checkout (see the fixtures run). The fixtures then held only the POSIX answers for child environments; 6845144 adds the Windows answers and the matching Windows rules in the Rust child_env.

## Verdict: fail

Exit code 101 and one failing test.

## How to reproduce

On Windows: cd claude-rust; cargo test --workspace --no-fail-fast (at 4eeb097)

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/pc-report-4eeb097.md`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/R2-cargo-test-no-fail-fast.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-11-23_190617Z_claude-rust_4eeb097-3`
