# 2026-11-24_051600Z_claude-rust_0974e6a — Windows: claude-rust fmt, tests, clippy and release build at 0974e6a (2 tests and clippy failed)

- **Date (UTC) / duration:** 2026-11-24T05:16:00Z / not recorded
- **Requested by / task or thread:** NEXUS Desktop redesign thread: Windows checks of PR 4
- **Commit / branch / PR:** 0974e6a860abc001a25d7b40fb5cf12fb7547ccd / claude/project-thread-4nhwej
- **Area / components under test:** claude-rust (unit test)
- **Machine:** user PC (Windows)

## What was tested and why

The Rust workspace on Windows: rustfmt, cargo test --workspace, clippy with warnings as errors, and the release build.

## How it was run

Run by the Claude Code session on the owner's PC in a temporary detached worktree (%TEMP%\nexus-wt-0974e6a), removed afterwards; the owner's checkout was only fetched. The report was sent as text and is in logs/; the full logs stay on the PC.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

rustfmt exit 0; tests: src-tauri 8 of 8, core lib 117 of 119, parity 12 of 12; clippy exit 101 (2 dead-code errors); release build exit 0, claude-rust.exe 15,909,888 bytes, SHA-256 4c7d18ad0f54decc09ea5973e60da535105a28668dc95d1c976931c54e34328d.

passed 137, failed 2, skipped 0.

## Failures and analysis

bridge::tests::setup_find_import_and_ollama_use_the_apps_own_paths and setup_host::tests::import_files_are_capped_and_sources_allow_listed: the tests appended '/...' to a canonicalized verbatim (\\?\) temporary folder, which the app's path rules do not accept. clippy: the Setup.runner field and sqlite_bytes are used only by Unix-only tests. Test faults, not app defects.

## Verdict: fail

2 unit tests and clippy failed (test faults, fixed in 6daaa21).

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

Check this folder: `python3 scripts/history_test.py verify 2026-11-24_051600Z_claude-rust_0974e6a`
