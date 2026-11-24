# 2026-11-23_192909Z_claude-rust_6845144 — claude-rust core crate unit tests (99 tests)

- **Date (UTC) / duration:** 2026-11-23T19:29:09Z / 0.7 s
- **Requested by / task or thread:** NEXUS Desktop redesign thread (Rust port step: Windows fixes)
- **Commit / branch / PR:** 6845144e0aff5b47d0ec6918891058ef6f2e8ae7 / claude/project-thread-4nhwej
- **Area / components under test:** claude-rust (unit test)
- **Machine:** cloud container

## What was tested and why

Every module of the claude-rust core crate after the Tauri app was added: the shared rules, the stores (data folder, activity log, settings, key store, keys, vault, service logs), loopback HTTP, approvals, chat streaming, model scan and pulls, catalog search, support bundle, process helpers, supervisor, bridge, app runtime, the window rules (navigation, IPC sender origin, download names) and Tauri CSP header, and the service environment under both POSIX and Windows rules (new test: Windows spellings of dropped and plan variables). Hostile inputs throughout: look-alike origins, user info in URLs, traversal in download names, Windows device names, oversized payloads, forged senders, reused PIDs.

## How it was run

cargo test -p claude-rust-core --lib in claude-rust (dependencies from Cargo.lock). Real temporary folders, real child processes for the process helpers, loopback HTTP servers on 127.0.0.1; the OS key store and the dialog are in-memory test doubles; supervisor and bridge tests use tokio's paused clock and a fake spawner.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 99, failed 0, skipped 0 (tests); exit code 0; duration 0.7 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `6845144e0aff` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-11-23_192909Z_claude-rust_6845144`
