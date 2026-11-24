# 2026-11-23_192911Z_claude-rust_6845144 — claude-rust Tauri app unit tests (11 tests)

- **Date (UTC) / duration:** 2026-11-23T19:29:11Z / 2.3 s
- **Requested by / task or thread:** NEXUS Desktop redesign thread (Rust port step: Windows fixes)
- **Commit / branch / PR:** 6845144e0aff5b47d0ec6918891058ef6f2e8ae7 / claude/project-thread-4nhwej
- **Area / components under test:** claude-rust (unit test)
- **Machine:** cloud container

## What was tested and why

The Tauri app's own rules: the strict CSP in tauri.conf.json (no http://ipc.localhost) and the Windows-only file that adds it, freezePrototype, no asset protocol, no global Tauri object, no windows from config, the capability (one command plus event listen and unlisten, local pages of window main only), release builds accept no dev server, the dialog's allow-label and text rules, the Quick Ask key mapping, and the WebKit sandbox decision table (the probe runs only when it can matter).

## How it was run

cargo test -p claude-rust in claude-rust. No display, WebKit process or keyring is needed: the tests read the configuration files and call the pure functions.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 11, failed 0, skipped 0 (tests); exit code 0; duration 2.3 s.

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

Check this folder: `python3 scripts/history_test.py verify 2026-11-23_192911Z_claude-rust_6845144`
