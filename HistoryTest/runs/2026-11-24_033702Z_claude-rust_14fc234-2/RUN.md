# 2026-11-24_033702Z_claude-rust_14fc234-2 — claude-rust Tauri app unit tests (11 tests)

- **Date (UTC) / duration:** 2026-11-24T03:37:02Z / 2.0 s
- **Requested by / task or thread:** NEXUS Desktop redesign thread: PR 4b, review fixes
- **Commit / branch / PR:** 14fc2344d6d754d2d192a07226151eb89c543478 / claude/project-thread-4nhwej
- **Area / components under test:** claude-rust (unit test)
- **Machine:** cloud container

## What was tested and why

The Tauri app's own rules (CSP, capability, dialogs, shortcut mapping, WebKit sandbox decision); unchanged in this commit, run again so every suite of the folder is recorded at it.

## How it was run

cargo test -p claude-rust in claude-rust.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 11, failed 0, skipped 0 (tests); exit code 0; duration 2.0 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `14fc2344d6d7` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-24_033702Z_claude-rust_14fc234-2`
