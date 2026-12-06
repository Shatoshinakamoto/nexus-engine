# 2026-12-06_090337Z_drive-safeguards_1faf6b4 — DRV-15: Windows type-check of write_guard.rs (x86_64-pc-windows-gnu clippy, scratch crate with #[path] includes)

- **Date (UTC) / duration:** 2026-12-06T09:03:37Z / 0.2 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 1faf6b4750af4fbd604e5c4f3e86dbb084f45313 (plus uncommitted changes) / not recorded
- **Area / components under test:** drive-safeguards (build test)
- **Machine:** cloud container

## What was tested and why

GuardedWrite, scope and free-space code compile for Windows

## How it was run

cargo clippy --target x86_64-pc-windows-gnu in a scratch crate that includes storage_guard.rs, write_guard.rs and auto_throttle.rs

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 0.2 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `1faf6b4750af` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-06_090337Z_drive-safeguards_1faf6b4`
