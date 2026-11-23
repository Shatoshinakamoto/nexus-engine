# 2026-11-23_191311Z_claude-rust_4eeb097-2 — App icons match their SVG source

- **Date (UTC) / duration:** 2026-11-23T19:13:11Z / 1.4 s
- **Requested by / task or thread:** NEXUS Desktop redesign thread (Rust port step: Tauri app)
- **Commit / branch / PR:** 4eeb097aade8bd919c5779a147a3adcd9aa31360 / claude/project-thread-4nhwej
- **Area / components under test:** claude-rust (build test)
- **Machine:** cloud container

## What was tested and why

The committed PNG, ICO and ICNS icons are what scripts/render-icons.mjs renders from src-tauri/icons/icon.svg today.

## How it was run

node claude-rust/scripts/render-icons.mjs --check: renders in memory with Playwright's headless Chromium (JavaScript off, every request except the drawing refused) and compares byte for byte; writes nothing.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 1.4 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `4eeb097aade8` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-23_191311Z_claude-rust_4eeb097-2`
