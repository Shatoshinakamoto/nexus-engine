# 2026-11-23_191311Z_claude-rust_4eeb097 — Parity fixtures are up to date with the TypeScript generator

- **Date (UTC) / duration:** 2026-11-23T19:13:11Z / 0.4 s
- **Requested by / task or thread:** NEXUS Desktop redesign thread (Rust port step: Tauri app)
- **Commit / branch / PR:** 4eeb097aade8bd919c5779a147a3adcd9aa31360 / claude/project-thread-4nhwej
- **Area / components under test:** claude-rust (unit test)
- **Machine:** cloud container

## What was tested and why

claude-rust/parity/fixtures.json is exactly what the TypeScript rules give today (with hidden characters written as escapes), so the parity test compares against current code.

## How it was run

claude-ui/node_modules/.bin/tsx claude-rust/parity/generate-fixtures.ts --check (tsx from claude-ui's lockfile); exit 1 when the file differs.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 0.4 s.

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

Check this folder: `python3 scripts/history_test.py verify 2026-11-23_191311Z_claude-rust_4eeb097`
