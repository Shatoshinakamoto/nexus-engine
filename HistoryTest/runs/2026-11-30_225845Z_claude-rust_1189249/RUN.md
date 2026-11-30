# 2026-11-30_225845Z_claude-rust_1189249 — Rust shell core tests and parity fixtures with directLoad actions

- **Date (UTC) / duration:** 2026-11-30T22:58:45Z / 7.1 s
- **Requested by / task or thread:** Load other model formats natively thread
- **Commit / branch / PR:** 1189249919077939616febd4a18964429e675e71 / claude/project-thread-zg5fjf
- **Area / components under test:** claude-rust (unit test)
- **Machine:** cloud container

## What was tested and why

claude-rust-core (allow-lists, endpoints, sensitive actions) and the TypeScript/Rust parity fixtures after adding directLoadGet/Set/Models

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 183, failed 0, skipped 0 (tests); exit code 0; duration 7.1 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `118924991907` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-11-30_225845Z_claude-rust_1189249`
