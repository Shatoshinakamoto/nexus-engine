# 2026-11-28_150745Z_claude-rust_ce083f1 — core unit tests after Windows CTRL_BREAK stop

- **Date (UTC) / duration:** 2026-11-28T15:07:45Z / 3.8 s
- **Requested by / task or thread:** W6
- **Commit / branch / PR:** ce083f1f381c7d863d4ad9728fe935fbb9d631dc / w6-kill
- **Area / components under test:** claude-rust (unit test)
- **Machine:** cloud container

## What was tested and why

claude-rust-core tests after the Windows process-group and CTRL_BREAK change; the Windows module also compile-checked alone for x86_64-pc-windows-gnu

## How it was run

cargo test -p claude-rust-core

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 176, failed 0, skipped 0 (tests); exit code 0; duration 3.8 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cd claude-rust && cargo test -p claude-rust-core

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-11-28_150745Z_claude-rust_ce083f1`
