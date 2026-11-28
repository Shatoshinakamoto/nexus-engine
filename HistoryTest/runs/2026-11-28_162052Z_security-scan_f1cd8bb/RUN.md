# 2026-11-28_162052Z_security-scan_f1cd8bb — cargo audit

- **Date (UTC) / duration:** 2026-11-28T16:20:52Z / 4.1 s
- **Requested by / task or thread:** native backends thread
- **Commit / branch / PR:** f1cd8bbb3dd9359181d4794d067d3405c1c6f92c (plus uncommitted changes) / claude/project-thread-od4h92
- **Area / components under test:** security-scan (scan test)
- **Machine:** cloud container

## What was tested and why

RustSec advisory scan of Cargo.lock.

## How it was run

cargo audit

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 4.1 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cargo install cargo-audit --locked && cargo audit

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-28_162052Z_security-scan_f1cd8bb`
