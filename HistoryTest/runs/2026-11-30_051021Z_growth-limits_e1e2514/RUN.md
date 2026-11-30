# 2026-11-30_051021Z_growth-limits_e1e2514 — nexus-runtime full lib and integration suite after growth limits

- **Date (UTC) / duration:** 2026-11-30T05:10:21Z / 27.2 s
- **Requested by / task or thread:** thread: Add growth size caps
- **Commit / branch / PR:** e1e2514fc7d3ada9b580b3a613734f974cad84b7 / claude/project-thread-gaexpa
- **Area / components under test:** growth-limits (unit test)
- **Machine:** cloud container

## What was tested and why

Regression check: every nexus-runtime unit and integration test still passes with the growth-limit checks on grow, live growth routes and production jobs.

## How it was run

cargo test -p nexus-runtime --lib --tests

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 760, failed 0, skipped 6 (tests); exit code 0; duration 27.2 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `e1e2514fc7d3` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-11-30_051021Z_growth-limits_e1e2514`
