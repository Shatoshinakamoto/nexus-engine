# 2026-11-29_044956Z_mock-audit_6e2bac5 — Mock audit MA-01..MA-04: honest ticks and real-reply default

- **Date (UTC) / duration:** 2026-11-29T04:49:56Z / 16.8 s
- **Requested by / task or thread:** claude
- **Commit / branch / PR:** 6e2bac52c928ecf48c6570ff17385803e796fd7d / claude/project-thread-yvsmdq
- **Area / components under test:** mock-audit (unit test)
- **Machine:** cloud container

## What was tested and why

Honesty gate for the capability encyclopedia, roadmap census, docs checks, desktop parity fixtures, claude-ui and claude-rust-core unit tests after the mockUpstream default changed to false

## How it was run

bash ma1.sh (each check in sequence, stops on the first failure)

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 178, failed 0, skipped 1 (tests); exit code 0; duration 16.8 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

bash scripts in RUN.md command.txt from the repository root

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-29_044956Z_mock-audit_6e2bac5`
