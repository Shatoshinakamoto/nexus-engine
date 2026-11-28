# 2026-11-28_132214Z_w5-cap-trace_6e3f172 — W5 risk-sampled capability trace

- **Date (UTC) / duration:** 2026-11-28T13:22:14Z / 26.1 s
- **Requested by / task or thread:** w5-production-safeguards
- **Commit / branch / PR:** 6e3f172f279b1c1c5c98b897c39577eb84ec5093 / claude/project-thread-f10rc0
- **Area / components under test:** w5-cap-trace (e2e test)
- **Machine:** cloud container

## What was tested and why

1,284 of 16,860 capability entries traced to code and passing tests; shared receipts measured separately

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 26.1 s.

## Failures and analysis

Finding W5-F14: shared receipts are one fixed self-test per domain; most sampled entries have no code trace.

## Verdict: partial

The command ended with exit code 0.

## How to reproduce

Check out commit `6e3f172f279b` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/ws.log`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-11-28_132214Z_w5-cap-trace_6e3f172`
