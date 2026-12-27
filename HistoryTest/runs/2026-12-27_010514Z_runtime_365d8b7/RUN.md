# 2026-12-27_010514Z_runtime_365d8b7 — Domain XI live routes: CAP-422, 428, 432, 433

- **Date (UTC) / duration:** 2026-12-27T01:05:14Z / 402.4 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 365d8b76bb04e09ef8f068aa0342f226a0904a22 (plus uncommitted changes) / not recorded
- **Area / components under test:** runtime (integration test)
- **Machine:** cloud container

## What was tested and why

the four route tests through the running server

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

4 passed, 0 failed

passed 4, failed 0, skipped 0 (tests); exit code 0; duration 402.4 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `365d8b76bb04` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-27_010514Z_runtime_365d8b7`
