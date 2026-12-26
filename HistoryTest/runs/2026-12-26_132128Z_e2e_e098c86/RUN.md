# 2026-12-26_132128Z_e2e_e098c86 — End-to-end tiers 1 and 2

- **Date (UTC) / duration:** 2026-12-26T13:21:28Z / 39.3 s
- **Requested by / task or thread:** easy-use-interface
- **Commit / branch / PR:** e098c865 / claude/project-thread-nt08zq
- **Area / components under test:** e2e (e2e test)
- **Machine:** cloud container

## What was tested and why

Feature-page, header and scan rules plus the command-line and proxy flows, on the easy-to-use interface change

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 39.3 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `e098c865` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_132128Z_e2e_e098c86`
