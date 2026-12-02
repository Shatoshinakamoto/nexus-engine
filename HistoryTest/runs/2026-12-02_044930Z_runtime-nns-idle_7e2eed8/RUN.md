# 2026-12-02_044930Z_runtime-nns-idle_7e2eed8 — NNS-8 idle server CPU and RSS with Qwen2.5 0.5B loaded

- **Date (UTC) / duration:** 2026-12-02T04:49:30Z / 210.0 s
- **Requested by / task or thread:** NNS-8
- **Commit / branch / PR:** 7e2eed8a / claude/project-thread-d4u7oq
- **Area / components under test:** runtime-nns-idle (manual test)
- **Machine:** cloud container

## What was tested and why

Does the serving process use CPU while idle with a model loaded (plain and with --max-sessions 4 continuous batching)?

## How it was run

idle_measure.sh: serve one model (hard link in a temp models dir), one chat request to load it, wait 2 s, then sum utime+stime per thread id over the idle window from /proc.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Plain serve: 11 threads, RSS 743 MiB, 0 ticks in 30 s. --max-sessions 4: 12-13 threads, RSS 743 MiB, 0 ticks in 30 s and 0 ticks in 120 s (0.0 % CPU).

passed 3, failed 0, skipped not counted; duration 210.0 s.

## Failures and analysis

None recorded.

## Verdict: pass

No reason recorded.

## How to reproduce

Check out commit `7e2eed8a` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `NOTES.md`: dated notes and corrections added to this run
- `RUN.md`: this description
- `artifacts/idle_measure.sh`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/idle1.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-02_044930Z_runtime-nns-idle_7e2eed8`
